/*
 * Copyright (C) 2026 Free Software Foundation, Inc.
 *
 * This file is part of GnuTLS.
 *
 * The GnuTLS is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 *
 */

#include "gnutls_int.h"
#include "errors.h"
#include "str.h"
#include "hello_ext_lib.h"
#include "ext/alpn.h"
#include "session_binding.h"

/* A self-delimiting, optional trailer appended to the packed session
 * state (and therefore to every session ticket).  All fixed-size fields
 * live at fixed offsets from the END of the packed buffer, so the trailer
 * is located in constant time:
 *
 *   uint16 SNI fingerprint length, followed by the raw DNS name
 *          (a zero length means no SNI was advertised)
 *   uint16 ALPN fingerprint length, followed by the negotiated protocol
 *          (a zero length means no ALPN protocol was negotiated)
 *   uint8  version (TICKET_BINDING_VERSION)
 *   uint16 total trailer length, including every field above and these
 *          three trailer bytes
 *   uint8  fixed marker (TICKET_BINDING_MARKER)
 *
 * Because the trailer is only ever present at the very end of a packed
 * buffer, older releases that do not understand it simply stop parsing
 * before reaching it.  New releases detect its absence (legacy tickets,
 * which never end in the marker) and keep accepting such tickets through
 * the pre-existing resumption checks.
 */

bool _gnutls_ticket_binding_is_empty(const ticket_binding_st *binding)
{
	return binding->sni.data == NULL && binding->alpn.data == NULL;
}

static int copy_datum(gnutls_datum_t *dst, const gnutls_datum_t *src)
{
	dst->data = NULL;
	dst->size = 0;

	if (src->data == NULL || src->size == 0)
		return 0;

	return _gnutls_set_datum(dst, src->data, src->size);
}

static void get_sni(gnutls_session_t session, gnutls_datum_t *sni)
{
	sni->data = NULL;
	sni->size = 0;

	if (_gnutls_hello_ext_get_datum(session,
					GNUTLS_EXTENSION_SERVER_NAME, sni) < 0) {
		sni->data = NULL;
		sni->size = 0;
	}
}

static void get_alpn(gnutls_session_t session, gnutls_datum_t *alpn)
{
	alpn_ext_st *priv;
	gnutls_ext_priv_data_t epriv;

	alpn->data = NULL;
	alpn->size = 0;

	if (_gnutls_hello_ext_get_priv(session, GNUTLS_EXTENSION_ALPN,
				       &epriv) < 0)
		return;

	priv = epriv;
	if (priv->selected_protocol != NULL &&
	    priv->selected_protocol_size > 0) {
		alpn->data = priv->selected_protocol;
		alpn->size = priv->selected_protocol_size;
	}
}

int _gnutls_ticket_binding_capture(gnutls_session_t session,
				   ticket_binding_st *binding)
{
	gnutls_datum_t sni = { NULL, 0 };
	gnutls_datum_t alpn = { NULL, 0 };
	int ret;

	memset(binding, 0, sizeof(*binding));

	get_sni(session, &sni);
	get_alpn(session, &alpn);

	ret = copy_datum(&binding->sni, &sni);
	if (ret < 0) {
		gnutls_assert();
		goto error;
	}

	ret = copy_datum(&binding->alpn, &alpn);
	if (ret < 0) {
		gnutls_assert();
		goto error;
	}

	return 0;

error:
	_gnutls_ticket_binding_clear(binding);
	return ret;
}

void _gnutls_ticket_binding_clear(ticket_binding_st *binding)
{
	_gnutls_free_datum(&binding->sni);
	_gnutls_free_datum(&binding->alpn);
}

int _gnutls_ticket_binding_pack(const ticket_binding_st *binding,
				gnutls_buffer_st *ps)
{
	int ret;
	size_t start_pos, trailer_len;

	trailer_len = (2 + binding->sni.size) +
		      (2 + binding->alpn.size) + 1 + 2 + 1;

	start_pos = ps->length;

	ret = _gnutls_buffer_append_data_prefix16(ps, binding->sni.data,
						  binding->sni.size);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_data_prefix16(ps, binding->alpn.data,
						  binding->alpn.size);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_uint8(ps, TICKET_BINDING_VERSION);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_uint16(ps, trailer_len);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_append_uint8(ps, TICKET_BINDING_MARKER);
	if (ret < 0)
		return gnutls_assert_val(ret);

	if (ps->length - start_pos != trailer_len)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	return 0;
}

int _gnutls_ticket_binding_parse(gnutls_buffer_st *ps,
				 ticket_binding_st *binding)
{
	uint8_t version;
	uint16_t trailer_len;
	size_t trailer_start;
	int ret;

	memset(binding, 0, sizeof(*binding));

	/* No remaining bytes: a legacy packed session/ticket without the
	 * binding trailer. */
	if (ps->length == 0)
		return 0;

	/* The trailer, when present, always sits at the very end of the
	 * packed buffer and terminates with the fixed marker.  The total
	 * length occupies the two bytes immediately before the marker and
	 * the version byte the one before that.  A packed buffer which does
	 * not end in the marker predates bindings and is therefore treated
	 * as carrying no binding (legacy compatibility). */
	if (ps->length < 8 ||
	    ps->data[ps->length - 1] != TICKET_BINDING_MARKER)
		return 0;

	trailer_len = _gnutls_read_uint16(ps->data + ps->length - 3);
	if (trailer_len < 8 || (size_t)trailer_len > ps->length)
		return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);

	trailer_start = ps->length - trailer_len;

	version = ps->data[ps->length - 4];
	if (version != TICKET_BINDING_VERSION)
		return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);

	/* Position the buffer on the start of the trailer and consume it. */
	ps->data += trailer_start;
	ps->length = trailer_len;

	ret = _gnutls_buffer_pop_datum_prefix16(ps, &binding->sni);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_pop_datum_prefix16(ps, &binding->alpn);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_buffer_pop_uint8(ps, &version);
	if (ret < 0 || version != TICKET_BINDING_VERSION)
		return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);

	{
		uint16_t stored_len;

		ret = _gnutls_buffer_pop_uint16(ps, &stored_len);
		if (ret < 0 || stored_len != trailer_len)
			return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);
	}

	ret = _gnutls_buffer_pop_uint8(ps, &version);
	if (ret < 0 || version != TICKET_BINDING_MARKER)
		return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);

	if (ps->length != 0)
		return gnutls_assert_val(GNUTLS_E_PARSING_ERROR);

	/* The parsed data points into the caller's buffer; the caller is
	 * expected to consume it before releasing that buffer. */
	return 1;
}

static bool datum_equal_present(const gnutls_datum_t *a,
				const gnutls_datum_t *b)
{
	if (a->data == NULL || b->data == NULL)
		return false;

	if (a->size != b->size)
		return false;

	return memeq(a->data, b->data, a->size);
}

/* Match one fingerprint: an absent (NULL) fingerprint on either side
 * only matches when both sides are absent.
 */
static bool fingerprint_matches(const gnutls_datum_t *stored,
				const gnutls_datum_t *current)
{
	if (stored->data == NULL || stored->size == 0)
		return current->data == NULL || current->size == 0;

	if (current->data == NULL || current->size == 0)
		return false;

	return datum_equal_present(stored, current);
}

int _gnutls_ticket_binding_verify(gnutls_session_t session,
				  const ticket_binding_st *binding)
{
	gnutls_datum_t sni = { NULL, 0 };
	gnutls_datum_t alpn = { NULL, 0 };

	/* Legacy ticket without binding information: defer to the
	 * pre-existing resumption parameter checks. */
	if (_gnutls_ticket_binding_is_empty(binding))
		return 0;

	get_sni(session, &sni);
	get_alpn(session, &alpn);

	if (!fingerprint_matches(&binding->sni, &sni)) {
		_gnutls_handshake_log(
			"HSK[%p]: ticket rejected: SNI binding mismatch\n",
			session);
		return gnutls_assert_val(GNUTLS_E_INVALID_SESSION);
	}

	if (!fingerprint_matches(&binding->alpn, &alpn)) {
		_gnutls_handshake_log(
			"HSK[%p]: ticket rejected: ALPN binding mismatch\n",
			session);
		return gnutls_assert_val(GNUTLS_E_INVALID_SESSION);
	}

	return 0;
}

int _gnutls_ticket_binding_verify_resumed(gnutls_session_t session)
{
	return _gnutls_ticket_binding_verify(
		session, &session->internals.resumed_binding);
}

void _gnutls_ticket_binding_deinit_resumed(gnutls_session_t session)
{
	_gnutls_ticket_binding_clear(&session->internals.resumed_binding);
}
