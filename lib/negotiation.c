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
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "gnutls_int.h"
#include "errors.h"
#include "hash_int.h"
#include "negotiation.h"
#include "audit.h"

static void put_be16(uint8_t *dst, uint16_t value)
{
	dst[0] = (uint8_t)(value >> 8);
	dst[1] = (uint8_t)value;
}

static void put_be32(uint8_t *dst, uint32_t value)
{
	dst[0] = (uint8_t)(value >> 24);
	dst[1] = (uint8_t)(value >> 16);
	dst[2] = (uint8_t)(value >> 8);
	dst[3] = (uint8_t)value;
}

static void copy_text(char *dst, size_t dst_size, const char *src)
{
	if (dst_size == 0)
		return;
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	(void)snprintf(dst, dst_size, "%s", src);
}

static const char *role_name(gnutls_session_t session)
{
	return session->security_parameters.entity == GNUTLS_CLIENT ?
		       "client" :
		       "server";
}

static void compute_fingerprint(const negotiation_record_st *record,
				uint8_t fingerprint[GNUTLS_NEGOTIATION_FINGERPRINT_SIZE])
{
	uint8_t canonical[256];
	size_t offset = 0;
	static const char domain[] = "gnutls-negotiation-record-v1";
	int ret;

	memcpy(canonical + offset, domain, sizeof(domain) - 1);
	offset += sizeof(domain) - 1;

	put_be32(canonical + offset, record->protocol_version);
	offset += 4;
	put_be16(canonical + offset, record->cipher_suite);
	offset += 2;
	put_be32(canonical + offset, (uint32_t)record->cipher_algorithm);
	offset += 4;
	put_be32(canonical + offset, (uint32_t)record->mac_algorithm);
	offset += 4;
	put_be32(canonical + offset, (uint32_t)record->kx_algorithm);
	offset += 4;
	put_be16(canonical + offset, record->group_tls_id);
	offset += 2;
	put_be32(canonical + offset, record->signature_algorithm);
	offset += 4;
	canonical[offset++] = (uint8_t)record->compression;

	ret = _gnutls_hash_fast(GNUTLS_DIG_SHA256, canonical, offset,
				fingerprint);
	if (ret < 0)
		memset(fingerprint, 0, GNUTLS_NEGOTIATION_FINGERPRINT_SIZE);
}

static void fingerprint_hex(const uint8_t fingerprint[
				    GNUTLS_NEGOTIATION_FINGERPRINT_SIZE],
			    char hex[2 * GNUTLS_NEGOTIATION_FINGERPRINT_SIZE + 1])
{
	unsigned int i;

	for (i = 0; i < GNUTLS_NEGOTIATION_FINGERPRINT_SIZE; i++)
		(void)snprintf(hex + i * 2, 3, "%02x", fingerprint[i]);
	hex[2 * GNUTLS_NEGOTIATION_FINGERPRINT_SIZE] = '\0';
}

void _gnutls_negotiation_begin(gnutls_session_t session)
{
	negotiation_record_st *record = &session->internals.negotiation;
	unsigned int handshake_id = record->handshake_id + 1;

	memset(record, 0, sizeof(*record));
	record->state = GNUTLS_NEGOTIATION_EMPTY;
	record->role = session->security_parameters.entity;
	record->handshake_id = handshake_id;
	record->compression = 0;
}

void _gnutls_negotiation_reset_offers(gnutls_session_t session)
{
	session->internals.negotiation.offered_count = 0;
}

void _gnutls_negotiation_note_offer(gnutls_session_t session,
				    const uint8_t suite[2])
{
	negotiation_record_st *record = &session->internals.negotiation;
	uint16_t suite_id;

	if (suite == NULL || record->offered_count >=
				    GNUTLS_NEGOTIATION_MAX_OFFERS)
		return;

	suite_id = (uint16_t)((suite[0] << 8) | suite[1]);
	record->offered_suites[record->offered_count++] = suite_id;
}

void _gnutls_negotiation_note_offer_list(gnutls_session_t session,
					 const uint8_t *suites, size_t length)
{
	size_t i;

	_gnutls_negotiation_reset_offers(session);
	for (i = 0; i + 1 < length; i += 2)
		_gnutls_negotiation_note_offer(session, &suites[i]);
}

int _gnutls_negotiation_offer_contains(gnutls_session_t session,
				       uint16_t suite)
{
	const negotiation_record_st *record = &session->internals.negotiation;
	unsigned int i;

	for (i = 0; i < record->offered_count; i++) {
		if (record->offered_suites[i] == suite)
			return 1;
	}
	return 0;
}

static void fill_selected_parameters(negotiation_record_st *record,
				     const version_entry_st *vers,
				     const gnutls_cipher_suite_entry_st *cs,
				     const gnutls_group_entry_st *group,
				     unsigned int signature_algorithm)
{
	if (vers != NULL)
		record->protocol_version = (unsigned int)vers->id;

	if (cs != NULL) {
		record->cipher_suite = (uint16_t)((cs->id[0] << 8) | cs->id[1]);
		record->cipher_suite_name = cs->canonical_name;
		record->cipher_algorithm = (int)cs->block_algorithm;
		record->cipher_name = gnutls_cipher_get_name(cs->block_algorithm);
		record->mac_algorithm = (int)cs->mac_algorithm;
		record->mac_name = gnutls_mac_get_name(cs->mac_algorithm);
		record->kx_algorithm = (int)cs->kx_algorithm;
		record->kx_name = gnutls_kx_get_name(cs->kx_algorithm);
	}

	if (group != NULL) {
		record->group_tls_id = (uint16_t)group->tls_id;
		record->group_name = group->name;
	}

	if (signature_algorithm != (unsigned int)GNUTLS_SIGN_UNKNOWN) {
		record->signature_algorithm = signature_algorithm;
		record->signature_name =
			gnutls_sign_get_name((gnutls_sign_algorithm_t)
						     signature_algorithm);
	}

	compute_fingerprint(record, record->fingerprint);
}

static void emit_selection_event(gnutls_session_t session,
				 const char *event)
{
	const negotiation_record_st *record = &session->internals.negotiation;
	char fingerprint_hex_value[2 * GNUTLS_NEGOTIATION_FINGERPRINT_SIZE + 1];

	fingerprint_hex(record->fingerprint, fingerprint_hex_value);

	_gnutls_audit_log(
		session,
		"negotiation event=%s role=%s handshake=%u "
		"version=%u cipher_suite=0x%04x cipher_suite_name=%s "
		"cipher=%s mac=%s key_exchange=%s group=0x%04x group=%s "
		"signature=%u signature_name=%s compression=%u "
		"fingerprint=%s\n",
		event, role_name(session), record->handshake_id,
		record->protocol_version, record->cipher_suite,
		record->cipher_suite_name != NULL ? record->cipher_suite_name :
							 "unknown",
		record->cipher_name != NULL ? record->cipher_name : "unknown",
		record->mac_name != NULL ? record->mac_name : "unknown",
		record->kx_name != NULL ? record->kx_name : "unknown",
		record->group_tls_id,
		record->group_name != NULL ? record->group_name : "none",
		record->signature_algorithm,
		record->signature_name != NULL ? record->signature_name : "none",
		record->compression, fingerprint_hex_value);

	_gnutls_audit_new_context_with_data(
		"name", CRAU_STRING, "tls::negotiation",
		"tls::event", CRAU_STRING, event,
		"tls::protocol_version", CRAU_WORD,
		(long)record->protocol_version,
		"tls::cipher_suite", CRAU_WORD,
		(long)record->cipher_suite,
		"tls::cipher_suite_name", CRAU_STRING,
		record->cipher_suite_name != NULL ?
			record->cipher_suite_name :
			"unknown",
		"tls::group", CRAU_WORD, (long)record->group_tls_id,
		"tls::signature_algorithm", CRAU_WORD,
		(long)record->signature_algorithm,
		"negotiation::fingerprint", CRAU_BLOB,
		record->fingerprint,
		(unsigned long)GNUTLS_NEGOTIATION_FINGERPRINT_SIZE, NULL);
	gnutls_audit_pop_context();
}

void _gnutls_negotiation_selected(gnutls_session_t session,
				  const version_entry_st *vers,
				  const gnutls_cipher_suite_entry_st *cs)
{
	negotiation_record_st *record = &session->internals.negotiation;
	const gnutls_group_entry_st *group = session->security_parameters.grp;
	int signature_algorithm = gnutls_sign_algorithm_get(session);

	if (record->state == GNUTLS_NEGOTIATION_REJECTED)
		return;

	record->state = GNUTLS_NEGOTIATION_SELECTED;
	record->role = session->security_parameters.entity;
	fill_selected_parameters(record, vers, cs, group,
				 (unsigned int)signature_algorithm);
	emit_selection_event(session, "selected");
}

void _gnutls_negotiation_complete(gnutls_session_t session)
{
	negotiation_record_st *record = &session->internals.negotiation;
	const version_entry_st *vers = get_version(session);
	const gnutls_cipher_suite_entry_st *cs =
		session->security_parameters.cs;
	const gnutls_group_entry_st *group = session->security_parameters.grp;
	int signature_algorithm = gnutls_sign_algorithm_get(session);

	if (record->state == GNUTLS_NEGOTIATION_REJECTED)
		return;

	if (record->cipher_suite == 0 && cs != NULL)
		fill_selected_parameters(record, vers, cs, group,
					 (unsigned int)signature_algorithm);
	else
		fill_selected_parameters(record, vers, NULL, group,
					 (unsigned int)signature_algorithm);

	record->state = GNUTLS_NEGOTIATION_SELECTED;
	emit_selection_event(session, "completed");
}

void _gnutls_negotiation_reject(gnutls_session_t session,
			       const char *parameter,
			       const char *expected,
			       const char *observed, int error_code,
			       const char *reason)
{
	negotiation_record_st *record = &session->internals.negotiation;

	record->state = GNUTLS_NEGOTIATION_REJECTED;
	record->role = session->security_parameters.entity;
	record->error_code = error_code;
	copy_text(record->parameter, sizeof(record->parameter), parameter);
	copy_text(record->expected_value, sizeof(record->expected_value),
		  expected);
	copy_text(record->observed_value, sizeof(record->observed_value),
		  observed);
	copy_text(record->reason, sizeof(record->reason), reason);

	_gnutls_audit_log(
		session,
		"negotiation event=rejected role=%s handshake=%u "
		"parameter=%s expected=%s observed=%s error=%d reason=%s\n",
		role_name(session), record->handshake_id,
		record->parameter[0] != '\0' ? record->parameter : "unknown",
		record->expected_value[0] != '\0' ? record->expected_value :
							 "unknown",
		record->observed_value[0] != '\0' ? record->observed_value :
							 "unknown",
		error_code,
		record->reason[0] != '\0' ? record->reason : "negotiation check failed");
}

void _gnutls_negotiation_failure(gnutls_session_t session, int error_code)
{
	negotiation_record_st *record = &session->internals.negotiation;
	char fingerprint_hex_value[2 * GNUTLS_NEGOTIATION_FINGERPRINT_SIZE + 1];

	if (record->state == GNUTLS_NEGOTIATION_REJECTED ||
	    record->state != GNUTLS_NEGOTIATION_SELECTED)
		return;

	record->state = GNUTLS_NEGOTIATION_REJECTED;
	record->error_code = error_code;
	copy_text(record->parameter, sizeof(record->parameter),
		  "handshake.negotiation");
	copy_text(record->expected_value, sizeof(record->expected_value),
		  "authenticated and consistent negotiation");
	snprintf(record->observed_value, sizeof(record->observed_value),
		  "%s", gnutls_strerror(error_code));
	copy_text(record->reason, sizeof(record->reason),
		  gnutls_strerror(error_code));
	fingerprint_hex(record->fingerprint, fingerprint_hex_value);

	_gnutls_audit_log(
		session,
		"negotiation event=rejected role=%s handshake=%u "
		"parameter=%s expected=%s observed=%s error=%d reason=%s "
		"version=%u cipher_suite=0x%04x cipher_suite_name=%s "
		"group=0x%04x group=%s fingerprint=%s\n",
		role_name(session), record->handshake_id,
		record->parameter, record->expected_value,
		record->observed_value, error_code, record->reason,
		record->protocol_version, record->cipher_suite,
		record->cipher_suite_name != NULL ? record->cipher_suite_name :
							 "unknown",
		record->group_tls_id,
		record->group_name != NULL ? record->group_name : "none",
		fingerprint_hex_value);
}
