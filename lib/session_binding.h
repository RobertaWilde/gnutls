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

/* This file implements binding of session tickets to the SNI and ALPN
 * values that were negotiated when the ticket (or the session state it
 * protects) was issued.  A ticket is only allowed to resume the session
 * when every fingerprint stored in the ticket matches the values of the
 * connection attempting resumption.  Tickets that predate this binding
 * information, and therefore carry no fingerprints, are left to the
 * pre-existing resumption checks for backwards compatibility.
 */

#ifndef GNUTLS_LIB_SESSION_BINDING_H
#define GNUTLS_LIB_SESSION_BINDING_H

#include "gnutls_int.h"

/* Wire format version of the optional binding trailer. */
#define TICKET_BINDING_VERSION 1

/* Fixed last byte of the binding trailer, allowing O(1) detection and
 * unambiguous distinction from legacy packed session data. */
#define TICKET_BINDING_MARKER 0xbd

/* Returns true (1) when the binding structure does not contain any
 * fingerprint, i.e. the ticket was issued before bindings existed.
 */
bool _gnutls_ticket_binding_is_empty(const ticket_binding_st *binding);

/* Collect the SNI and ALPN fingerprints currently associated with the
 * session into @binding.  The returned data must be released with
 * _gnutls_ticket_binding_clear().
 */
int _gnutls_ticket_binding_capture(gnutls_session_t session,
				   ticket_binding_st *binding);

void _gnutls_ticket_binding_clear(ticket_binding_st *binding);

/* Append / parse the self-delimiting binding trailer.
 * _gnutls_ticket_binding_parse() returns:
 *   1  - a binding trailer was present and parsed
 *   0  - no binding trailer was present (legacy ticket/session state),
 *        including buffers that simply do not end in the binding marker
 *   <0 - malformed binding information
 */
int _gnutls_ticket_binding_pack(const ticket_binding_st *binding,
				gnutls_buffer_st *ps);
int _gnutls_ticket_binding_parse(gnutls_buffer_st *ps,
				 ticket_binding_st *binding);

/* Compare every fingerprint stored in @binding against the SNI and ALPN
 * values of @session.  Returns 0 on a match, GNUTLS_E_INVALID_SESSION on
 * a mismatch and GNUTLS_E_INTERNAL_ERROR on allocation failures.
 * An empty binding is always accepted (legacy ticket compatibility).
 */
int _gnutls_ticket_binding_verify(gnutls_session_t session,
				  const ticket_binding_st *binding);

/* Verify the SNI/ALPN binding stored in the session data most recently
 * unpacked into @session.  Returns 0 when the binding matches (or when
 * the session data carried no binding, i.e. a legacy ticket).
 */
int _gnutls_ticket_binding_verify_resumed(gnutls_session_t session);

/* Release the binding state kept in the session. */
void _gnutls_ticket_binding_deinit_resumed(gnutls_session_t session);

#endif /* GNUTLS_LIB_SESSION_BINDING_H */
