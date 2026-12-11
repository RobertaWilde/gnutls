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

#ifndef GNUTLS_LIB_NEGOTIATION_H
#define GNUTLS_LIB_NEGOTIATION_H

#include "gnutls_int.h"

void _gnutls_negotiation_begin(gnutls_session_t session);
void _gnutls_negotiation_reset_offers(gnutls_session_t session);
void _gnutls_negotiation_note_offer(gnutls_session_t session,
				    const uint8_t suite[2]);
void _gnutls_negotiation_note_offer_list(gnutls_session_t session,
					 const uint8_t *suites,
					 size_t length);
int _gnutls_negotiation_offer_contains(gnutls_session_t session,
				       uint16_t suite);

void _gnutls_negotiation_selected(gnutls_session_t session,
				 const version_entry_st *vers,
				 const gnutls_cipher_suite_entry_st *cs);
void _gnutls_negotiation_complete(gnutls_session_t session);

void _gnutls_negotiation_reject(gnutls_session_t session,
				const char *parameter,
				const char *expected,
				const char *observed,
				int error_code,
				const char *reason);
void _gnutls_negotiation_failure(gnutls_session_t session, int error_code);

#endif /* GNUTLS_LIB_NEGOTIATION_H */
