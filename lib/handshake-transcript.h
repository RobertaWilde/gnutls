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

#ifndef GNUTLS_LIB_HANDSHAKE_TRANSCRIPT_H
#define GNUTLS_LIB_HANDSHAKE_TRANSCRIPT_H

#include "gnutls_int.h"

#define GNUTLS_HANDSHAKE_TRANSCRIPT_DIR_SENT 0
#define GNUTLS_HANDSHAKE_TRANSCRIPT_DIR_RECV 1

typedef struct handshake_transcript_message_st {
	uint32_t offset;
	uint32_t length;
	gnutls_handshake_description_t type;
	unsigned int direction;
} handshake_transcript_message_st;

struct handshake_transcript_st;

int _gnutls_handshake_transcript_start(gnutls_session_t session);
void _gnutls_handshake_transcript_reset(gnutls_session_t session);
void _gnutls_handshake_transcript_deinit(gnutls_session_t session);

int _gnutls_handshake_transcript_add(gnutls_session_t session,
				     gnutls_handshake_description_t type,
				     unsigned int direction, size_t offset,
				     size_t length);
int _gnutls_handshake_transcript_truncate(gnutls_session_t session,
					  size_t length);

int _gnutls_handshake_transcript_validate(gnutls_session_t session);
void _gnutls_handshake_transcript_mark_mismatch(
	gnutls_session_t session,
	gnutls_handshake_transcript_status_t status);

#endif /* GNUTLS_LIB_HANDSHAKE_TRANSCRIPT_H */
