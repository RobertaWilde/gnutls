/*
 * Copyright (C) 2026 Free Software Foundation, Inc.
 *
 * This file is part of GnuTLS.
 *
 * GnuTLS is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * GnuTLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with GnuTLS.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <gnutls/gnutls.h>
#include "../lib/gnutls_int.h"
#include "../lib/handshake-transcript.h"
#include "../lib/num.h"
#include "../lib/str.h"
#include "utils.h"

#define ITERATIONS 10000
#define MESSAGES 8
#define BODY_SIZE 512
#define TIME_LIMIT_MS 500.0

static double elapsed_ms(const struct timespec *start,
			 const struct timespec *end)
{
	return (end->tv_sec - start->tv_sec) * 1000.0 +
	       (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

static void make_message(uint8_t *data, size_t *length,
			 gnutls_handshake_description_t type, uint8_t seed)
{
	size_t i;

	data[0] = type;
	_gnutls_write_uint24(BODY_SIZE, &data[1]);
	for (i = 0; i < BODY_SIZE; i++)
		data[TLS_HANDSHAKE_HEADER_SIZE + i] = seed + i;
	*length = TLS_HANDSHAKE_HEADER_SIZE + BODY_SIZE;
}

void doit(void)
{
	gnutls_session_t session;
	uint8_t messages[MESSAGES][TLS_HANDSHAKE_HEADER_SIZE + BODY_SIZE];
	size_t lengths[MESSAGES];
	const gnutls_handshake_description_t types[MESSAGES] = {
		GNUTLS_HANDSHAKE_SERVER_HELLO,
		GNUTLS_HANDSHAKE_CERTIFICATE_PKT,
		GNUTLS_HANDSHAKE_CERTIFICATE_STATUS,
		GNUTLS_HANDSHAKE_SERVER_KEY_EXCHANGE,
		GNUTLS_HANDSHAKE_CERTIFICATE_REQUEST,
		GNUTLS_HANDSHAKE_SERVER_HELLO_DONE,
		GNUTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE,
		GNUTLS_HANDSHAKE_FINISHED,
	};
	struct timespec start, end;
	double total;
	unsigned int i;
	int ret;

	global_init();
	gnutls_init(&session, GNUTLS_CLIENT);

	for (i = 0; i < MESSAGES; i++)
		make_message(messages[i], &lengths[i], types[i],
			     (uint8_t)(i * 19 + 7));

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (i = 0; i < ITERATIONS; i++) {
		gnutls_buffer_st *buffer =
			&session->internals.handshake_hash_buffer;
		unsigned int j;

		buffer->length = 0;
		buffer->data = buffer->allocd;
		ret = _gnutls_handshake_transcript_start(session);
		if (ret < 0)
			fail("could not start transcript: %s\n",
			     gnutls_strerror(ret));

		for (j = 0; j < MESSAGES; j++) {
			size_t old_length = buffer->length;

			ret = _gnutls_buffer_append_data(buffer, messages[j],
							 lengths[j]);
			if (ret < 0)
				fail("could not append transcript: %s\n",
				     gnutls_strerror(ret));
			ret = _gnutls_handshake_transcript_add(
				session,
				(gnutls_handshake_description_t)messages[j][0],
				GNUTLS_HANDSHAKE_TRANSCRIPT_DIR_SENT,
				old_length, lengths[j]);
			if (ret < 0)
				fail("could not record transcript: %s\n",
				     gnutls_strerror(ret));
		}

		ret = _gnutls_handshake_transcript_validate(session);
		if (ret < 0)
			fail("could not validate transcript: %s\n",
			     gnutls_strerror(ret));
	}
	clock_gettime(CLOCK_MONOTONIC, &end);

	total = elapsed_ms(&start, &end);
	printf("%d handshake transcripts in %.1f ms (limit %.1f ms)\n",
	       ITERATIONS, total, TIME_LIMIT_MS);
	if (total > TIME_LIMIT_MS)
		fail("transcript digest overhead exceeded the limit\n");

	gnutls_deinit(session);
	gnutls_global_deinit();
}
