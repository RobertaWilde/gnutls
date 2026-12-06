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

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gnutls/gnutls.h>
#include "../lib/gnutls_int.h"
#include "../lib/handshake-transcript.h"
#include "../lib/num.h"
#include "../lib/str.h"
#include "cert-common.h"
#include "eagain-common.h"
#include "utils.h"

const char *side;

static void tls_log_func(int level, const char *str)
{
	fprintf(stderr, "%s|<%d>| %s", side, level, str);
}

static void buffer_reset(gnutls_session_t session)
{
	gnutls_buffer_st *buffer = &session->internals.handshake_hash_buffer;

	buffer->length = 0;
	buffer->data = buffer->allocd;
}

static void make_message(uint8_t *data, size_t *length,
			 gnutls_handshake_description_t type, size_t body_size,
			 uint8_t seed)
{
	size_t i;

	data[0] = type;
	_gnutls_write_uint24(body_size, &data[1]);
	for (i = 0; i < body_size; i++)
		data[4 + i] = seed + i;
	*length = body_size + TLS_HANDSHAKE_HEADER_SIZE;
}

static void append_and_record(gnutls_session_t session,
			      gnutls_handshake_description_t type,
			      const uint8_t *data, size_t length)
{
	gnutls_buffer_st *buffer = &session->internals.handshake_hash_buffer;
	size_t old_length = buffer->length;
	int ret;

	ret = _gnutls_buffer_append_data(buffer, data, length);
	if (ret < 0)
		fail("append failed: %s\n", gnutls_strerror(ret));

	ret = _gnutls_handshake_transcript_add(
		session, type, GNUTLS_HANDSHAKE_TRANSCRIPT_DIR_SENT,
		old_length, length);
	if (ret < 0)
		fail("transcript add failed: %s\n", gnutls_strerror(ret));
}

static void reconstruct(gnutls_session_t session, const uint8_t *data,
			size_t length)
{
	int ret;

	buffer_reset(session);
	ret = _gnutls_buffer_append_data(
		&session->internals.handshake_hash_buffer, data, length);
	if (ret < 0)
		fail("reconstruct failed: %s\n", gnutls_strerror(ret));
}

static void expect_mismatch(gnutls_session_t session,
			    gnutls_handshake_transcript_status_t expected,
			    unsigned int expected_message)
{
	gnutls_handshake_transcript_info_t info;
	int ret;

	ret = _gnutls_handshake_transcript_validate(session);
	if (ret != GNUTLS_E_ERROR_IN_FINISHED_PACKET)
		fail("expected transcript rejection, got %s\n",
		     gnutls_strerror(ret));

	ret = gnutls_session_get_handshake_transcript_info(session, &info);
	if (ret < 0)
		fail("could not get transcript info: %s\n",
		     gnutls_strerror(ret));

	if (info.comparison_result != expected)
		fail("unexpected comparison result %d, expected %d\n",
		     info.comparison_result, expected);
	if (info.mismatch_message != expected_message)
		fail("unexpected mismatch message %u, expected %u\n",
		     info.mismatch_message, expected_message);
	if (info.mismatch_offset >= info.seen_bytes)
		fail("mismatch offset %u outside transcript\n",
		     info.mismatch_offset);
}

static void test_boundaries(void)
{
	gnutls_session_t session;
	uint8_t msg1[64], msg2[64], msg3[64];
	uint8_t reordered[192], missing[192], duplicate[192], content[192];
	uint8_t all[192];
	uint8_t changed_digest[GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE];
	gnutls_datum_t expected;
	gnutls_handshake_transcript_info_t info;
	size_t len1, len2, len3;
	int ret;

	gnutls_init(&session, GNUTLS_CLIENT);

	make_message(msg1, &len1, GNUTLS_HANDSHAKE_SERVER_HELLO, 11, 0x11);
	make_message(msg2, &len2, GNUTLS_HANDSHAKE_CERTIFICATE_PKT, 17, 0x22);
	make_message(msg3, &len3, GNUTLS_HANDSHAKE_FINISHED, 13, 0x33);

	memcpy(all, msg1, len1);
	memcpy(all + len1, msg2, len2);
	memcpy(all + len1 + len2, msg3, len3);

	buffer_reset(session);
	_gnutls_handshake_transcript_start(session);
	append_and_record(session, GNUTLS_HANDSHAKE_SERVER_HELLO, msg1, len1);
	append_and_record(session, GNUTLS_HANDSHAKE_CERTIFICATE_PKT, msg2, len2);
	append_and_record(session, GNUTLS_HANDSHAKE_FINISHED, msg3, len3);

	reconstruct(session, all, len1 + len2 + len3);
	ret = _gnutls_handshake_transcript_validate(session);
	if (ret < 0)
		fail("baseline transcript was rejected: %s\n",
		     gnutls_strerror(ret));

	memcpy(reordered, msg2, len2);
	memcpy(reordered + len2, msg1, len1);
	memcpy(reordered + len2 + len1, msg3, len3);
	reconstruct(session, reordered, len1 + len2 + len3);
	expect_mismatch(session, GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_REORDER,
			0);

	memcpy(missing, msg1, len1);
	memcpy(missing + len1, msg3, len3);
	reconstruct(session, missing, len1 + len3);
	expect_mismatch(session, GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_MISSING,
			1);

	memcpy(duplicate, msg1, len1);
	memcpy(duplicate + len1, msg2, len2);
	memcpy(duplicate + len1 + len2, msg2, len2);
	memcpy(duplicate + len1 + 2 * len2, msg3, len3);
	reconstruct(session, duplicate, len1 + 2 * len2 + len3);
	expect_mismatch(session,
			GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DUPLICATE, 2);

	memcpy(content, all, sizeof(all));
	content[len1 + TLS_HANDSHAKE_HEADER_SIZE + 3] ^= 0x80;
	reconstruct(session, content, len1 + len2 + len3);
	expect_mismatch(session, GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_CONTENT,
			1);

	reconstruct(session, all, len1 + len2 + len3);
	ret = gnutls_session_get_handshake_transcript_info(session, &info);
	if (ret < 0)
		fail("could not get transcript info: %s\n",
		     gnutls_strerror(ret));

	memcpy(changed_digest, info.digest, sizeof(changed_digest));
	expected.data = changed_digest;
	expected.size = sizeof(changed_digest);
	ret = gnutls_session_verify_handshake_transcript(session, &expected,
							 &info);
	if (ret < 0)
		fail("valid transcript digest was rejected: %s\n",
		     gnutls_strerror(ret));

	expected.size = GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE - 1;
	ret = gnutls_session_verify_handshake_transcript(session, &expected,
							 &info);
	if (ret != GNUTLS_E_UNEXPECTED_PACKET_LENGTH)
		fail("short digest returned %s\n", gnutls_strerror(ret));
	if (info.comparison_result !=
	    GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DIGEST_LENGTH)
		fail("short digest did not set a length mismatch\n");

	expected.size = GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE;
	changed_digest[0] ^= 0x80;
	expected.data = changed_digest;
	reconstruct(session, all, len1 + len2 + len3);
	info.comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_UNCHECKED;
	_gnutls_handshake_transcript_validate(session);
	ret = gnutls_session_verify_handshake_transcript(session, &expected,
							 &info);
	if (ret != GNUTLS_E_ERROR_IN_FINISHED_PACKET)
		fail("changed digest returned %s\n", gnutls_strerror(ret));
	if (info.comparison_result !=
	    GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_CONTENT)
		fail("changed digest did not set a content mismatch\n");

	gnutls_deinit(session);
}

static void test_handshake(const char *priority)
{
	gnutls_certificate_credentials_t server_cred, client_cred;
	gnutls_session_t server, client;
	gnutls_handshake_transcript_info_t sinfo, cinfo;
	gnutls_datum_t expected;
	int sret = GNUTLS_E_AGAIN;
	int cret = GNUTLS_E_AGAIN;
	int ret;

	success("handshake %s\n", priority);

	gnutls_certificate_allocate_credentials(&server_cred);
	gnutls_certificate_set_x509_key_mem(server_cred, &server_cert,
					    &server_key, GNUTLS_X509_FMT_PEM);
	gnutls_certificate_allocate_credentials(&client_cred);
	gnutls_certificate_set_x509_trust_mem(client_cred, &ca_cert,
					      GNUTLS_X509_FMT_PEM);

	gnutls_init(&server, GNUTLS_SERVER);
	gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE, server_cred);
	gnutls_priority_set_direct(server, priority, NULL);
	gnutls_transport_set_push_function(server, server_push);
	gnutls_transport_set_pull_function(server, server_pull);
	gnutls_transport_set_ptr(server, server);

	gnutls_init(&client, GNUTLS_CLIENT);
	gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE, client_cred);
	gnutls_priority_set_direct(client, priority, NULL);
	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_ptr(client, client);

	HANDSHAKE(client, server);

	ret = gnutls_session_get_handshake_transcript_info(client, &cinfo);
	if (ret < 0)
		fail("client transcript info failed: %s\n",
		     gnutls_strerror(ret));
	ret = gnutls_session_get_handshake_transcript_info(server, &sinfo);
	if (ret < 0)
		fail("server transcript info failed: %s\n",
		     gnutls_strerror(ret));

	if (cinfo.comparison_result != GNUTLS_HANDSHAKE_TRANSCRIPT_MATCH ||
	    sinfo.comparison_result != GNUTLS_HANDSHAKE_TRANSCRIPT_MATCH)
		fail("handshake did not produce matching transcript records\n");
	if (cinfo.digest_size != GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE ||
	    sinfo.digest_size != GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE)
		fail("unexpected transcript digest size\n");
	if (!memeq(cinfo.digest, sinfo.digest, cinfo.digest_size))
		fail("client and server transcript digests differ\n");
	if (cinfo.seen_messages == 0 || sinfo.seen_messages == 0)
		fail("transcript did not record any messages\n");

	expected.data = sinfo.digest;
	expected.size = sinfo.digest_size - 1;
	ret = gnutls_session_verify_handshake_transcript(client, &expected,
							 &cinfo);
	if (ret != GNUTLS_E_UNEXPECTED_PACKET_LENGTH)
		fail("short server digest returned %s\n", gnutls_strerror(ret));
	if (cinfo.comparison_result !=
	    GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DIGEST_LENGTH)
		fail("short server digest did not set a length mismatch\n");

	expected.size = sinfo.digest_size;
	ret = gnutls_session_verify_handshake_transcript(client, &expected,
							 &cinfo);
	if (ret < 0)
		fail("client rejected server transcript digest: %s\n",
		     gnutls_strerror(ret));

	expected.data = cinfo.digest;
	expected.size = cinfo.digest_size;
	ret = gnutls_session_verify_handshake_transcript(server, &expected,
							 &sinfo);
	if (ret < 0)
		fail("server rejected client transcript digest: %s\n",
		     gnutls_strerror(ret));

	gnutls_deinit(client);
	gnutls_deinit(server);
	gnutls_certificate_free_credentials(client_cred);
	gnutls_certificate_free_credentials(server_cred);
}

void doit(void)
{
	global_init();
	gnutls_global_set_log_function(tls_log_func);
	if (debug)
		gnutls_global_set_log_level(6);

	test_handshake("NORMAL");
	test_handshake("NORMAL:-VERS-TLS1.3");
	test_boundaries();

	gnutls_global_deinit();
}
