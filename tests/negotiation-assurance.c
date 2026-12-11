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
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <string.h>

#include <gnutls/gnutls.h>

#include "utils.h"
#include "cert-common.h"

const char *side = "negotiation-assurance";

#define AUDIT_CAP (2 * 1024 * 1024)
static char audit_text[AUDIT_CAP];
static size_t audit_length;

static void audit_log_callback(gnutls_session_t session, const char *message)
{
	size_t message_length;

	(void)session;
	if (message == NULL)
		return;

	message_length = strlen(message);
	if (audit_length + message_length + 1 < AUDIT_CAP) {
		memcpy(audit_text + audit_length, message, message_length);
		audit_length += message_length;
		audit_text[audit_length] = '\0';
	}
}

static void audit_reset(void)
{
	audit_length = 0;
	audit_text[0] = '\0';
}

static int audit_contains(const char *needle)
{
	return strstr(audit_text, needle) != NULL;
}

static int audit_last_field(const char *key, char *output, size_t output_size)
{
	const char *cursor = audit_text;
	const char *found = NULL;
	size_t key_length = strlen(key);
	const char *value;
	size_t length = 0;

	while ((cursor = strstr(cursor, key)) != NULL) {
		found = cursor;
		cursor += key_length;
	}

	if (found == NULL || output_size == 0)
		return -1;

	value = found + key_length;
	while (*value != '\0' && *value != ' ' && *value != '\n' &&
	       length + 1 < output_size)
		output[length++] = *value++;
	output[length] = '\0';
	return 0;
}

enum tamper_mode {
	TAMPER_NONE = 0,
	TAMPER_UNKNOWN_SUITE = 1,
	TAMPER_WEAK_SUITE = 2
};

static unsigned int tamper_mode;
static unsigned int tamper_seen;

/*
 * The memory transport places one plaintext ServerHello record in the
 * server-to-client buffer.  Locate the two cipher-suite bytes after the
 * fixed version/random fields and the variable session ID.
 */
static void tamper_server_hello(unsigned char *record, size_t length)
{
	unsigned int session_id_length;
	size_t cipher_suite_offset;

	if (tamper_mode == TAMPER_NONE || tamper_seen != 0)
		return;
	if (length < 48 || record[0] != 22)
		return;
	if (record[5] != GNUTLS_HANDSHAKE_SERVER_HELLO)
		return;

	session_id_length = record[43];
	cipher_suite_offset = 44u + session_id_length;
	if (cipher_suite_offset + 1 >= length)
		return;

	tamper_seen = 1;
	if (tamper_mode == TAMPER_UNKNOWN_SUITE) {
		record[cipher_suite_offset] = 0xff;
		record[cipher_suite_offset + 1] = 0xff;
	} else if (tamper_mode == TAMPER_WEAK_SUITE) {
		/* TLS_RSA_WITH_3DES_EDE_CBC_SHA, explicitly enabled below. */
		record[cipher_suite_offset] = 0x00;
		record[cipher_suite_offset + 1] = 0x0a;
	}
}

#define SERVER_PUSH_ADD                                    \
	tamper_server_hello(                                \
		(unsigned char *)(to_client + to_client_len - len), len);

#include "eagain-common.h"

typedef struct negotiation_run_st {
	int client_result;
	int server_result;
	char client_suite[128];
	char server_suite[128];
	char protocol[32];
	char group[64];
	char fingerprint[65];
	unsigned int tamper_seen;
} negotiation_run_t;

static void copy_string(char *output, size_t output_size, const char *value)
{
	if (output_size == 0)
		return;
	if (value == NULL) {
		output[0] = '\0';
		return;
	}
	(void)snprintf(output, output_size, "%s", value);
}

static int run_pair(const char *client_priority,
		    const char *server_priority,
		    const gnutls_datum_t *server_random,
		    unsigned int tamper, int expected_client_error,
		    negotiation_run_t *result)
{
	gnutls_certificate_credentials_t server_credentials = NULL;
	gnutls_certificate_credentials_t client_credentials = NULL;
	gnutls_session_t server = NULL;
	gnutls_session_t client = NULL;
	int sret = GNUTLS_E_AGAIN;
	int cret = GNUTLS_E_AGAIN;
	int ret;

	memset(result, 0, sizeof(*result));
	tamper_mode = tamper;
	tamper_seen = 0;
	audit_reset();
	reset_buffers();

	global_init();
	gnutls_global_set_audit_log_function(audit_log_callback);

	ret = gnutls_certificate_allocate_credentials(&server_credentials);
	if (ret < 0)
		fail("server credentials allocation: %s\n",
		     gnutls_strerror(ret));
	ret = gnutls_certificate_set_x509_key_mem(
		server_credentials, &server_cert, &server_key,
		GNUTLS_X509_FMT_PEM);
	if (ret < 0)
		fail("server key set: %s\n", gnutls_strerror(ret));

	ret = gnutls_certificate_allocate_credentials(&client_credentials);
	if (ret < 0)
		fail("client credentials allocation: %s\n",
		     gnutls_strerror(ret));
	ret = gnutls_certificate_set_x509_trust_mem(
		client_credentials, &ca3_cert, GNUTLS_X509_FMT_PEM);
	if (ret < 0)
		fail("client trust set: %s\n", gnutls_strerror(ret));

	ret = gnutls_init(&server, GNUTLS_SERVER);
	if (ret < 0)
		fail("server init: %s\n", gnutls_strerror(ret));
	ret = gnutls_priority_set_direct(server, server_priority, NULL);
	if (ret < 0)
		fail("server priority %s: %s\n", server_priority,
		     gnutls_strerror(ret));
	ret = gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE,
				     server_credentials);
	if (ret < 0)
		fail("server credentials set: %s\n", gnutls_strerror(ret));
	if (server_random != NULL) {
		ret = gnutls_handshake_set_random(server, server_random);
		if (ret < 0)
			fail("server random set: %s\n", gnutls_strerror(ret));
	}
	gnutls_transport_set_push_function(server, server_push);
	gnutls_transport_set_pull_function(server, server_pull);
	gnutls_transport_set_ptr(server, server);

	ret = gnutls_init(&client, GNUTLS_CLIENT);
	if (ret < 0)
		fail("client init: %s\n", gnutls_strerror(ret));
	ret = gnutls_priority_set_direct(client, client_priority, NULL);
	if (ret < 0)
		fail("client priority %s: %s\n", client_priority,
		     gnutls_strerror(ret));
	ret = gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE,
				     client_credentials);
	if (ret < 0)
		fail("client credentials set: %s\n", gnutls_strerror(ret));
	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_ptr(client, client);

	HANDSHAKE_EXPECT(client, server, expected_client_error, -1);

	result->client_result = cret;
	result->server_result = sret;
	result->tamper_seen = tamper_seen;
	copy_string(result->client_suite, sizeof(result->client_suite),
		    gnutls_ciphersuite_get(client));
	copy_string(result->server_suite, sizeof(result->server_suite),
		    gnutls_ciphersuite_get(server));
	copy_string(result->protocol, sizeof(result->protocol),
		    gnutls_protocol_get_name(
			    gnutls_protocol_get_version(client)));
	copy_string(result->group, sizeof(result->group),
		    gnutls_group_get_name(gnutls_group_get(client)));
	(void)audit_last_field("fingerprint=", result->fingerprint,
			       sizeof(result->fingerprint));

	gnutls_deinit(client);
	gnutls_deinit(server);
	gnutls_certificate_free_credentials(client_credentials);
	gnutls_certificate_free_credentials(server_credentials);
	gnutls_global_deinit();
	reset_buffers();

	return 0;
}

static void test_deterministic_selection(void)
{
	static const char *priority =
		"NONE:+VERS-TLS1.2:+AES-128-GCM:+3DES-CBC:+MAC-ALL:"
		"+SHA1:+SHA256:+SIGN-ALL:+RSA:+COMP-NULL";
	negotiation_run_t first;
	negotiation_run_t second;

	success("deterministic negotiation with strong and weak candidates\n");

	run_pair(priority, priority, NULL, TAMPER_NONE, 0, &first);
	run_pair(priority, priority, NULL, TAMPER_NONE, 0, &second);

	if (first.client_result != 0 || first.server_result != 0)
		fail("first handshake failed: client=%s server=%s\n",
		     gnutls_strerror(first.client_result),
		     gnutls_strerror(first.server_result));
	if (second.client_result != 0 || second.server_result != 0)
		fail("second handshake failed: client=%s server=%s\n",
		     gnutls_strerror(second.client_result),
		     gnutls_strerror(second.server_result));

	if (strcmp(first.client_suite, "TLS_RSA_WITH_AES_128_GCM_SHA256") !=
	    0)
		fail("unexpected first suite: %s\n", first.client_suite);
	if (strcmp(second.client_suite, first.client_suite) != 0 ||
	    strcmp(second.server_suite, first.server_suite) != 0 ||
	    strcmp(second.protocol, first.protocol) != 0 ||
	    strcmp(second.fingerprint, first.fingerprint) != 0)
		fail("same configuration produced different negotiation: "
		     "first=%s/%s/%s/%s second=%s/%s/%s/%s\n",
		     first.protocol, first.client_suite, first.group,
		     first.fingerprint, second.protocol, second.client_suite,
		     second.group, second.fingerprint);

	if (first.fingerprint[0] == '\0')
		fail("negotiation audit record did not include a fingerprint\n");
	if (!audit_contains("negotiation event=completed") ||
	    !audit_contains("cipher_suite=0x009c"))
		fail("completed negotiation audit record is incomplete\n");
}

static void test_forged_unknown_suite_rejected(void)
{
	static const char *priority =
		"NONE:+VERS-TLS1.2:+AES-128-GCM:+3DES-CBC:+MAC-ALL:"
		"+SHA1:+SHA256:+SIGN-ALL:+RSA:+COMP-NULL";
	negotiation_run_t run;

	success("forged unknown cipher suite is rejected and located\n");

	run_pair(priority, priority, NULL, TAMPER_UNKNOWN_SUITE,
		 GNUTLS_E_UNKNOWN_CIPHER_SUITE, &run);

	if (run.tamper_seen == 0)
		fail("test transport did not modify a ServerHello\n");
	if (run.client_result != GNUTLS_E_UNKNOWN_CIPHER_SUITE)
		fail("unexpected client error: %s\n",
		     gnutls_strerror(run.client_result));
	if (!audit_contains("negotiation event=rejected") ||
	    !audit_contains("parameter=cipher_suite") ||
	    !audit_contains("observed=0xffff"))
		fail("rejection was not attributed to cipher_suite=0xffff: %s\n",
		     audit_text);
}

static void test_downgraded_weak_suite_is_audited(void)
{
	static const char *priority =
		"NONE:+VERS-TLS1.2:+AES-128-GCM:+3DES-CBC:+MAC-ALL:"
		"+SHA1:+SHA256:+SIGN-ALL:+RSA:+COMP-NULL";
	negotiation_run_t run;

	success("downgrade to enabled weak suite is bound to its parameter\n");

	run_pair(priority, priority, NULL, TAMPER_WEAK_SUITE, -1, &run);

	if (run.tamper_seen == 0)
		fail("test transport did not modify a ServerHello\n");
	if (run.client_result == 0 && run.server_result == 0)
		fail("tampered weak-suite negotiation completed\n");
	if (!((run.client_result < 0 &&
	       gnutls_error_is_fatal(run.client_result)) ||
	      (run.server_result < 0 &&
	       gnutls_error_is_fatal(run.server_result))))
		fail("weak-suite downgrade was not rejected by a fatal error: "
		     "client=%s server=%s\n",
		     gnutls_strerror(run.client_result),
		     gnutls_strerror(run.server_result));
	if (!audit_contains("cipher_suite=0x000a") ||
	    !audit_contains("TLS_RSA_WITH_3DES_EDE_CBC_SHA"))
		fail("downgrade was not localized to cipher_suite=0x000a: %s\n",
		     audit_text);
}

static void test_version_downgrade_sentinel(void)
{
	static const char *client_priority =
		"NORMAL:+VERS-TLS1.3:+VERS-TLS1.2:+AES-128-GCM:"
		"+3DES-CBC:+MAC-ALL:+SHA1:+SHA256:+SIGN-ALL:+RSA:+COMP-NULL";
	static const char *server_priority =
		"NONE:+VERS-TLS1.2:+AES-128-GCM:+3DES-CBC:+MAC-ALL:"
		"+SHA1:+SHA256:+SIGN-ALL:+RSA:+COMP-NULL";
	static const unsigned char downgrade_random[32] = {
		0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04,
		0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04,
		0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04,
		0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01
	};
	gnutls_datum_t random_datum = {
		(unsigned char *)downgrade_random,
		sizeof(downgrade_random)
	};
	negotiation_run_t run;

	success("TLS downgrade sentinel is rejected at version parameter\n");

	run_pair(client_priority, server_priority, &random_datum,
		 TAMPER_NONE, GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER, &run);

	if (run.client_result != GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER)
		fail("unexpected sentinel client error: %s\n",
		     gnutls_strerror(run.client_result));
	if (!audit_contains("negotiation event=rejected") ||
	    !audit_contains("parameter=protocol_version.downgrade_sentinel") ||
	    !audit_contains("DOWNGRD marker 01"))
		fail("version downgrade was not localized: %s\n", audit_text);
}

void doit(void)
{
	test_deterministic_selection();
	test_forged_unknown_suite_rejected();
	test_downgraded_weak_suite_is_audited();
	test_version_downgrade_sentinel();
}
