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
 *
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
int main(int argc, char **argv)
{
	exit(77);
}
#else

#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <gnutls/gnutls.h>
#include <assert.h>
#include "utils.h"
#include "cert-common.h"

#define MASTER_KEY_SIZE 64
#define RETIRED_KEY_SIZE (2 * MASTER_KEY_SIZE)

enum key_generation {
	GEN_CURRENT_ONLY,
	GEN_CURRENT_AND_RETIRED
};

static gnutls_datum_t key_a, key_b, key_c;
static gnutls_datum_t full_key;

static void make_full_key(const gnutls_datum_t *current,
			  const gnutls_datum_t *retired)
{
	full_key.size = RETIRED_KEY_SIZE;
	full_key.data = gnutls_malloc(full_key.size);
	if (full_key.data == NULL)
		fail("Could not allocate the key\n");

	memcpy(full_key.data, current->data, MASTER_KEY_SIZE);
	memcpy(full_key.data + MASTER_KEY_SIZE, retired->data, MASTER_KEY_SIZE);
}

static void handshake(gnutls_session_t session,
		      const gnutls_datum_t *input_data, gnutls_datum_t *output,
		      int resume, int resumption_should_succeed)
{
	int ret;

	if (resume) {
		ret = gnutls_session_set_data(session, input_data->data,
					      input_data->size);
		if (ret < 0)
			fail("Could not set session data: %s\n",
			     gnutls_strerror(ret));
	}

	do {
		ret = gnutls_handshake(session);
	} while (ret == GNUTLS_E_AGAIN || ret == GNUTLS_E_INTERRUPTED);

	if (ret < 0)
		fail("Handshake failed: %s\n", gnutls_strerror(ret));

	if (gnutls_session_is_resumed(session)) {
		if (!resumption_should_succeed)
			fail("Session was resumed (but should not)\n");
		success("Session was resumed\n");
	} else {
		if (resumption_should_succeed)
			fail("Session was not resumed (but should)\n");
		success("Session was NOT resumed\n");
	}

	ret = gnutls_session_get_data2(session, output);
	if (ret < 0)
		fail("Could not get session data: %s\n", gnutls_strerror(ret));

	do {
		ret = gnutls_bye(session, GNUTLS_SHUT_RDWR);
	} while (ret == GNUTLS_E_AGAIN || ret == GNUTLS_E_INTERRUPTED);
}

static void client(int fd, int *resume, int *resumption_should_succeed,
		   unsigned rounds, const char *prio)
{
	gnutls_session_t session;
	gnutls_datum_t ticket0 = { NULL, 0 };
	gnutls_datum_t ticket1 = { NULL, 0 };
	gnutls_datum_t *input;
	gnutls_datum_t output;
	gnutls_certificate_credentials_t cred = NULL;

	for (unsigned i = 0; i < rounds; i++) {
		output.data = NULL;
		output.size = 0;

		assert(gnutls_certificate_allocate_credentials(&cred) >= 0);
		assert(gnutls_init(&session, GNUTLS_CLIENT) >= 0);
		assert(gnutls_priority_set_direct(session, prio, NULL) >= 0);
		assert(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE,
					      cred) >= 0);

		gnutls_transport_set_int(session, fd);
		gnutls_handshake_set_timeout(session, get_timeout());

		input = (i <= 2) ? &ticket0 : &ticket1;

		handshake(session, input, &output, resume[i],
			  resumption_should_succeed[i]);

		if (i == 0)
			ticket0 = output;
		else if (i == 1)
			ticket1 = output;
		else
			gnutls_free(output.data);

		gnutls_deinit(session);
		gnutls_certificate_free_credentials(cred);
	}

	gnutls_free(ticket0.data);
	gnutls_free(ticket1.data);
}

static gnutls_datum_t *key_for_round(unsigned round)
{
	switch (round) {
	case 0:
		return &key_a;
	case 1:
		make_full_key(&key_b, &key_a);
		return &full_key;
	case 2:
		return &key_b;
	case 3:
		make_full_key(&key_c, &key_b);
		return &full_key;
	default:
		make_full_key(&key_c, &key_a);
		return &full_key;
	}
}

static void server(int fd, int *resumption_should_succeed, unsigned rounds,
		   const char *prio)
{
	int ret;
	gnutls_session_t session;
	gnutls_datum_t *key;
	gnutls_datum_t bad_key = { NULL, 0 };
	gnutls_certificate_credentials_t cred = NULL;

	if (gnutls_session_ticket_key_generate(&key_a) < 0 ||
	    gnutls_session_ticket_key_generate(&key_b) < 0 ||
	    gnutls_session_ticket_key_generate(&key_c) < 0)
		fail("Could not generate session ticket keys\n");

	for (unsigned i = 0; i < rounds; i++) {
		key = key_for_round(i);

		assert(gnutls_init(&session, GNUTLS_SERVER) >= 0);
		assert(gnutls_certificate_allocate_credentials(&cred) >= 0);
		assert(gnutls_certificate_set_x509_key_mem(
			       cred, &server_cert, &server_key,
			       GNUTLS_X509_FMT_PEM) >= 0);
		assert(gnutls_priority_set_direct(session, prio, NULL) >= 0);
		assert(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE,
					      cred) >= 0);

		if (i == 0) {
			bad_key.size = 96;
			bad_key.data = gnutls_malloc(bad_key.size);
			if (bad_key.data == NULL)
				fail("Could not allocate the key\n");
			ret = gnutls_session_ticket_enable_server(session,
								  &bad_key);
			if (ret != GNUTLS_E_INVALID_REQUEST)
				fail("A 96-byte session ticket key was accepted\n");
			gnutls_free(bad_key.data);
		}

		ret = gnutls_session_ticket_enable_server(session, key);
		if (ret != GNUTLS_E_SUCCESS)
			fail("Could not enable session tickets: %s\n",
			     gnutls_strerror(ret));

		gnutls_transport_set_int(session, fd);
		gnutls_handshake_set_timeout(session, get_timeout());

		do {
			ret = gnutls_handshake(session);
		} while (ret == GNUTLS_E_AGAIN ||
			 ret == GNUTLS_E_INTERRUPTED);

		if (ret < 0)
			fail("Handshake failed: %s\n", gnutls_strerror(ret));

		if (gnutls_session_is_resumed(session)) {
			if (!resumption_should_succeed[i])
				fail("Session was resumed (but should not)\n");
			success("Session was resumed\n");
		} else {
			if (resumption_should_succeed[i])
				fail("Session was not resumed (but should)\n");
			success("Session was NOT resumed\n");
		}

		gnutls_bye(session, GNUTLS_SHUT_RDWR);
		gnutls_deinit(session);
		gnutls_certificate_free_credentials(cred);

		if (key == &full_key) {
			gnutls_free(full_key.data);
			full_key.data = NULL;
		}
	}

	gnutls_free(key_a.data);
	gnutls_free(key_b.data);
	gnutls_free(key_c.data);
}

static void run(const char *name, const char *prio, int *resume,
		int *resumption_should_succeed, unsigned rounds)
{
	pid_t child;
	int sockets[2], status = 0;

	success("\ntesting %s\n\n", name);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == -1)
		fail("socketpair failed\n");

	child = fork();
	if (child < 0)
		fail("fork failed\n");

	if (child) {
		close(sockets[1]);
		server(sockets[0], resumption_should_succeed, rounds, prio);
		waitpid(child, &status, 0);
		check_wait_status(status);
	} else {
		close(sockets[0]);
		client(sockets[1], resume, resumption_should_succeed, rounds,
		       prio);
		exit(0);
	}
}

void doit(void)
{
	/*
	 * Round 0: A issues ticket 0.
	 * Round 1: B current, A retired; ticket 0 resumes and ticket 1 is
	 *          issued under B.
	 * Round 2: B alone; ticket 0 must be rejected.
	 * Round 3: C current, B retired; ticket 1 resumes.
	 * Round 4: C current, A retired; ticket 1 must be rejected.
	 */
	int resume[] = { 0, 1, 1, 1, 1 };
	int resumption_should_succeed[] = { 0, 1, 0, 1, 0 };
	int resume_tls12[] = { 0, 1, 1 };
	int resumption_should_succeed_tls12[] = { 0, 1, 0 };

	signal(SIGCHLD, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);

	run("tls1.2 retired STEK",
	    "NORMAL:-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.1:+VERS-TLS1.0",
	    resume_tls12, resumption_should_succeed_tls12, 3);
	run("tls1.3 retired STEK", "NORMAL:-VERS-ALL:+VERS-TLS1.3", resume,
	    resumption_should_succeed, 5);
}

#endif
