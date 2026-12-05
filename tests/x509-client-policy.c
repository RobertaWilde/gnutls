/*
 * Test mandatory client certificate purpose, subject and basic constraint
 * validation.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "cert-common.h"
#include "eagain-common.h"
#include "utils.h"
#include "x509/client-cert-policy.h"

const char *side;

enum client_policy_case {
	CLIENT_POLICY_VALID = 0,
	CLIENT_POLICY_NO_EKU,
	CLIENT_POLICY_WRONG_EKU,
	CLIENT_POLICY_EMPTY_SAN,
	CLIENT_POLICY_CA_AS_LEAF,
	CLIENT_POLICY_CASE_COUNT
};

#define CHECK_GNUTLS(call)                                                  \
	do {                                                                 \
		int check_ret_ = (call);                                     \
		if (check_ret_ < 0)                                         \
			fail("%s: %s\n", #call, gnutls_strerror(check_ret_)); \
	} while (0)

static gnutls_x509_crt_t import_pem_cert(const gnutls_datum_t *pem)
{
	gnutls_x509_crt_t cert;

	CHECK_GNUTLS(gnutls_x509_crt_init(&cert));
	CHECK_GNUTLS(gnutls_x509_crt_import(cert, pem,
					    GNUTLS_X509_FMT_PEM));
	return cert;
}

static gnutls_x509_privkey_t import_pem_key(const gnutls_datum_t *pem)
{
	gnutls_x509_privkey_t key;

	CHECK_GNUTLS(gnutls_x509_privkey_init(&key));
	CHECK_GNUTLS(gnutls_x509_privkey_import(key, pem,
						GNUTLS_X509_FMT_PEM));
	return key;
}

static gnutls_datum_t build_client_cert(enum client_policy_case test_case,
					gnutls_x509_privkey_t leaf_key,
					gnutls_x509_crt_t ca_certificate,
					gnutls_x509_privkey_t ca_key)
{
	gnutls_x509_crt_t cert;
	gnutls_datum_t pem = { NULL, 0 };
	time_t now = time(NULL);
	unsigned char serial[1];
	static const unsigned char empty_san[] = { 0x30, 0x00 };

	serial[0] = (unsigned char)(test_case + 1);

	CHECK_GNUTLS(gnutls_x509_crt_init(&cert));
	CHECK_GNUTLS(gnutls_x509_crt_set_version(cert, 3));
	CHECK_GNUTLS(gnutls_x509_crt_set_serial(cert, serial,
						 sizeof(serial)));
	CHECK_GNUTLS(gnutls_x509_crt_set_activation_time(cert, now - 3600));
	CHECK_GNUTLS(gnutls_x509_crt_set_expiration_time(
		cert, now + 365 * 24 * 60 * 60));
	CHECK_GNUTLS(gnutls_x509_crt_set_key(cert, leaf_key));
	CHECK_GNUTLS(gnutls_x509_crt_set_dn(cert,
					    "CN=client-policy-test", NULL));

	switch (test_case) {
	case CLIENT_POLICY_VALID:
		CHECK_GNUTLS(gnutls_x509_crt_set_basic_constraints(cert, 0,
								   -1));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_usage(
			cert, GNUTLS_KEY_DIGITAL_SIGNATURE));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_purpose_oid(
			cert, GNUTLS_KP_TLS_WWW_CLIENT, 0));
		CHECK_GNUTLS(gnutls_x509_crt_set_subject_alt_name(
			cert, GNUTLS_SAN_DNSNAME, "client.example",
			strlen("client.example"), 0));
		break;

	case CLIENT_POLICY_NO_EKU:
		CHECK_GNUTLS(gnutls_x509_crt_set_basic_constraints(cert, 0,
								   -1));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_usage(
			cert, GNUTLS_KEY_DIGITAL_SIGNATURE));
		CHECK_GNUTLS(gnutls_x509_crt_set_subject_alt_name(
			cert, GNUTLS_SAN_DNSNAME, "client.example",
			strlen("client.example"), 0));
		break;

	case CLIENT_POLICY_WRONG_EKU:
		CHECK_GNUTLS(gnutls_x509_crt_set_basic_constraints(cert, 0,
								   -1));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_usage(
			cert, GNUTLS_KEY_DIGITAL_SIGNATURE));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_purpose_oid(
			cert, GNUTLS_KP_TLS_WWW_SERVER, 0));
		CHECK_GNUTLS(gnutls_x509_crt_set_subject_alt_name(
			cert, GNUTLS_SAN_DNSNAME, "server.example",
			strlen("server.example"), 0));
		break;

	case CLIENT_POLICY_EMPTY_SAN:
		CHECK_GNUTLS(gnutls_x509_crt_set_basic_constraints(cert, 0,
								   -1));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_usage(
			cert, GNUTLS_KEY_DIGITAL_SIGNATURE));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_purpose_oid(
			cert, GNUTLS_KP_TLS_WWW_CLIENT, 0));
		CHECK_GNUTLS(gnutls_x509_crt_set_extension_by_oid(
			cert, GNUTLS_X509EXT_OID_SAN, empty_san,
			sizeof(empty_san), 0));
		break;

	case CLIENT_POLICY_CA_AS_LEAF:
		CHECK_GNUTLS(gnutls_x509_crt_set_basic_constraints(cert, 1,
								   -1));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_usage(
			cert, GNUTLS_KEY_DIGITAL_SIGNATURE |
				       GNUTLS_KEY_KEY_CERT_SIGN));
		CHECK_GNUTLS(gnutls_x509_crt_set_key_purpose_oid(
			cert, GNUTLS_KP_TLS_WWW_CLIENT, 0));
		CHECK_GNUTLS(gnutls_x509_crt_set_subject_alt_name(
			cert, GNUTLS_SAN_DNSNAME, "ca-as-client.example",
			strlen("ca-as-client.example"), 0));
		break;

	default:
		fail("unknown client policy case\n");
	}

	CHECK_GNUTLS(gnutls_x509_crt_sign2(cert, ca_certificate, ca_key,
					   GNUTLS_DIG_SHA256, 0));
	CHECK_GNUTLS(gnutls_x509_crt_export2(cert, GNUTLS_X509_FMT_PEM,
					     &pem));
	gnutls_x509_crt_deinit(cert);
	return pem;
}

static void expect_policy_result(const char *name,
				 gnutls_x509_crt_t cert,
				 unsigned int expected_failed_stages,
				 unsigned int expected_reasons,
				 unsigned int expected_status)
{
	_gnutls_client_cert_result_t result;
	int ret;

	ret = _gnutls_client_cert_validate(cert, NULL, &result);
	if (ret < 0)
		fail("%s: policy validation returned %s\n", name,
		     gnutls_strerror(ret));

	if (result.completed !=
	    (_GNUTLS_CLIENT_CERT_STAGE_CERTIFICATE |
	     _GNUTLS_CLIENT_CERT_STAGE_PURPOSE |
	     _GNUTLS_CLIENT_CERT_STAGE_SUBJECT |
	     _GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS))
		fail("%s: completed stages 0x%x\n", name, result.completed);

	if (result.failed_stages != expected_failed_stages)
		fail("%s: failed stages 0x%x, expected 0x%x\n", name,
		     result.failed_stages, expected_failed_stages);

	if ((result.reasons & expected_reasons) != expected_reasons)
		fail("%s: reasons 0x%x, expected 0x%x\n", name,
		     result.reasons, expected_reasons);

	if ((result.status & expected_status) != expected_status)
		fail("%s: status 0x%x, expected bits 0x%x\n", name,
		     result.status, expected_status);

	if (expected_failed_stages == 0 && result.status != 0)
		fail("%s: valid policy produced status 0x%x\n", name,
		     result.status);

	success("%s: stages=%x reasons=%x status=%x\n", name,
		result.failed_stages, result.reasons, result.status);
}

static void test_policy_units(const gnutls_datum_t *pems)
{
	gnutls_x509_crt_t certs[CLIENT_POLICY_CASE_COUNT];
	unsigned int i;

	for (i = 0; i < CLIENT_POLICY_CASE_COUNT; i++)
		certs[i] = import_pem_cert(&pems[i]);

	expect_policy_result(
		"valid client certificate", certs[CLIENT_POLICY_VALID], 0, 0,
		0);
	expect_policy_result(
		"missing EKU", certs[CLIENT_POLICY_NO_EKU],
		_GNUTLS_CLIENT_CERT_STAGE_PURPOSE,
		_GNUTLS_CLIENT_CERT_REASON_PURPOSE_ABSENT,
		GNUTLS_CERT_PURPOSE_MISMATCH | GNUTLS_CERT_INVALID);
	expect_policy_result(
		"EKU without clientAuth", certs[CLIENT_POLICY_WRONG_EKU],
		_GNUTLS_CLIENT_CERT_STAGE_PURPOSE,
		_GNUTLS_CLIENT_CERT_REASON_PURPOSE_MISMATCH,
		GNUTLS_CERT_PURPOSE_MISMATCH | GNUTLS_CERT_INVALID);
	expect_policy_result(
		"empty SAN", certs[CLIENT_POLICY_EMPTY_SAN],
		_GNUTLS_CLIENT_CERT_STAGE_SUBJECT,
		_GNUTLS_CLIENT_CERT_REASON_SUBJECT_EMPTY,
		GNUTLS_CERT_UNEXPECTED_OWNER | GNUTLS_CERT_INVALID);
	expect_policy_result(
		"CA certificate used as leaf",
		certs[CLIENT_POLICY_CA_AS_LEAF],
		_GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS,
		_GNUTLS_CLIENT_CERT_REASON_CA_AS_LEAF,
		GNUTLS_CERT_SIGNER_CONSTRAINTS_FAILURE |
			GNUTLS_CERT_INVALID);

	gnutls_x509_crt_t legacy_ca = import_pem_cert(&ca3_cert);
	expect_policy_result(
		"legacy signing CA presented as client", legacy_ca,
		_GNUTLS_CLIENT_CERT_STAGE_PURPOSE |
			_GNUTLS_CLIENT_CERT_STAGE_SUBJECT |
			_GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS,
		_GNUTLS_CLIENT_CERT_REASON_PURPOSE_MISMATCH |
			_GNUTLS_CLIENT_CERT_REASON_SUBJECT_EMPTY |
			_GNUTLS_CLIENT_CERT_REASON_CA_AS_LEAF,
		GNUTLS_CERT_PURPOSE_MISMATCH | GNUTLS_CERT_UNEXPECTED_OWNER |
			GNUTLS_CERT_SIGNER_CONSTRAINTS_FAILURE |
			GNUTLS_CERT_INVALID);
	gnutls_x509_crt_deinit(legacy_ca);

	for (i = 0; i < CLIENT_POLICY_CASE_COUNT; i++)
		gnutls_x509_crt_deinit(certs[i]);
}

static void test_session_rejection(gnutls_certificate_credentials_t server_cred,
				   const gnutls_datum_t *leaf_pem,
				   const char *name,
				   unsigned int expected_status)
{
	gnutls_certificate_credentials_t client_cred;
	gnutls_session_t server, client;
	unsigned int status = 0;
	int ret, sret, cret;

	CHECK_GNUTLS(gnutls_certificate_allocate_credentials(&client_cred));
	CHECK_GNUTLS(gnutls_certificate_set_x509_trust_mem(
		client_cred, &ca3_cert, GNUTLS_X509_FMT_PEM));
	ret = gnutls_certificate_set_x509_key_mem2(
		client_cred, leaf_pem, &cli_ca3_key,
		GNUTLS_X509_FMT_PEM, NULL, 0);
	if (ret < 0)
		fail("%s: loading client key/cert: %s\n", name,
		     gnutls_strerror(ret));

	reset_buffers();
	CHECK_GNUTLS(gnutls_init(&server, GNUTLS_SERVER));
	CHECK_GNUTLS(gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE,
					    server_cred));
	CHECK_GNUTLS(gnutls_priority_set_direct(server, "NORMAL", NULL));
	gnutls_transport_set_push_function(server, server_push);
	gnutls_transport_set_pull_function(server, server_pull);
	gnutls_transport_set_ptr(server, server);
	gnutls_certificate_server_set_request(server, GNUTLS_CERT_REQUEST);

	CHECK_GNUTLS(gnutls_init(&client, GNUTLS_CLIENT));
	CHECK_GNUTLS(gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE,
					    client_cred));
	CHECK_GNUTLS(gnutls_priority_set_direct(client, "NORMAL", NULL));
	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_ptr(client, client);

	HANDSHAKE(client, server);

	ret = gnutls_certificate_verify_peers2(server, &status);
	if (ret < 0)
		fail("%s: verify_peers2 returned %s\n", name,
		     gnutls_strerror(ret));

	if (expected_status == 0) {
		if (status != 0)
			fail("%s: valid client rejected status=0x%x\n", name,
			     status);
	} else {
		if ((status & GNUTLS_CERT_INVALID) == 0)
			fail("%s: verification accepted status=0x%x\n", name,
			     status);
		if ((status & expected_status) != expected_status)
			fail("%s: status=0x%x missing expected 0x%x\n",
			     name, status, expected_status);
	}
	success("%s session verification status=0x%x\n", name, status);

	gnutls_deinit(client);
	gnutls_deinit(server);
	gnutls_certificate_free_credentials(client_cred);
}

void doit(void)
{
	gnutls_x509_privkey_t leaf_key;
	gnutls_x509_crt_t ca_certificate;
	gnutls_x509_privkey_t ca_key;
	gnutls_certificate_credentials_t server_cred;
	gnutls_datum_t pems[CLIENT_POLICY_CASE_COUNT];
	unsigned int i;

	memset(pems, 0, sizeof(pems));

	CHECK_GNUTLS(global_init());

	leaf_key = import_pem_key(&cli_ca3_key);
	ca_certificate = import_pem_cert(&ca3_cert);
	ca_key = import_pem_key(&ca3_key);

	for (i = 0; i < CLIENT_POLICY_CASE_COUNT; i++)
		pems[i] = build_client_cert((enum client_policy_case)i,
					    leaf_key, ca_certificate, ca_key);

	test_policy_units(pems);

	CHECK_GNUTLS(gnutls_certificate_allocate_credentials(&server_cred));
	if (gnutls_certificate_set_x509_key_mem2(
		    server_cred, &server_ca3_cert, &server_ca3_key,
		    GNUTLS_X509_FMT_PEM, NULL, 0) < 0)
		fail("loading server certificate failed\n");
	if (gnutls_certificate_set_x509_trust_mem(
		    server_cred, &ca3_cert, GNUTLS_X509_FMT_PEM) < 0)
		fail("loading server trust CA failed\n");

	test_session_rejection(server_cred, &pems[CLIENT_POLICY_VALID],
			       "valid client handshake", 0);
	test_session_rejection(server_cred, &pems[CLIENT_POLICY_NO_EKU],
			       "no EKU client handshake",
			       GNUTLS_CERT_PURPOSE_MISMATCH);
	test_session_rejection(server_cred, &pems[CLIENT_POLICY_WRONG_EKU],
			       "wrong EKU client handshake",
			       GNUTLS_CERT_PURPOSE_MISMATCH);
	test_session_rejection(server_cred, &pems[CLIENT_POLICY_EMPTY_SAN],
			       "empty SAN client handshake",
			       GNUTLS_CERT_UNEXPECTED_OWNER);
	test_session_rejection(server_cred, &pems[CLIENT_POLICY_CA_AS_LEAF],
			       "CA leaf client handshake",
			       GNUTLS_CERT_SIGNER_CONSTRAINTS_FAILURE);

	gnutls_certificate_free_credentials(server_cred);
	for (i = 0; i < CLIENT_POLICY_CASE_COUNT; i++)
		gnutls_free(pems[i].data);
	gnutls_x509_privkey_deinit(ca_key);
	gnutls_x509_crt_deinit(ca_certificate);
	gnutls_x509_privkey_deinit(leaf_key);
	gnutls_global_deinit();
}
