#ifndef GNUTLS_LIB_X509_CLIENT_CERT_POLICY_H
#define GNUTLS_LIB_X509_CLIENT_CERT_POLICY_H

#include <gnutls/x509.h>

#define _GNUTLS_CLIENT_CERT_PURPOSE_OID GNUTLS_KP_TLS_WWW_CLIENT

#define _GNUTLS_CLIENT_CERT_STAGE_CERTIFICATE (1u << 0)
#define _GNUTLS_CLIENT_CERT_STAGE_PURPOSE (1u << 1)
#define _GNUTLS_CLIENT_CERT_STAGE_SUBJECT (1u << 2)
#define _GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS (1u << 3)

#define _GNUTLS_CLIENT_CERT_REASON_INVALID_CERTIFICATE (1u << 0)
#define _GNUTLS_CLIENT_CERT_REASON_PURPOSE_ABSENT (1u << 1)
#define _GNUTLS_CLIENT_CERT_REASON_PURPOSE_MISMATCH (1u << 2)
#define _GNUTLS_CLIENT_CERT_REASON_PURPOSE_PARSE_ERROR (1u << 3)
#define _GNUTLS_CLIENT_CERT_REASON_SUBJECT_EMPTY (1u << 4)
#define _GNUTLS_CLIENT_CERT_REASON_SUBJECT_MISMATCH (1u << 5)
#define _GNUTLS_CLIENT_CERT_REASON_SUBJECT_PARSE_ERROR (1u << 6)
#define _GNUTLS_CLIENT_CERT_REASON_CA_AS_LEAF (1u << 7)
#define _GNUTLS_CLIENT_CERT_REASON_CONSTRAINTS_PARSE_ERROR (1u << 8)

typedef struct {
	unsigned int completed;
	unsigned int failed_stages;
	unsigned int reasons;
	unsigned int status;
	int error;
} _gnutls_client_cert_result_t;

typedef struct {
	const char *required_purpose;
	const char *expected_dns;
	const char *expected_email;
	const unsigned char *expected_ip;
	size_t expected_ip_size;
	unsigned int allow_any_purpose;
} _gnutls_client_cert_policy_t;

void _gnutls_client_cert_policy_default(
	_gnutls_client_cert_policy_t *policy);

int _gnutls_client_cert_validate(
	gnutls_x509_crt_t cert,
	const _gnutls_client_cert_policy_t *policy,
	_gnutls_client_cert_result_t *result);

#endif /* GNUTLS_LIB_X509_CLIENT_CERT_POLICY_H */
