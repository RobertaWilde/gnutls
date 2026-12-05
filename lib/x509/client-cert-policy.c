#include "gnutls_int.h"
#include "str.h"
#include "x509_int.h"
#include "x509_ext_int.h"
#include "errors.h"
#include "client-cert-policy.h"

void _gnutls_client_cert_policy_default(
	_gnutls_client_cert_policy_t *policy)
{
	if (policy == NULL)
		return;

	memset(policy, 0, sizeof(*policy));
	policy->required_purpose = _GNUTLS_CLIENT_CERT_PURPOSE_OID;
}

static void mark_failure(_gnutls_client_cert_result_t *result,
			 unsigned int stage, unsigned int reason,
			 unsigned int status)
{
	result->failed_stages |= stage;
	result->reasons |= reason;
	result->status |= status;
}

static int check_certificate(gnutls_x509_crt_t cert,
			     _gnutls_client_cert_result_t *result)
{
	result->completed |= _GNUTLS_CLIENT_CERT_STAGE_CERTIFICATE;

	if (cert == NULL || cert->cert == NULL || cert->der.data == NULL ||
	    cert->der.size == 0) {
		result->error = GNUTLS_E_INVALID_REQUEST;
		mark_failure(result,
			     _GNUTLS_CLIENT_CERT_STAGE_CERTIFICATE,
			     _GNUTLS_CLIENT_CERT_REASON_INVALID_CERTIFICATE,
			     GNUTLS_CERT_INVALID);
		return result->error;
	}

	return 0;
}

static void check_purpose(gnutls_x509_crt_t cert,
			  const _gnutls_client_cert_policy_t *policy,
			  _gnutls_client_cert_result_t *result)
{
	char oid[MAX_OID_SIZE];
	size_t oid_size;
	const char *required_purpose;
	unsigned int index;
	int ret;

	result->completed |= _GNUTLS_CLIENT_CERT_STAGE_PURPOSE;

	required_purpose = policy->required_purpose;
	if (required_purpose == NULL)
		required_purpose = _GNUTLS_CLIENT_CERT_PURPOSE_OID;

	for (index = 0;; index++) {
		oid_size = sizeof(oid);
		ret = gnutls_x509_crt_get_key_purpose_oid(
			cert, index, oid, &oid_size, NULL);

		if (ret == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE) {
			if (index == 0) {
				result->error = GNUTLS_E_CERTIFICATE_ERROR;
				mark_failure(
					result,
					_GNUTLS_CLIENT_CERT_STAGE_PURPOSE,
					_GNUTLS_CLIENT_CERT_REASON_PURPOSE_ABSENT,
					GNUTLS_CERT_PURPOSE_MISMATCH |
						GNUTLS_CERT_INVALID);
			} else {
				result->error = GNUTLS_E_CERTIFICATE_ERROR;
				mark_failure(
					result,
					_GNUTLS_CLIENT_CERT_STAGE_PURPOSE,
					_GNUTLS_CLIENT_CERT_REASON_PURPOSE_MISMATCH,
					GNUTLS_CERT_PURPOSE_MISMATCH |
						GNUTLS_CERT_INVALID);
			}
			return;
		}

		if (ret < 0) {
			result->error = ret;
			mark_failure(
				result,
				_GNUTLS_CLIENT_CERT_STAGE_PURPOSE,
				_GNUTLS_CLIENT_CERT_REASON_PURPOSE_PARSE_ERROR,
				GNUTLS_CERT_PURPOSE_MISMATCH |
					GNUTLS_CERT_INVALID);
			return;
		}

		if (streq(oid, required_purpose) ||
		    (policy->allow_any_purpose &&
		     streq(oid, GNUTLS_KP_ANY)))
			return;
	}
}

static int subject_name_matches(const struct name_st *name,
				const _gnutls_client_cert_policy_t *policy)
{
	if (policy->expected_dns != NULL &&
	    name->type == GNUTLS_SAN_DNSNAME && name->san.data != NULL &&
	    name->san.size > 0) {
		return _gnutls_hostname_compare(
			(const char *)name->san.data, name->san.size,
			policy->expected_dns, 0) != 0;
	}

	if (policy->expected_email != NULL &&
	    name->type == GNUTLS_SAN_RFC822NAME && name->san.data != NULL &&
	    name->san.size > 0) {
		return _gnutls_hostname_compare(
			(const char *)name->san.data, name->san.size,
			policy->expected_email,
			GNUTLS_VERIFY_DO_NOT_ALLOW_WILDCARDS) != 0;
	}

	if (policy->expected_ip != NULL &&
	    policy->expected_ip_size > 0 &&
	    name->type == GNUTLS_SAN_IPADDRESS &&
	    name->san.size == policy->expected_ip_size) {
		return memeq(name->san.data, policy->expected_ip,
			     policy->expected_ip_size);
	}

	return 0;
}

static void check_subject(gnutls_x509_crt_t cert,
			  const _gnutls_client_cert_policy_t *policy,
			  _gnutls_client_cert_result_t *result)
{
	unsigned int i;
	unsigned int identity_count = 0;
	unsigned int match_count = 0;
	int have_expected_name;

	result->completed |= _GNUTLS_CLIENT_CERT_STAGE_SUBJECT;

	if (cert->san == NULL) {
		result->error = GNUTLS_E_INTERNAL_ERROR;
		mark_failure(
			result,
			_GNUTLS_CLIENT_CERT_STAGE_SUBJECT,
			_GNUTLS_CLIENT_CERT_REASON_SUBJECT_PARSE_ERROR,
			GNUTLS_CERT_UNEXPECTED_OWNER | GNUTLS_CERT_INVALID);
		return;
	}

	have_expected_name = policy->expected_dns != NULL ||
			     policy->expected_email != NULL ||
			     (policy->expected_ip != NULL &&
			      policy->expected_ip_size > 0);

	for (i = 0; i < cert->san->size; i++) {
		const struct name_st *name = &cert->san->names[i];

		if (name->san.data == NULL || name->san.size == 0)
			continue;

		if (name->type < GNUTLS_SAN_MIN ||
		    name->type > GNUTLS_SAN_MAX)
			continue;

		identity_count++;
		if (have_expected_name &&
		    subject_name_matches(name, policy))
			match_count++;
	}

	if (have_expected_name) {
		if (match_count == 0) {
			result->error = GNUTLS_E_CERTIFICATE_ERROR;
			mark_failure(
				result,
				_GNUTLS_CLIENT_CERT_STAGE_SUBJECT,
				_GNUTLS_CLIENT_CERT_REASON_SUBJECT_MISMATCH,
				GNUTLS_CERT_UNEXPECTED_OWNER |
					GNUTLS_CERT_INVALID);
		}
		return;
	}

	if (identity_count == 0) {
		result->error = GNUTLS_E_CERTIFICATE_ERROR;
		mark_failure(
			result,
			_GNUTLS_CLIENT_CERT_STAGE_SUBJECT,
			_GNUTLS_CLIENT_CERT_REASON_SUBJECT_EMPTY,
			GNUTLS_CERT_UNEXPECTED_OWNER | GNUTLS_CERT_INVALID);
	}
}

static void check_basic_constraints(gnutls_x509_crt_t cert,
				   _gnutls_client_cert_result_t *result)
{
	unsigned int ca_status = 0;
	int pathlen = -1;
	int ret;

	result->completed |=
		_GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS;

	ret = gnutls_x509_crt_get_basic_constraints(cert, NULL, &ca_status,
						    &pathlen);
	if (ret == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		return;

	if (ret < 0) {
		result->error = ret;
		mark_failure(
			result,
			_GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS,
			_GNUTLS_CLIENT_CERT_REASON_CONSTRAINTS_PARSE_ERROR,
			GNUTLS_CERT_INVALID);
		return;
	}

	if (ca_status != 0) {
		result->error = GNUTLS_E_CERTIFICATE_ERROR;
		mark_failure(
			result,
			_GNUTLS_CLIENT_CERT_STAGE_BASIC_CONSTRAINTS,
			_GNUTLS_CLIENT_CERT_REASON_CA_AS_LEAF,
			GNUTLS_CERT_SIGNER_CONSTRAINTS_FAILURE |
				GNUTLS_CERT_INVALID);
	}
}

int _gnutls_client_cert_validate(
	gnutls_x509_crt_t cert,
	const _gnutls_client_cert_policy_t *policy,
	_gnutls_client_cert_result_t *result)
{
	_gnutls_client_cert_policy_t default_policy;

	if (result == NULL)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	memset(result, 0, sizeof(*result));

	if (policy == NULL) {
		_gnutls_client_cert_policy_default(&default_policy);
		policy = &default_policy;
	}

	if (check_certificate(cert, result) < 0)
		return result->error;

	check_purpose(cert, policy, result);
	check_subject(cert, policy, result);
	check_basic_constraints(cert, result);

	_gnutls_debug_log(
		"client certificate policy: completed=0x%x "
		"failed=0x%x reasons=0x%x status=0x%x\n",
		result->completed, result->failed_stages, result->reasons,
		result->status);

	return 0;
}
