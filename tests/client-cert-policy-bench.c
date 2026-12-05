#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <sys/time.h>
#else
#include <windows.h>
#endif

#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "cert-common.h"
#include "x509/client-cert-policy.h"

#define BENCH_CERT_COUNT 10000
#define BENCH_LIMIT_MS 500.0

static double bench_now_ms(void)
{
#if defined(HAVE_CLOCK_GETTIME) && defined(CLOCK_MONOTONIC)
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1000.0 +
	       (double)ts.tv_nsec / 1000000.0;
#elif defined(_WIN32)
	return (double)GetTickCount64();
#else
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (double)tv.tv_sec * 1000.0 +
	       (double)tv.tv_usec / 1000.0;
#endif
}

int main(void)
{
	gnutls_x509_crt_t template_cert;
	gnutls_x509_crt_t *certs;
	gnutls_datum_t der = { NULL, 0 };
	double start;
	unsigned int checksum = 0;
	unsigned int i;
	int ret;

	ret = gnutls_global_init();
	if (ret < 0) {
		fprintf(stderr, "gnutls_global_init: %s\n",
			gnutls_strerror(ret));
		return 1;
	}

	ret = gnutls_x509_crt_init(&template_cert);
	if (ret < 0)
		return 1;

	ret = gnutls_x509_crt_import(template_cert, &cli_ca3_cert,
				     GNUTLS_X509_FMT_PEM);
	if (ret < 0) {
		fprintf(stderr, "import client certificate: %s\n",
			gnutls_strerror(ret));
		return 1;
	}

	ret = gnutls_x509_crt_export2(template_cert, GNUTLS_X509_FMT_DER,
				      &der);
	if (ret < 0) {
		fprintf(stderr, "export DER certificate: %s\n",
			gnutls_strerror(ret));
		return 1;
	}
	gnutls_x509_crt_deinit(template_cert);

	certs = calloc(BENCH_CERT_COUNT, sizeof(*certs));
	if (certs == NULL)
		return 1;

	for (i = 0; i < BENCH_CERT_COUNT; i++) {
		ret = gnutls_x509_crt_init(&certs[i]);
		if (ret < 0)
			return 1;
		ret = gnutls_x509_crt_import(certs[i], &der,
					     GNUTLS_X509_FMT_DER);
		if (ret < 0) {
			fprintf(stderr, "import benchmark certificate %u: %s\n",
				i, gnutls_strerror(ret));
			return 1;
		}
	}
	gnutls_free(der.data);

	for (i = 0; i < 100; i++) {
		_gnutls_client_cert_result_t warmup;
		ret = _gnutls_client_cert_validate(certs[i], NULL, &warmup);
		if (ret < 0 || warmup.status != 0) {
			fprintf(stderr, "warmup validation failed: ret=%d status=0x%x\n",
				ret, warmup.status);
			return 1;
		}
	}

	start = bench_now_ms();
	for (i = 0; i < BENCH_CERT_COUNT; i++) {
		_gnutls_client_cert_result_t result;

		ret = _gnutls_client_cert_validate(certs[i], NULL, &result);
		if (ret < 0 || result.status != 0) {
			fprintf(stderr,
				"certificate %u failed validation: ret=%d status=0x%x reasons=0x%x\n",
				i, ret, result.status, result.reasons);
			return 1;
		}
		checksum ^= result.completed ^ result.failed_stages ^
			    result.reasons ^ result.status;
	}
	double elapsed = bench_now_ms() - start;
	printf("client-cert-policy-bench: %u certificates in %.3f ms "
	       "(limit %.1f ms), checksum=0x%x\n",
	       BENCH_CERT_COUNT, elapsed, BENCH_LIMIT_MS, checksum);

	for (i = 0; i < BENCH_CERT_COUNT; i++)
		gnutls_x509_crt_deinit(certs[i]);
	free(certs);
	gnutls_global_deinit();

	if (elapsed > BENCH_LIMIT_MS) {
		fprintf(stderr,
			"performance threshold exceeded: %.3f ms > %.1f ms\n",
			elapsed, BENCH_LIMIT_MS);
		return 1;
	}

	return 0;
}
