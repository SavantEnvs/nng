// Fuzzes nng's URL parser and its dependent helpers (decode, canonify, re-serialize, clone).
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nng/nng.h>

#include "core/url.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char    *str = malloc(size + 1);
	char    *dup;
	uint8_t *dec;
	nng_url *url;
	nng_url *clone;
	char     buf[256];
	char    *out;

	if (str == NULL) {
		return (0);
	}
	memcpy(str, data, size);
	str[size] = '\0';

	if ((dec = malloc(size + 1)) != NULL) {
		(void) nni_url_decode(dec, str, size);
		free(dec);
	}
	if ((dup = strdup(str)) != NULL) {
		(void) nni_url_canonify_uri(dup);
		free(dup);
	}

	if (nng_url_parse(&url, str) != NNG_OK) {
		free(str);
		return (-1);
	}

	(void) nng_url_scheme(url);
	(void) nng_url_userinfo(url);
	(void) nng_url_hostname(url);
	(void) nng_url_port(url);
	(void) nng_url_path(url);
	(void) nng_url_query(url);
	(void) nng_url_fragment(url);

	(void) nng_url_sprintf(buf, sizeof(buf), url);
	(void) nng_url_sprintf(buf, 8, url);
	if (nni_url_asprintf(&out, url) == NNG_OK) {
		nng_url *again;
		if (nng_url_parse(&again, out) == NNG_OK) {
			nng_url_free(again);
		}
		nng_strfree(out);
	}
	if (nni_url_asprintf_port(&out, url, 1234) == NNG_OK) {
		nng_strfree(out);
	}
	if (nng_url_clone(&clone, url) == NNG_OK) {
		nng_url_free(clone);
	}
	nng_url_free(url);
	free(str);
	return (0);
}
