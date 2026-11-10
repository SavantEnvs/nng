// Fuzzes the TLS configuration loaders and certificate parsers (OpenSSL engine): PEM CA chain + CRL,
// own certificate + key + password, PSK, cipher groups, and the standalone certificate parse + accessors.
// Input: [0] control byte, [1..] fields separated by 0x00 bytes: cert, key, password/CRL.
//   bit0 server mode, bit1 parse the cert field as DER instead of PEM, bits2-3 auth mode, bit4 TLS version range.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <nng/nng.h>

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void) argc;
	(void) argv;
	return (nng_init(NULL) == NNG_OK ? 0 : 1);
}

static char *
field(const uint8_t *p, size_t n)
{
	char *s = malloc(n + 1);
	if (s != NULL) {
		memcpy(s, p, n);
		s[n] = '\0';
	}
	return (s);
}

static void
probe_cert(nng_tls_cert *crt)
{
	char     *str;
	struct tm tm;
	uint8_t   der[4096];
	size_t    dersz = sizeof(der);
	int       i;

	// The strings returned are owned by the certificate object.
	(void) nng_tls_cert_subject(crt, &str);
	(void) nng_tls_cert_issuer(crt, &str);
	(void) nng_tls_cert_serial_number(crt, &str);
	(void) nng_tls_cert_subject_cn(crt, &str);
	for (i = 0; i < 64; i++) {
		if (nng_tls_cert_next_alt(crt, &str) == NNG_ENOENT) {
			break;
		}
	}
	memset(&tm, 0, sizeof(tm));
	(void) nng_tls_cert_not_before(crt, &tm);
	(void) nng_tls_cert_not_after(crt, &tm);
	nng_tls_cert_der(crt, der, &dersz);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	nng_tls_config *cfg;
	const uint8_t  *f[3];
	size_t          n[3];
	char           *cert, *key, *pass;
	size_t          i;

	if (size < 1) {
		return (-1);
	}
	int server = data[0] & 1;
	int der    = (data[0] >> 1) & 1;
	int auth   = (data[0] >> 2) & 3;
	int tls13  = (data[0] >> 4) & 1;
	data++;
	size--;

	for (i = 0; i < 3; i++) {
		const uint8_t *z = (i < 2) ? memchr(data, 0, size) : NULL;
		size_t         len = (z != NULL) ? (size_t) (z - data) : size;
		f[i] = data;
		n[i] = len;
		data += len;
		size -= len;
		if (z != NULL) {
			data++;
			size--;
		}
	}

	if (nng_tls_config_alloc(
	        &cfg, server ? NNG_TLS_MODE_SERVER : NNG_TLS_MODE_CLIENT) !=
	    NNG_OK) {
		return (0);
	}
	cert = field(f[0], n[0]);
	key  = field(f[1], n[1]);
	pass = field(f[2], n[2]);
	if (cert && key && pass) {
		(void) nng_tls_config_ca_chain(cfg, cert, NULL);
		(void) nng_tls_config_ca_chain(cfg, cert, pass);
		(void) nng_tls_config_own_cert(cfg, cert, key, pass);
		(void) nng_tls_config_own_cert(cfg, cert, key, NULL);
		(void) nng_tls_config_server_name(cfg, pass);
		(void) nng_tls_config_psk(
		    cfg, pass, (const uint8_t *) key, n[1]);
		(void) nng_tls_config_auth_mode(cfg, (nng_tls_auth_mode) auth);
		(void) nng_tls_config_version(
		    cfg, tls13 ? NNG_TLS_1_3 : NNG_TLS_1_2, NNG_TLS_1_3);
		for (i = 0; i < 2; i++) {
			nng_tls_cert *crt = NULL;
			nng_err       rv  = der
			          ? nng_tls_cert_parse_der(
			                &crt, f[i], n[i])
			          : nng_tls_cert_parse_pem(&crt, i ? key : cert,
			                n[i]);
			if (rv == NNG_OK) {
				probe_cert(crt);
				nng_tls_cert_free(crt);
			}
		}
	}
	free(cert);
	free(key);
	free(pass);
	nng_tls_config_free(cfg);
	return (0);
}
