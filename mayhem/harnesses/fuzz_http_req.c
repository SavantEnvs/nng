// Fuzzes the HTTP/1.1 request-line and header parser used by the nng HTTP server.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <nng/http.h>
#include <nng/nng.h>

#include "supplemental/http/http_api.h"

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void) argc;
	(void) argv;
	return (nng_init(NULL) == NNG_OK ? 0 : 1);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	nng_http *conn;
	uint8_t  *buf;
	size_t    used = 0;
	nng_err   rv;

	// A client-mode connection with no stream: the request is the
	// entity that the parse populates, as nni_http_conn does on a server.
	if (nni_http_init(&conn, NULL, true) != NNG_OK) {
		return (0);
	}
	if ((buf = malloc(size + 1)) == NULL) {
		nni_http_conn_fini(conn);
		return (0);
	}
	memcpy(buf, data, size);

	rv = nni_http_req_parse(conn, buf, size, &used);
	if (rv == NNG_OK) {
		(void) nng_http_get_method(conn);
		(void) nng_http_get_uri(conn);
		(void) nng_http_get_version(conn);
		(void) nng_http_get_status(conn);
		(void) nng_http_get_header(conn, "Content-Length");
		(void) nng_http_get_header(conn, "Host");
		(void) nng_http_get_header(conn, "Upgrade");
		(void) nng_http_get_header(conn, "Sec-WebSocket-Key");
		(void) nng_http_get_header(conn, "Transfer-Encoding");
	}
	free(buf);
	nni_http_conn_fini(conn);
	return (rv == NNG_EPROTO ? -1 : 0);
}
