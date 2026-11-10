// Fuzzes the HTTP chunked-transfer-encoding decoder, fed in fuzzer-chosen pieces.
// Input: [0] total size cap selector ((N+1)*4096 bytes; an unlimited cap lets a chunk header demand any malloc size), [1] piece size - 1, [2..] stream.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <nng/nng.h>

#include "supplemental/http/http_api.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	nni_http_chunks *cl;
	nni_http_chunk  *ch;
	char            *buf;
	size_t           off = 0;
	size_t           piece;
	size_t           maxsz;
	nng_err          rv = NNG_EAGAIN;

	if (size < 2) {
		return (-1);
	}
	maxsz = ((size_t) data[0] + 1) * 4096;
	piece = (size_t) data[1] + 1;
	data += 2;
	size -= 2;

	if (nni_http_chunks_init(&cl, maxsz) != NNG_OK) {
		return (0);
	}
	if ((buf = malloc(size + 1)) == NULL) {
		nni_http_chunks_free(cl);
		return (0);
	}
	memcpy(buf, data, size);

	while ((rv == NNG_EAGAIN) && (off < size)) {
		size_t n   = size - off;
		size_t cnt = 0;
		if (n > piece) {
			n = piece;
		}
		rv = nni_http_chunks_parse(cl, buf + off, n, &cnt);
		off += cnt;
		if ((rv == NNG_EAGAIN) && (cnt == 0)) {
			break;
		}
	}

	if (rv == NNG_OK) {
		size_t   total = 0;
		uint8_t  sum   = 0;
		for (ch = nni_http_chunks_iter(cl, NULL); ch != NULL;
		     ch = nni_http_chunks_iter(cl, ch)) {
			const uint8_t *p = nni_http_chunk_data(ch);
			size_t         n = nni_http_chunk_size(ch);
			for (size_t i = 0; i < n; i++) {
				sum ^= p[i];
			}
			total += n;
		}
		if (total != nni_http_chunks_size(cl)) {
			abort();
		}
		(void) sum;
	}
	free(buf);
	nni_http_chunks_free(cl);
	return (rv == NNG_OK ? 0 : (rv == NNG_EAGAIN ? 0 : -1));
}
