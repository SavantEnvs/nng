// Known-answer probe for the oracle: exercises nng through its public API and prints results for test.sh to compare.
#include <stdio.h>
#include <string.h>

#include <nng/nng.h>

static void
show(const char *k, const char *v)
{
	printf("%s=%s\n", k, v ? v : "(null)");
}

int
main(void)
{
	nng_url *url;
	nng_msg *msg;
	char     buf[64];

	if (nng_init(NULL) != NNG_OK) {
		return (1);
	}

	if (nng_url_parse(&url, "http://user:pw@example.com:8080/a/b%20c?x=1&y=2#frag") != NNG_OK) {
		return (1);
	}
	show("scheme", nng_url_scheme(url));
	show("userinfo", nng_url_userinfo(url));
	show("host", nng_url_hostname(url));
	snprintf(buf, sizeof(buf), "%u", (unsigned) nng_url_port(url));
	show("port", buf);
	show("path", nng_url_path(url));
	show("query", nng_url_query(url));
	show("fragment", nng_url_fragment(url));
	nng_url_free(url);

	if (nng_url_parse(&url, "tcp://[::1]:5555") != NNG_OK) {
		return (1);
	}
	show("host6", nng_url_hostname(url));
	snprintf(buf, sizeof(buf), "%u", (unsigned) nng_url_port(url));
	show("port6", buf);
	nng_url_free(url);
	snprintf(buf, sizeof(buf), "%d", (int) nng_url_parse(&url, "bogus-no-scheme"));
	show("bad_url_rejected", strcmp(buf, "0") != 0 ? "yes" : "no");

	if (nng_msg_alloc(&msg, 0) != 0) {
		return (1);
	}
	nng_msg_append(msg, "world", 5);
	nng_msg_insert(msg, "hello ", 6);
	nng_msg_chop(msg, 2);
	nng_msg_trim(msg, 1);
	snprintf(buf, sizeof(buf), "%.*s/%zu", (int) nng_msg_len(msg), (char *) nng_msg_body(msg), nng_msg_len(msg));
	show("msg", buf);
	nng_msg_free(msg);

	{
		nng_socket a, b;
		char       rx[16];
		size_t     rxlen = sizeof(rx);
		int        rv;
		if (nng_pair1_open(&a) != 0 || nng_pair1_open(&b) != 0) {
			return (1);
		}
		nng_socket_set_ms(a, NNG_OPT_RECVTIMEO, 3000);
		nng_socket_set_ms(b, NNG_OPT_RECVTIMEO, 3000);
		if (nng_listen(a, "inproc://kat", NULL, 0) != 0 || nng_dial(b, "inproc://kat", NULL, 0) != 0) {
			return (1);
		}
		if (nng_send(b, "ping-7", 6, 0) != 0) {
			return (1);
		}
		rv = nng_recv(a, rx, &rxlen, 0);
		snprintf(buf, sizeof(buf), "%d:%.*s", rv, (int) (rv == 0 ? rxlen : 0), rx);
		show("pair", buf);
		nng_socket_close(a);
		nng_socket_close(b);
	}
	return (0);
}
