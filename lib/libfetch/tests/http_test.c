/*-
 * Copyright (c) 2026 Dave Cottlehuber <dch@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <netinet/in.h>

#include <atf-c.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* fetch.h needs sys/param.h and stdio.h to be included first. */
/* clang-format off */
#include <fetch.h>
/* clang-format on */

#define RESPONSE                \
	"HTTP/1.1 200 OK\r\n"   \
	"Content-Length: 2\r\n" \
	"Connection: close\r\n" \
	"\r\n"                  \
	"ok"

/*
 * Serve a single HTTP request on the loopback interface.  The child
 * accepts one connection, reads the request up to the end of its body,
 * saves it to ./request, replies with RESPONSE and exits.  Returns the
 * port the kernel picked.
 */
static int
http_server(pid_t *pid)
{
	struct sockaddr_in sin;
	socklen_t len;
	char buf[8192], *end, *cl;
	size_t have, want;
	ssize_t n;
	FILE *f;
	int c, s;

	s = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = 0;
	ATF_REQUIRE(bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	ATF_REQUIRE(listen(s, 1) == 0);
	len = sizeof(sin);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&sin, &len) == 0);

	*pid = fork();
	ATF_REQUIRE(*pid >= 0);
	if (*pid > 0) {
		close(s);
		return (ntohs(sin.sin_port));
	}

	c = accept(s, NULL, NULL);
	if (c < 0)
		_exit(1);
	have = 0;
	want = sizeof(buf);
	while (have < want &&
	    (n = read(c, buf + have, sizeof(buf) - 1 - have)) > 0) {
		have += n;
		buf[have] = '\0';
		if ((end = strstr(buf, "\r\n\r\n")) == NULL)
			continue;
		want = end + 4 - buf;
		if ((cl = strcasestr(buf, "\r\nContent-Length:")) != NULL &&
		    cl < end)
			want += strtoul(cl + 17, NULL, 10);
	}
	f = fopen("request", "w");
	if (f == NULL || fwrite(buf, 1, have, f) != have || fclose(f) != 0)
		_exit(1);
	if (write(c, RESPONSE, sizeof(RESPONSE) - 1) != sizeof(RESPONSE) - 1)
		_exit(1);
	close(c);
	_exit(0);
}

/*
 * Wait for the server, then return the request it captured.
 */
static char *
http_request(pid_t pid)
{
	static char buf[8192];
	FILE *f;
	size_t n;
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "server exited with status %d", status);
	f = fopen("request", "r");
	ATF_REQUIRE(f != NULL);
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';
	return (buf);
}

static struct url *
http_url(int port)
{
	struct url *u;
	char *s;

	ATF_REQUIRE(asprintf(&s, "http://127.0.0.1:%d/path", port) > 0);
	u = fetchParseURL(s);
	ATF_REQUIRE(u != NULL);
	free(s);
	return (u);
}

/*
 * Check that f carries the canned response body, then close it.
 */
static void
http_body(FILE *f)
{
	char buf[16];

	ATF_REQUIRE_MSG(f != NULL, "%s", fetchLastErrString);
	ATF_REQUIRE_EQ(2, fread(buf, 1, sizeof(buf), f));
	ATF_REQUIRE_EQ(0, memcmp(buf, "ok", 2));
	fclose(f);
}

#define REQUIRE_HEADER(req, hdr)                                \
	ATF_REQUIRE_MSG(strstr(req, "\r\n" hdr "\r\n") != NULL, \
	    "missing '%s' in request:\n%s", hdr, req)
#define REQUIRE_NO_HEADER(req, name)                              \
	ATF_REQUIRE_MSG(strcasestr(req, "\r\n" name ":") == NULL, \
	    "unexpected %s header in request:\n%s", name, req)

ATF_TC_WITHOUT_HEAD(default_headers);
ATF_TC_BODY(default_headers, tc)
{
	struct url *u;
	char *req;
	pid_t pid;

	unsetenv("HTTP_ACCEPT");
	unsetenv("HTTP_REFERER");
	unsetenv("HTTP_USER_AGENT");
	u = http_url(http_server(&pid));
	http_body(fetchGet(u, ""));
	fetchFreeURL(u);

	req = http_request(pid);
	ATF_REQUIRE_EQ(0, strncmp(req, "GET /path HTTP/1.1\r\n", 20));
	REQUIRE_HEADER(req, "Accept: */*");
	REQUIRE_HEADER(req, "Connection: close");
	REQUIRE_NO_HEADER(req, "Referer");
	ATF_REQUIRE_MSG(strstr(req, "\r\nUser-Agent: ") != NULL &&
		strstr(req, _LIBFETCH_VER "\r\n") != NULL,
	    "missing default User-Agent in request:\n%s", req);
}

ATF_TC_WITHOUT_HEAD(env_headers);
ATF_TC_BODY(env_headers, tc)
{
	struct url *u;
	char *req;
	pid_t pid;

	setenv("HTTP_ACCEPT", "text/plain", 1);
	setenv("HTTP_REFERER", "http://example.org/", 1);
	setenv("HTTP_USER_AGENT", "http_test/1", 1);
	u = http_url(http_server(&pid));
	http_body(fetchGet(u, ""));
	fetchFreeURL(u);

	req = http_request(pid);
	REQUIRE_HEADER(req, "Accept: text/plain");
	REQUIRE_HEADER(req, "Referer: http://example.org/");
	REQUIRE_HEADER(req, "User-Agent: http_test/1");
}

ATF_TC_WITHOUT_HEAD(req_content_type);
ATF_TC_BODY(req_content_type, tc)
{
	struct url *u;
	char *req;
	pid_t pid;

	u = http_url(http_server(&pid));
	http_body(fetchReqHTTP(u, "POST", "", "text/plain", "hello"));
	fetchFreeURL(u);

	req = http_request(pid);
	ATF_REQUIRE_EQ(0, strncmp(req, "POST /path HTTP/1.1\r\n", 21));
	REQUIRE_HEADER(req, "Content-Type: text/plain");
	REQUIRE_HEADER(req, "Content-Length: 5");
	ATF_REQUIRE_MSG(strstr(req, "\r\n\r\nhello") != NULL,
	    "missing body in request:\n%s", req);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, default_headers);
	ATF_TP_ADD_TC(tp, env_headers);
	ATF_TP_ADD_TC(tp, req_content_type);
	return (atf_no_error());
}
