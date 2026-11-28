/*-
 * Copyright (c) 2023, 2024 Dave Cottlehuber <dch@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <lua.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* fetch.h needs sys/param.h and stdio.h to be included first. */
/* clang-format off */
#include <fetch.h>
/* clang-format on */

#include "lauxlib.h"
#include "lfetch.h"

#define CHUNK_SIZE 4096

/*
 * Minimal implementation of libfetch
 */

static int
lfetch_fail(lua_State *L, const char *fmt, ...)
{
	va_list ap;

	lua_pushnil(L);
	va_start(ap, fmt);
	lua_pushvfstring(L, fmt, ap);
	va_end(ap);
	return (2);
}

static int
is_http(const struct url *u)
{
	return (strcmp(u->scheme, SCHEME_HTTP) == 0 ||
	    strcmp(u->scheme, SCHEME_HTTPS) == 0);
}

/*
 * Convert the optional headers table at index into the NULL-terminated
 * array of "Name: value" lines fetchReqHTTPHeaders() takes.  Returns NULL
 * when the argument is absent, raises a Lua error on malformed input, and
 * otherwise returns a single allocation to be released with free().
 */
static char **
build_headers(lua_State *L, int index)
{
	char **headers, *p;
	const char *name, *value;
	size_t count, len;

	if (lua_isnoneornil(L, index))
		return (NULL);
	luaL_checktype(L, index, LUA_TTABLE);

	count = len = 0;
	lua_pushnil(L);
	while (lua_next(L, index) != 0) {
		if (lua_type(L, -2) != LUA_TSTRING)
			luaL_argerror(L, index, "header names must be strings");
		if (!lua_isstring(L, -1))
			luaL_argerror(L, index,
			    "header values must be strings or numbers");
		name = lua_tostring(L, -2);
		value = lua_tostring(L, -1);
		if (name[strcspn(name, "\r\n:")] != '\0' ||
		    value[strcspn(value, "\r\n")] != '\0')
			luaL_argerror(L, index,
			    "header names and values may "
			    "not contain newlines or colons");
		len += strlen(name) + strlen(value) + 3; /* ": " and NUL */
		count++;
		lua_pop(L, 1);
	}

	headers = malloc((count + 1) * sizeof(*headers) + len);
	if (headers == NULL)
		luaL_error(L, "not enough memory");
	p = (char *)(headers + count + 1);
	count = 0;
	lua_pushnil(L);
	while (lua_next(L, index) != 0) {
		name = lua_tostring(L, -2);
		value = lua_tostring(L, -1);
		headers[count++] = p;
		p += sprintf(p, "%s: %s", name, value) + 1;
		lua_pop(L, 1);
	}
	headers[count] = NULL;
	return (headers);
}

static int
lfetch_parse_url(lua_State *L)
{
	const char *url = luaL_checkstring(L, 1);
	struct url *u;

	u = fetchParseURL(url);
	if (u == NULL)
		return (lfetch_fail(L, "Failed to parse URL"));

	lua_newtable(L);
	lua_pushstring(L, u->scheme);
	lua_setfield(L, -2, "scheme");
	lua_pushstring(L, u->user);
	lua_setfield(L, -2, "user");
	lua_pushstring(L, u->pwd);
	lua_setfield(L, -2, "password");
	lua_pushstring(L, u->host);
	lua_setfield(L, -2, "host");
	/* if port is not explicitly set, it defaults to 0, not scheme */
	if (u->port != 0)
		lua_pushinteger(L, u->port);
	else
		lua_pushnil(L);
	lua_setfield(L, -2, "port");
	/* for http(s), doc is the combined path & query string */
	lua_pushstring(L, u->doc);
	lua_setfield(L, -2, "doc");
	fetchFreeURL(u);
	return (1);
}

static int
lfetch_get_url(lua_State *L)
{
	const char *url = luaL_checkstring(L, 1);
	const char *out = luaL_checkstring(L, 2);
	char **headers;
	struct url *u;
	FILE *fetch;
	FILE *file;
	char buf[CHUNK_SIZE];
	size_t bytes;
	int error;

	headers = build_headers(L, 3);

	u = fetchParseURL(url);
	if (u == NULL) {
		free(headers);
		return (lfetch_fail(L, "Failed to parse URL"));
	}

	file = fopen(out, "w");
	if (file == NULL) {
		error = errno;
		fetchFreeURL(u);
		free(headers);
		return (lfetch_fail(L, "Failed to open output file: %s",
		    strerror(error)));
	}

	/* Request headers only apply to HTTP. */
	if (is_http(u))
		fetch = fetchReqHTTPHeaders(u, "GET", "",
		    (const char *const *)headers, NULL, 0);
	else
		fetch = fetchGet(u, "");
	free(headers);
	fetchFreeURL(u);
	if (fetch == NULL) {
		fclose(file);
		return (lfetch_fail(L, "Failed to read from URL: %s",
		    fetchLastErrString));
	}

	while ((bytes = fread(buf, 1, CHUNK_SIZE, fetch)) > 0) {
		if (fwrite(buf, 1, bytes, file) != bytes) {
			error = errno;
			fclose(fetch);
			fclose(file);
			return (lfetch_fail(L, "Failed to write to file: %s",
			    strerror(error)));
		}
	}

	fclose(fetch);
	fclose(file);
	lua_pushboolean(L, 1);
	return (1);
}

/*
 * Common implementation of put_url and post_url: send the contents of the
 * file named by argument 2 as the body of a request with the given method.
 */
static int
lfetch_upload(lua_State *L, const char *method)
{
	const char *url = luaL_checkstring(L, 1);
	const char *in = luaL_checkstring(L, 2);
	char **headers;
	struct url *u;
	FILE *fetch;
	FILE *file;
	struct stat sb;
	char *buf;
	size_t size;
	int error;

	headers = build_headers(L, 3);

	u = fetchParseURL(url);
	if (u == NULL) {
		free(headers);
		return (lfetch_fail(L, "Failed to parse URL"));
	}
	if (!is_http(u)) {
		fetchFreeURL(u);
		free(headers);
		return (lfetch_fail(L,
		    "Failed to %s to URL: "
		    "not an http or https URL",
		    method));
	}

	file = fopen(in, "r");
	if (file == NULL) {
		error = errno;
		fetchFreeURL(u);
		free(headers);
		return (lfetch_fail(L, "Failed to open input file: %s",
		    strerror(error)));
	}

	if (fstat(fileno(file), &sb) == -1) {
		error = errno;
		fclose(file);
		fetchFreeURL(u);
		free(headers);
		return (lfetch_fail(L, "Failed to stat input file: %s",
		    strerror(error)));
	}

	size = sb.st_size;
	buf = malloc(size + 1);
	if (buf == NULL) {
		fclose(file);
		fetchFreeURL(u);
		free(headers);
		return (
		    lfetch_fail(L, "Failed to allocate memory for request"));
	}

	if (fread(buf, 1, size, file) != size) {
		free(buf);
		fclose(file);
		fetchFreeURL(u);
		free(headers);
		return (lfetch_fail(L, "Failed to read input file"));
	}
	fclose(file);

	fetch = fetchReqHTTPHeaders(u, method, "", (const char *const *)headers,
	    buf, size);
	free(buf);
	free(headers);
	fetchFreeURL(u);
	if (fetch == NULL)
		return (lfetch_fail(L, "Failed to %s to URL: %s", method,
		    fetchLastErrString));

	fclose(fetch);
	lua_pushboolean(L, 1);
	return (1);
}

static int
lfetch_put_url(lua_State *L)
{
	return (lfetch_upload(L, "PUT"));
}

static int
lfetch_post_url(lua_State *L)
{
	return (lfetch_upload(L, "POST"));
}

static const struct luaL_Reg fetchlib[] = { { "get_url", lfetch_get_url },
	{ "parse_url", lfetch_parse_url }, { "put_url", lfetch_put_url },
	{ "post_url", lfetch_post_url }, { NULL, NULL } };

int
luaopen_fetch(lua_State *L)
{
	luaL_newlib(L, fetchlib);
	return (1);
}
