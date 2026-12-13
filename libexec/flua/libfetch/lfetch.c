/*-
 * Copyright (c) 2023, 2024 Dave Cottlehuber <dch@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <fetch.h>

#include <lua.h>
#include "lauxlib.h"
#include "lfetch.h"

#define	CHUNK_SIZE	4096

/*
 * Minimal implementation of libfetch
 *
 * libfetch has no interface for arbitrary request headers.  It does let the
 * caller supply the Accept, Referer and User-Agent headers through the
 * environment, and the Content-Type header through fetchReqHTTP().  Accept is
 * sent on every request, so any other header the caller asks for is appended
 * as additional lines following the Accept value.
 */

struct lfetch_headers {
	char		*accept;
	char		*referer;
	char		*user_agent;
	char		*content_type;
	char		*extra;		/* "\r\nName: value" for the rest */
};

struct lfetch_saved_env {
	const char	*name;
	char		*value;		/* NULL if it was unset */
};

static const char *const header_envs[] = {
	"HTTP_ACCEPT", "HTTP_REFERER", "HTTP_USER_AGENT",
};

static void
free_headers(struct lfetch_headers *h)
{
	free(h->accept);
	free(h->referer);
	free(h->user_agent);
	free(h->content_type);
	free(h->extra);
	memset(h, 0, sizeof(*h));
}

static int
append_header(char **dst, const char *name, const char *value)
{
	char *s;

	if (asprintf(&s, "%s\r\n%s: %s", *dst != NULL ? *dst : "", name,
	    value) == -1)
		return (-1);
	free(*dst);
	*dst = s;
	return (0);
}

/*
 * Collect the headers table at index into h.  Raises a Lua error on malformed
 * input; returns -1 on allocation failure.
 */
static int
build_headers(lua_State *L, int index, struct lfetch_headers *h)
{
	const char *name, *value;
	char **slot;

	memset(h, 0, sizeof(*h));
	if (lua_isnoneornil(L, index))
		return (0);
	luaL_checktype(L, index, LUA_TTABLE);

	lua_pushnil(L);
	while (lua_next(L, index) != 0) {
		if (lua_type(L, -2) != LUA_TSTRING)
			return (luaL_argerror(L, index,
			    "header names must be strings"));
		if (!lua_isstring(L, -1))
			return (luaL_argerror(L, index,
			    "header values must be strings or numbers"));
		name = lua_tostring(L, -2);
		value = lua_tostring(L, -1);
		if (name[strcspn(name, "\r\n:")] != '\0' ||
		    value[strcspn(value, "\r\n")] != '\0')
			return (luaL_argerror(L, index,
			    "header names and values may not contain "
			    "newlines or colons"));

		if (strcasecmp(name, "Accept") == 0)
			slot = &h->accept;
		else if (strcasecmp(name, "Referer") == 0)
			slot = &h->referer;
		else if (strcasecmp(name, "User-Agent") == 0)
			slot = &h->user_agent;
		else if (strcasecmp(name, "Content-Type") == 0)
			slot = &h->content_type;
		else
			slot = NULL;

		if (slot != NULL) {
			free(*slot);
			*slot = strdup(value);
			if (*slot == NULL)
				return (-1);
		} else if (append_header(&h->extra, name, value) == -1)
			return (-1);
		lua_pop(L, 1);
	}
	return (0);
}

/*
 * Export h through the environment variables libfetch reads, remembering
 * their previous values so restore_env() can put them back.  Any extra
 * headers ride along after the Accept value, which libfetch always sends.
 */
static int
apply_env(const struct lfetch_headers *h, struct lfetch_saved_env *saved)
{
	const char *values[nitems(header_envs)];
	const char *old;
	char *accept = NULL;
	size_t i;
	int error;

	if (h->extra != NULL) {
		if (asprintf(&accept, "%s%s",
		    h->accept != NULL ? h->accept : "*/*", h->extra) == -1)
			return (-1);
		values[0] = accept;
	} else
		values[0] = h->accept;
	values[1] = h->referer;
	values[2] = h->user_agent;

	error = 0;
	for (i = 0; i < nitems(header_envs) && error == 0; i++) {
		saved[i].name = header_envs[i];
		old = getenv(header_envs[i]);
		saved[i].value = old != NULL ? strdup(old) : NULL;
		if (old != NULL && saved[i].value == NULL)
			error = -1;
		else if (values[i] != NULL &&
		    setenv(header_envs[i], values[i], 1) == -1)
			error = -1;
	}
	free(accept);
	return (error);
}

static void
restore_env(struct lfetch_saved_env *saved)
{
	size_t i;

	for (i = 0; i < nitems(header_envs); i++) {
		if (saved[i].name == NULL)
			continue;
		if (saved[i].value != NULL)
			setenv(saved[i].name, saved[i].value, 1);
		else
			unsetenv(saved[i].name);
		free(saved[i].value);
		saved[i].value = NULL;
	}
}

static int
lfetch_parse_url(lua_State *L)
{
	const char *url = luaL_checkstring(L, 1);
	struct url *u;

	u = fetchParseURL(url);
	if (u == NULL) {
		lua_pushnil(L);
		lua_pushstring(L, "Failed to parse URL");
		return (2);
	}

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
	struct lfetch_headers headers;
	struct lfetch_saved_env saved[nitems(header_envs)] = { 0 };
	struct url *u;
	FILE *fetch;
	FILE *file;
	char buf[CHUNK_SIZE];
	size_t bytes;
	int error;

	if (build_headers(L, 3, &headers) == -1) {
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to allocate memory for headers");
		return (2);
	}

	u = fetchParseURL(url);
	if (u == NULL) {
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to parse URL");
		return (2);
	}

	file = fopen(out, "w");
	if (file == NULL) {
		error = errno;
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushfstring(L, "Failed to open output file: %s",
		    strerror(error));
		return (2);
	}

	if (apply_env(&headers, saved) == -1) {
		restore_env(saved);
		fclose(file);
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to set request headers");
		return (2);
	}
	fetch = fetchGet(u, "");
	error = errno;
	restore_env(saved);
	free_headers(&headers);
	fetchFreeURL(u);
	if (fetch == NULL) {
		fclose(file);
		lua_pushnil(L);
		lua_pushfstring(L, "Failed to read from URL: %s",
		    strerror(error));
		return (2);
	}

	while ((bytes = fread(buf, 1, CHUNK_SIZE, fetch)) > 0) {
		if (fwrite(buf, 1, bytes, file) != bytes) {
			error = errno;
			fclose(fetch);
			fclose(file);
			lua_pushnil(L);
			lua_pushfstring(L, "Failed to write to file: %s",
			    strerror(error));
			return (2);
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
 * libfetch takes the body as a C string, so it is sent up to its first NUL.
 */
static int
lfetch_upload(lua_State *L, const char *method)
{
	const char *url = luaL_checkstring(L, 1);
	const char *in = luaL_checkstring(L, 2);
	struct lfetch_headers headers;
	struct lfetch_saved_env saved[nitems(header_envs)] = { 0 };
	struct url *u;
	FILE *fetch;
	FILE *file;
	struct stat sb;
	char *buf;
	size_t size;
	int error;

	if (build_headers(L, 3, &headers) == -1) {
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to allocate memory for headers");
		return (2);
	}

	u = fetchParseURL(url);
	if (u == NULL) {
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to parse URL");
		return (2);
	}

	file = fopen(in, "r");
	if (file == NULL) {
		error = errno;
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushfstring(L, "Failed to open input file: %s",
		    strerror(error));
		return (2);
	}

	if (fstat(fileno(file), &sb) == -1) {
		error = errno;
		fclose(file);
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushfstring(L, "Failed to stat input file: %s",
		    strerror(error));
		return (2);
	}

	size = sb.st_size;
	buf = malloc(size + 1);
	if (buf == NULL) {
		fclose(file);
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to allocate memory for request");
		return (2);
	}

	if (fread(buf, 1, size, file) != size) {
		free(buf);
		fclose(file);
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to read input file");
		return (2);
	}
	buf[size] = '\0';
	fclose(file);

	if (apply_env(&headers, saved) == -1) {
		restore_env(saved);
		free(buf);
		fetchFreeURL(u);
		free_headers(&headers);
		lua_pushnil(L);
		lua_pushstring(L, "Failed to set request headers");
		return (2);
	}
	fetch = fetchReqHTTP(u, method, "", headers.content_type, buf);
	error = errno;
	restore_env(saved);
	free(buf);
	free_headers(&headers);
	fetchFreeURL(u);
	if (fetch == NULL) {
		lua_pushnil(L);
		lua_pushfstring(L, "Failed to %s to URL: %s", method,
		    strerror(error));
		return (2);
	}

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

static const struct luaL_Reg fetchlib[] = {
	{ "get_url", lfetch_get_url },
	{ "parse_url", lfetch_parse_url },
	{ "put_url", lfetch_put_url },
	{ "post_url", lfetch_post_url },
	{ NULL, NULL }
};

int
luaopen_fetch(lua_State *L)
{
	luaL_newlib(L, fetchlib);
	return (1);
}
