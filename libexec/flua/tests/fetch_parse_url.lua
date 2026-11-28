#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

local fetch = require("fetch")

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local function field(u, name, want)
	local got = u[name]
	check(got == want, name .. " is " .. tostring(got) ..
	    ", expected " .. tostring(want))
end

-- Everything present
local u = fetch.parse_url("http://user:pass@host:1999/rain?beret=raspberry")
check(type(u) == "table", "parse_url did not return a table")
field(u, "scheme", "http")
field(u, "user", "user")
field(u, "password", "pass")
field(u, "host", "host")
field(u, "port", 1999)
field(u, "doc", "/rain?beret=raspberry")

-- No explicit port: the field is absent rather than a scheme default
u = fetch.parse_url("http://localhost/")
field(u, "scheme", "http")
field(u, "host", "localhost")
field(u, "port", nil)
field(u, "doc", "/")
field(u, "user", "")
field(u, "password", "")

-- file:// URLs carry the path in doc
u = fetch.parse_url("file:///etc/passwd")
field(u, "scheme", "file")
field(u, "host", "")
field(u, "doc", "/etc/passwd")

-- Unparseable
local res, msg = fetch.parse_url("http:\\")
check(res == nil, "parse_url('http:\\\\') did not return nil")
check(msg == "Failed to parse URL", "unexpected message: " .. tostring(msg))

-- Argument checking
local ok = pcall(fetch.parse_url)
check(not ok, "parse_url() without arguments did not raise an error")
