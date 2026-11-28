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

local function fails(f, pattern, ...)
	local res, msg = f(...)
	check(res == nil, "did not return nil for " .. pattern)
	check(type(msg) == "string", "missing message for " .. pattern)
	check(string.find(msg, pattern, 1, true) ~= nil,
	    "message '" .. msg .. "' does not contain '" .. pattern .. "'")
end

for _, f in ipairs({ fetch.put_url, fetch.post_url }) do
	fails(f, "Failed to parse URL", "http:\\", "body")
	fails(f, "Failed to open input file", "http://127.0.0.1:1/",
	    "nonexistent")
	check(not pcall(f), "call without arguments did not raise an error")
	check(not pcall(f, "http://127.0.0.1:1/"),
	    "call without an input file did not raise an error")
end
