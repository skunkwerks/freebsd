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

local function fails(pattern, ...)
	local res, msg = fetch.get_url(...)
	check(res == nil, "get_url did not return nil for " .. pattern)
	check(type(msg) == "string", "get_url missing message for " .. pattern)
	check(string.find(msg, pattern, 1, true) ~= nil,
	    "message '" .. msg .. "' does not contain '" .. pattern .. "'")
end

fails("Failed to parse URL", "http:\\", "out")
fails("Failed to read from URL", "file:///nonexistent/no/such/file", "out")
fails("Failed to open output file", "file:///etc/passwd",
    "nonexistent/dir/out")

-- Argument checking
check(not pcall(fetch.get_url), "get_url() did not raise an error")

-- Header validation: the table shape and header injection via newlines
local function rejects(what, headers)
	local ok, err = pcall(fetch.get_url, "http://127.0.0.1:1/", "out",
	    headers)
	check(not ok, what .. " did not raise an error")
	check(string.find(err, "bad argument #3", 1, true) ~= nil,
	    what .. ": unexpected error '" .. tostring(err) .. "'")
end

rejects("non-table headers", "X-Test: abc")
rejects("non-string header name", { [1] = "abc" })
rejects("non-string header value", { ["X-Test"] = {} })
rejects("colon in header name", { ["X-Test: abc"] = "x" })
rejects("newline in header name", { ["X-Test\r\nInjected"] = "x" })
rejects("newline in header value", { ["X-Test"] = "abc\r\nInjected: yes" })
check(not pcall(fetch.get_url, "file:///etc/passwd"),
    "get_url(url) without an output file did not raise an error")
