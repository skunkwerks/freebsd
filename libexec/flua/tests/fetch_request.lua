#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

-- fetch_request.lua METHOD URL FILE [NAME=VALUE ...]
--
-- GET downloads URL into FILE; PUT and POST upload FILE to URL.  Any further
-- arguments are HTTP headers passed in the optional headers table.

local fetch = require("fetch")

local method, url, file = arg[1], arg[2], arg[3]
if method == nil or url == nil or file == nil then
	error("usage: fetch_request.lua METHOD URL FILE [NAME=VALUE ...]")
end

local headers
if #arg > 3 then
	headers = {}
	for i = 4, #arg do
		local name, value = arg[i]:match("^([^=]+)=(.*)$")
		if name == nil then
			error("bad header argument: " .. arg[i])
		end
		headers[name] = value
	end
end

local funcs = {
	GET = fetch.get_url,
	PUT = fetch.put_url,
	POST = fetch.post_url,
}
local f = funcs[method]
if f == nil then
	error("unknown method " .. method)
end

local ok, err = f(url, file, headers)
if ok ~= true then
	error(method .. " " .. url .. ": " .. tostring(err))
end
