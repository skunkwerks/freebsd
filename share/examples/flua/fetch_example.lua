#!/usr/libexec/flua
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Example using the fetch module to pick URLs apart and transfer files.

local fetch = require("fetch")

-- Split a URL into its components.
local url = "https://user:secret@www.freebsd.org:8443/releases/?arch=amd64"
local parts = assert(fetch.parse_url(url))
print("Components of " .. url .. ":")
for _, field in ipairs({"scheme", "user", "password", "host", "port", "doc"}) do
	print(string.format("  %-9s %s", field, tostring(parts[field])))
end

-- get_url() downloads into a file.  file:// URLs work as well as http(s).
local out = os.tmpname()
local ok, err = fetch.get_url("file:///etc/rc.conf", out)
if ok then
	local f = io.open(out)
	print("\nFirst line of /etc/rc.conf via file://: " .. (f:read("l") or ""))
	f:close()
else
	print("\nget_url failed: " .. err)
end

-- Headers go in an optional table.  This one needs network access.
ok, err = fetch.get_url("https://www.freebsd.org/", out,
    { ["User-Agent"] = "flua-example/1.0", ["Accept"] = "text/html" })
if ok then
	local f = io.open(out)
	print("Fetched the FreeBSD home page: " .. f:seek("end") .. " bytes")
	f:close()
else
	print("Fetching the FreeBSD home page failed: " .. err)
end
os.remove(out)

-- post_url() and put_url() send a file as the request body.
local body = os.tmpname()
local f = io.open(body, "w")
f:write("key=value")
f:close()
ok, err = fetch.post_url("https://httpbin.org/post", body,
    { ["Content-Type"] = "application/x-www-form-urlencoded" })
print(ok and "POST succeeded" or "POST failed: " .. err)
os.remove(body)
