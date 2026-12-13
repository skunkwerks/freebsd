#!/usr/libexec/flua
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Example using the UCL module to parse configuration data.

local ucl = require("ucl")

-- Create a parser and feed it some UCL.
local parser = ucl.parser()
local ok, err = parser:parse_string([[
# Server configuration
server {
    host = "localhost";
    port = 8080;

    # Array of allowed origins
    origins [
        "https://example.com",
        "https://test.com"
    ];

    # Nested object
    ssl {
        enabled = true;
        cert = "/path/to/cert.pem";
    }
}
]])
if not ok then
	error("parse failed: " .. err)
end

-- get_object() converts the result into plain Lua tables.
local obj = parser:get_object()
print("Server configuration:")
print("  Host:", obj.server.host)
print("  Port:", obj.server.port)
print("  Allowed origins:")
for _, origin in ipairs(obj.server.origins) do
	print("    -", origin)
end
print("  SSL enabled:", obj.server.ssl.enabled)
print("  Certificate:", obj.server.ssl.cert)

-- Variables are expanded while parsing.
local p2 = ucl.parser()
p2:register_variable("HOSTNAME", "example.com")
assert(p2:parse_string('domain = "$HOSTNAME";'))
print("\nExpanded variable:", p2:get_object().domain)

-- Lua tables can be emitted as UCL or JSON.
print("\nAs compact JSON:")
print(ucl.to_json(obj, true))
print("\nAs UCL:")
print(ucl.to_format(obj.server.ssl, "ucl"))
