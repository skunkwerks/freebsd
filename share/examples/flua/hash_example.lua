#!/usr/libexec/flua
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Example using the hash module to compute SHA-256 digests.

local hash = require("hash")

-- Feed data in pieces...
local h = hash.sha256()
h:update("Hello, ")
h:update("World!")
print("SHA256 of 'Hello, World!':", h:hexdigest())

-- ...or all at once, by passing it to the constructor.
print("Same thing in one call:  ", hash.sha256("Hello, World!"):hexdigest())

-- digest() returns the raw bytes instead of a hex string.
local raw = hash.sha256("abc"):digest()
print("Digest length:", #raw, "bytes")

-- The digest and block sizes are available as fields.
print("Digest size:", h.digest_size, "bytes")
print("Block size: ", h.block_size, "bytes")
