#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

local lfs = require("lfs")

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local seen = {}
for ent in lfs.dir(".") do
	seen[ent] = true
end
for _, name in ipairs({".", "..", "a", "b", "c"}) do
	check(seen[name], "lfs.dir did not return " .. name)
end

check(lfs.dir("nonexistent") == nil, "lfs.dir(nonexistent) did not return nil")
