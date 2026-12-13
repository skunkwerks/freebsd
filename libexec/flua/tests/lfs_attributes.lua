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

-- Regular file: full table
local attrs = lfs.attributes("file")
check(type(attrs) == "table", "attributes(file) did not return a table")
check(attrs.mode == "file", "expected mode 'file', got " .. tostring(attrs.mode))
check(attrs.size == 5, "expected size 5, got " .. tostring(attrs.size))
check(attrs.permissions == "640",
    "expected permissions '640', got " .. tostring(attrs.permissions))
for _, k in ipairs({"dev", "ino", "nlink", "uid", "gid", "rdev", "access",
    "modification", "change"}) do
	check(math.type(attrs[k]) == "integer", "expected integer for " .. k)
end
check(attrs.target == nil, "unexpected target for attributes()")

-- Directory
check(lfs.attributes("subdir", "mode") == "directory",
    "expected subdir mode 'directory'")

-- Single member request
check(lfs.attributes("file", "size") == 5, "attributes(file, 'size') ~= 5")

-- Table reuse
local t = {}
check(lfs.attributes("file", t) == t, "attributes(file, t) did not reuse t")
check(t.mode == "file", "reused table missing mode")

-- Invalid member name raises an error
local ok = pcall(lfs.attributes, "file", "bogus")
check(not ok, "attributes(file, 'bogus') did not raise an error")

-- Symlinks are followed
check(lfs.attributes("link", "mode") == "file",
    "attributes(link) did not follow the symlink")

-- Nonexistent path
local res, msg, code = lfs.attributes("nonexistent")
check(res == nil, "attributes(nonexistent) did not return nil")
check(type(msg) == "string", "attributes(nonexistent) missing error message")
check(code == 2, "expected ENOENT (2), got " .. tostring(code))
