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

-- Symlink: full table describes the link itself
local attrs = lfs.symlinkattributes("link")
check(type(attrs) == "table", "symlinkattributes(link) did not return a table")
check(attrs.mode == "link", "expected mode 'link', got " .. tostring(attrs.mode))
check(attrs.target == "file",
    "expected target 'file', got " .. tostring(attrs.target))
check(attrs.ino ~= lfs.attributes("file", "ino"),
    "symlinkattributes(link) followed the link")

-- Single member requests
check(lfs.symlinkattributes("link", "mode") == "link",
    "symlinkattributes(link, 'mode') ~= 'link'")
check(lfs.symlinkattributes("link", "target") == "file",
    "symlinkattributes(link, 'target') ~= 'file'")

-- Table reuse
local t = {}
check(lfs.symlinkattributes("link", t) == t,
    "symlinkattributes(link, t) did not reuse t")
check(t.target == "file", "reused table missing target")

-- attributes() still follows the link
check(lfs.attributes("link", "mode") == "file",
    "attributes(link) did not follow the symlink")

-- Regular file: same as attributes(), no target
attrs = lfs.symlinkattributes("file")
check(attrs.mode == "file", "expected mode 'file' for regular file")
check(attrs.size == 5, "expected size 5, got " .. tostring(attrs.size))
check(attrs.target == nil, "unexpected target for regular file")
check(lfs.symlinkattributes("file", "target") == nil,
    "symlinkattributes(file, 'target') ~= nil")

-- Dangling symlink
check(lfs.symlinkattributes("dangling", "mode") == "link",
    "symlinkattributes(dangling) did not describe the link")
check(lfs.symlinkattributes("dangling", "target") == "nonexistent",
    "unexpected target for dangling link")
check(lfs.attributes("dangling") == nil,
    "attributes(dangling) did not fail")

-- Invalid member name raises an error
local ok = pcall(lfs.symlinkattributes, "link", "bogus")
check(not ok, "symlinkattributes(link, 'bogus') did not raise an error")

-- Nonexistent path
local res, msg, code = lfs.symlinkattributes("nonexistent")
check(res == nil, "symlinkattributes(nonexistent) did not return nil")
check(type(msg) == "string",
    "symlinkattributes(nonexistent) missing error message")
check(code == 2, "expected ENOENT (2), got " .. tostring(code))
