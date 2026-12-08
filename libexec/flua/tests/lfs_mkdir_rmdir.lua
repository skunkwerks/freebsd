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

check(lfs.mkdir("newdir") == true, "mkdir(newdir) failed")
check(lfs.attributes("newdir", "mode") == "directory",
    "newdir is not a directory")

local res, msg, code = lfs.mkdir("newdir")
check(res == nil, "second mkdir(newdir) did not fail")
check(type(msg) == "string", "mkdir failure missing error message")
check(code == 17, "expected EEXIST (17), got " .. tostring(code))

check(lfs.rmdir("newdir") == true, "rmdir(newdir) failed")
check(lfs.attributes("newdir") == nil, "newdir still exists")

res, msg, code = lfs.rmdir("newdir")
check(res == nil, "second rmdir(newdir) did not fail")
check(type(msg) == "string", "rmdir failure missing error message")
check(code == 2, "expected ENOENT (2), got " .. tostring(code))
