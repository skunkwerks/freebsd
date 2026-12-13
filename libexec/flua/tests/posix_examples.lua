#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

-- The examples from lposix(3lua), lightly instrumented.

local posix = require("posix")

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

-- Get system information:
local info = posix.sys.utsname.uname()
check(type(info) == "table", "uname() did not return a table")
check(type(info.sysname) == "string", "uname().sysname is not a string")
check(type(info.release) == "string", "uname().release is not a string")
print(info.sysname .. " " .. info.release)

-- Create a child process:
local pid = posix.unistd.fork()
check(pid ~= nil, "fork() failed")
if pid == 0 then
	-- child process
	posix.unistd._exit(7)
else
	-- parent process
	local wpid, how, status = posix.sys.wait.wait()
	check(wpid == pid, "wait() returned pid " .. tostring(wpid) ..
	    ", expected " .. tostring(pid))
	check(how == "exited", "child did not exit, got " .. tostring(how))
	check(status == 7, "child exit status " .. tostring(status) ..
	    ", expected 7")
end
