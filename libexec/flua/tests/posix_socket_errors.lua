#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

local posix = require("posix")
local socket = posix.sys.socket
local unistd = posix.unistd

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local EAFNOSUPPORT = 47
local ENOENT = 2

-- Failed syscalls return nil, strerror, errno
local fd, msg, code = socket.socket(9999, socket.SOCK_STREAM)
check(fd == nil, "socket(9999) did not return nil")
check(type(msg) == "string", "socket(9999) missing error message")
check(code == EAFNOSUPPORT,
    "expected EAFNOSUPPORT (47), got " .. tostring(code))

fd = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
check(fd ~= nil, "socket(AF_UNIX) failed")

local ok, msg, code = socket.connect(fd, { path = "nonexistent" })
check(ok == nil, "connect(nonexistent) did not return nil")
check(type(msg) == "string", "connect(nonexistent) missing error message")
check(code == ENOENT, "expected ENOENT (2), got " .. tostring(code))

-- Bad arguments raise errors
local function raises(pattern, f, ...)
	local ok, err = pcall(f, ...)
	check(not ok, "expected an error matching " .. pattern)
	check(string.find(err, pattern, 1, true) ~= nil,
	    "error '" .. tostring(err) .. "' does not match " .. pattern)
end

raises("only AF_UNIX is supported", socket.connect, fd,
    { family = socket.AF_UNIX + 1, path = "x" })
raises("needs a 'path'", socket.connect, fd, {})
raises("path too long", socket.connect, fd, { path = string.rep("x", 1024) })
raises("table expected", socket.connect, fd, "not a table")
raises("number expected", socket.socket, "AF_UNIX", socket.SOCK_STREAM)

check(unistd.close(fd) == 0, "close failed")
