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
local EINVAL = 22
local EADDRINUSE = 48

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

-- bind() into a directory that does not exist
ok, msg, code = socket.bind(fd, { path = "nonexistent/dir/sock" })
check(ok == nil, "bind(nonexistent/dir/sock) did not return nil")
check(code == ENOENT, "bind: expected ENOENT (2), got " .. tostring(code))

-- bind() to a path that is already a socket
check(socket.bind(fd, { path = "taken.sock" }) == 0, "bind(taken.sock) failed")
local fd2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ok, msg, code = socket.bind(fd2, { path = "taken.sock" })
check(ok == nil, "second bind(taken.sock) did not return nil")
check(code == EADDRINUSE,
    "bind: expected EADDRINUSE (48), got " .. tostring(code))

-- accept() on a socket that is not listening
ok, msg, code = socket.accept(fd2)
check(ok == nil, "accept(unlistened) did not return nil")
check(code == EINVAL, "accept: expected EINVAL (22), got " .. tostring(code))
check(unistd.close(fd2) == 0, "close(fd2) failed")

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
raises("only AF_UNIX is supported", socket.bind, fd,
    { family = socket.AF_UNIX + 1, path = "x" })
raises("needs a 'path'", socket.bind, fd, {})
raises("number expected", socket.listen, "fd")
raises("number expected", socket.accept)
raises("number expected", socket.socket, "AF_UNIX", socket.SOCK_STREAM)

check(unistd.close(fd) == 0, "close failed")
