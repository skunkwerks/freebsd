#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

-- Round trip over a Unix stream socket.  The peer (nc -lU) is listening on
-- the path given as the first argument, sends "pong\n" and records what it
-- receives for the caller to verify.

local posix = require("posix")
local socket = posix.sys.socket
local unistd = posix.unistd

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local path = arg[1]
check(path ~= nil, "usage: posix_socket.lua SOCKPATH")

local fd, err = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
check(fd ~= nil, "socket: " .. tostring(err))
check(math.type(fd) == "integer" and fd >= 0,
    "socket() returned " .. tostring(fd))

-- family defaults to AF_UNIX when omitted
local ok, err = socket.connect(fd, { path = path })
check(ok == 0, "connect: " .. tostring(err))

local n, err = unistd.write(fd, "ping\n")
check(n == 5, "write: " .. tostring(err))

local reply, err = unistd.read(fd, 1024)
check(reply == "pong\n", "read: " .. tostring(reply or err))

check(unistd.close(fd) == 0, "close failed")

-- An explicit family is accepted too, and a datagram socket can be made.
local dfd, err = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
check(dfd ~= nil, "socket(SOCK_DGRAM): " .. tostring(err))
check(unistd.close(dfd) == 0, "close(dgram) failed")
