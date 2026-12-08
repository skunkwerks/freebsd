#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

-- Serve one connection on a Unix stream socket.  The child connects and
-- sends "ping", the parent accepts, checks it and answers "pong".

local posix = require("posix")
local socket = posix.sys.socket
local unistd = posix.unistd

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local path = "server.sock"

local fd, err = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
check(fd ~= nil, "socket: " .. tostring(err))
local ok, err = socket.bind(fd, { path = path })
check(ok == 0, "bind: " .. tostring(err))
ok, err = socket.listen(fd, 1)
check(ok == 0, "listen: " .. tostring(err))

local pid = posix.unistd.fork()
check(pid ~= nil, "fork() failed")
if pid == 0 then
	-- child: client side
	local cfd = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	if cfd == nil or socket.connect(cfd, { path = path }) ~= 0 then
		unistd._exit(1)
	end
	unistd.write(cfd, "ping\n")
	local reply = unistd.read(cfd, 1024)
	unistd.close(cfd)
	unistd._exit(reply == "pong\n" and 0 or 2)
end

-- parent: server side
local cfd, err = socket.accept(fd)
check(cfd ~= nil, "accept: " .. tostring(err))
local request, err = unistd.read(cfd, 1024)
check(request == "ping\n", "read: " .. tostring(request or err))
check(unistd.write(cfd, "pong\n") == 5, "write failed")
check(unistd.close(cfd) == 0, "close(cfd) failed")
check(unistd.close(fd) == 0, "close(fd) failed")

local wpid, how, status = posix.sys.wait.wait()
check(wpid == pid, "wait() returned " .. tostring(wpid))
check(how == "exited" and status == 0,
    "client " .. tostring(how) .. " with status " .. tostring(status))
