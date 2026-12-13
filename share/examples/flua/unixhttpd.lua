#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--
-- A small HTTP daemon on a Unix-domain socket.  Every request is appended
-- to a log file and answered with 200 OK, or with 503 Service Unavailable
-- if the log could not be written.  One request in three is answered with
-- 418 I'm a teapot instead, to keep clients honest about error handling.
--
-- usage: unixhttpd.lua [socket-path [log-path]]
--
-- Run it under daemon(8) to detach it:
--
--	daemon -p /var/run/flua.pid /usr/libexec/flua \
--	    /usr/share/examples/flua/unixhttpd.lua
--
-- and talk to it with nc(1):
--
--	printf 'POST / HTTP/1.1\r\nHost: localhost\r\n\
--	    Content-Length: 5\r\n\r\nhello' | nc -NU /var/run/flua.sock

local posix = require("posix")
local socket = posix.sys.socket
local unistd = posix.unistd

local socket_path = arg[1] or "/var/run/flua.sock"
local log_path = arg[2] or "/var/log/flua.log"

local EINTR = 4

local function warn(...)
	io.stderr:write("unixhttpd: ", table.concat({...}, " "), "\n")
end

-- Append one line to the log.  Returns true, or nil and an error message.
local function log(line)
	local f, err = io.open(log_path, "a")
	if not f then
		return nil, err
	end
	local ok, werr = f:write(os.date("!%Y-%m-%dT%H:%M:%SZ "), line, "\n")
	f:close()
	if not ok then
		return nil, werr
	end
	return true
end

-- Read one HTTP request: the headers, then as many body bytes as
-- Content-Length announces.  Returns the raw request, or nil and an error.
local function read_request(fd)
	local data = ""
	while true do
		local chunk, err = unistd.read(fd, 4096)
		if not chunk then
			return nil, err
		end
		if chunk == "" then
			break
		end
		data = data .. chunk
		local _, headers_end = data:find("\r\n\r\n", 1, true)
		if headers_end then
			local length = tonumber(data:match(
			    "\r\n[Cc]ontent%-[Ll]ength:%s*(%d+)")) or 0
			if #data >= headers_end + length then
				break
			end
		end
	end
	return data
end

local function respond(fd, status, reason)
	local body = reason .. "\n"
	unistd.write(fd, string.format("HTTP/1.1 %d %s\r\n" ..
	    "Content-Type: text/plain\r\nContent-Length: %d\r\n" ..
	    "Connection: close\r\n\r\n%s", status, reason, #body, body))
end

local function handle(fd)
	local request, err = read_request(fd)
	if not request then
		warn("read:", tostring(err))
		return respond(fd, 503, "Service Unavailable")
	end

	-- Log the request line and, collapsed onto it, any body.
	local message = request:match("^[^\r\n]*")
	local body = request:match("\r\n\r\n(.*)$") or ""
	if #body > 0 then
		message = message .. " " .. body:gsub("%s+", " ")
	end

	local ok, lerr = log(message)
	if not ok then
		warn("cannot write log:", tostring(lerr))
		respond(fd, 503, "Service Unavailable")
	elseif math.random(3) == 1 then
		respond(fd, 418, "I'm a teapot")
	else
		respond(fd, 200, "OK")
	end
end

local fd, err = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
if not fd then
	warn("socket:", err)
	os.exit(1)
end
os.remove(socket_path)	-- left over from an earlier run
local ok, err = socket.bind(fd, { path = socket_path })
if not ok then
	warn("bind " .. socket_path .. ":", err)
	os.exit(1)
end
ok, err = socket.listen(fd)
if not ok then
	warn("listen:", err)
	os.exit(1)
end

ok, err = log("listening on " .. socket_path)
if not ok then
	warn("cannot write log:", tostring(err))
end

while true do
	local cfd, aerr, errno = socket.accept(fd)
	if cfd then
		handle(cfd)
		unistd.close(cfd)
	elseif errno ~= EINTR then
		warn("accept:", aerr)
		os.exit(1)
	end
end
