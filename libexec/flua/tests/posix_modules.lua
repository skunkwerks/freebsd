#!/usr/libexec/flua
---
-- SPDX-License-Identifier: BSD-2-Clause
--

-- Every function lposix(3lua) documents must live in the submodule the
-- manual page says it does, and nowhere else.

local posix = require("posix")

local function check(cond, msg)
	if not cond then
		error(msg, 2)
	end
end

local documented = {
	["fnmatch"] = { "fnmatch" },
	["libgen"] = { "basename", "dirname" },
	["stdlib"] = { "realpath" },
	["sys.socket"] = { "socket", "connect", "bind", "listen", "accept" },
	["sys.stat"] = { "chmod" },
	["sys.utsname"] = { "uname" },
	["sys.wait"] = { "wait" },
	["unistd"] = { "_exit", "chown", "close", "dup2", "execp", "fork",
	    "getpid", "pipe", "read", "write" },
}

local function submodule(name)
	local t = posix
	for part in name:gmatch("[^.]+") do
		t = t[part]
		check(type(t) == "table", "posix." .. name .. " is not a table")
	end
	return t
end

-- Each documented function is present...
for modname, funcs in pairs(documented) do
	local mod = submodule(modname)
	for _, fname in ipairs(funcs) do
		check(type(mod[fname]) == "function",
		    "posix." .. modname .. "." .. fname .. " is missing")
	end
end

-- ...and nothing undocumented is.
for modname, funcs in pairs(documented) do
	local mod = submodule(modname)
	local want = {}
	for _, fname in ipairs(funcs) do
		want[fname] = true
	end
	for k, v in pairs(mod) do
		if type(v) == "function" then
			check(want[k],
			    "posix." .. modname .. "." .. k .. " is undocumented")
		end
	end
end

-- Previously the manual page placed these in the wrong submodule.
check(posix.stdlib._exit == nil, "_exit should not be in posix.stdlib")
check(posix.sys.stat.chown == nil, "chown should not be in posix.sys.stat")

-- posix.sys.socket also exports the constants connect() needs.
local socket = posix.sys.socket
check(math.type(socket.AF_UNIX) == "integer", "AF_UNIX is not an integer")
check(math.type(socket.SOCK_STREAM) == "integer",
    "SOCK_STREAM is not an integer")
check(math.type(socket.SOCK_DGRAM) == "integer",
    "SOCK_DGRAM is not an integer")
check(socket.SOCK_STREAM ~= socket.SOCK_DGRAM,
    "SOCK_STREAM and SOCK_DGRAM are equal")
check(math.type(socket.SOMAXCONN) == "integer" and socket.SOMAXCONN > 0,
    "SOMAXCONN is not a positive integer")
