#!/usr/libexec/flua
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Example using the POSIX module.

local posix = require("posix")

-- System information
local info = posix.sys.utsname.uname()
print("System information:")
print("  OS:     ", info.sysname)
print("  Release:", info.release)
print("  Machine:", info.machine)
print("  PID:    ", posix.unistd.getpid())

-- Path manipulation
local path = "/usr/local/etc/rc.conf"
print("\nPath operations on " .. path .. ":")
print("  basename:", posix.libgen.basename(path))
print("  dirname: ", posix.libgen.dirname(path))
print("  realpath of /etc/../etc/passwd:",
    posix.stdlib.realpath("/etc/../etc/passwd"))

-- Pattern matching: fnmatch() returns 0 on a match, like fnmatch(3).
local pattern = "*.lua"
local matched = posix.fnmatch.fnmatch(pattern, "example.lua", 0) == 0
print(string.format("\n'example.lua' matches '%s': %s", pattern,
    matched and "yes" or "no"))

-- Processes: a child writes to the parent through a pipe.
print("\nProcess operations:")
local rfd, wfd = posix.unistd.pipe()
local pid = posix.unistd.fork()
if pid == 0 then
	-- child process
	posix.unistd.close(rfd)
	posix.unistd.write(wfd, "hello from child " .. posix.unistd.getpid())
	posix.unistd._exit(0)
end
-- parent process
posix.unistd.close(wfd)
print("  Received:", posix.unistd.read(rfd, 1024))
posix.unistd.close(rfd)
local wpid, how, status = posix.sys.wait.wait()
print("  Child", wpid, how, "with status", status)
