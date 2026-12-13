#!/usr/libexec/flua
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Example using the FreeBSD-specific module to run other programs.

local fbsd = require("fbsd")

-- exec() takes the command and its arguments as a table and searches PATH.
-- With a second argument of true the child's standard output is captured
-- and can be read through proc:stdout().
local proc = assert(fbsd.exec({"ls", "-l", "/"}, true))
print("Root directory listing:")
for line in proc:stdout():lines() do
	print("  " .. line)
end
-- close() waits for the child to exit.
proc:close()

-- Without capture, the child shares our standard output.
local echo = assert(fbsd.exec({"echo", "hello from a child process"}))
echo:close()
