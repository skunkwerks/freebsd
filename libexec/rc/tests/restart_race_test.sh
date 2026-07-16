#!/usr/libexec/atf-sh
#-
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Dave Cottlehuber <dch@FreeBSD.org>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
#

#
# Regression test for a race condition in rc.subr restart when using
# daemon(8) with -p (child pidfile) but no -P (supervisor pidfile).
#
# The restart path runs stop and start in separate subshells:
#   ( run_rc_command stop )
#   ( run_rc_command start )
#
# After stop sends SIGTERM to the child and wait_for_pids returns, the
# child process may still be a zombie until daemon(8) reaps it and
# removes the pidfile.  The start subshell fires immediately, reads the
# stale pidfile, finds the zombie via ps(1), and fails with "already
# running?".
#
# This is the pattern used by many ports (grafana, prometheus, loki, etc.)
# that set procname to the actual binary and command to /usr/sbin/daemon
# with only the -p flag.
#

atf_test_case restart_daemon_pidfile_race
restart_daemon_pidfile_race_head()
{
	atf_set "descr" "Verify that after wait_for_pids the pidfile is " \
		"removed and the process is not visible in ps(1)"
	atf_set "require.user" "root"
	atf_set "timeout" "120"
}

restart_daemon_pidfile_race_body()
{
	__name="$(atf_get ident)"
	__pidfile="$(mktemp -t "${__name}.pid")"
	__child="$(mktemp -t "${__name}.child")"

	# Build a small daemon that simulates graceful shutdown: it traps
	# SIGTERM and delays 50ms before exiting, like a real service
	# flushing buffers.
	cat > "${__child}.c" <<'CEOF'
#include <signal.h>
#include <unistd.h>
int got_term;
void handler(int sig) { got_term = 1; }
int main(void) {
	signal(SIGTERM, handler);
	while (!got_term) sleep(600);
	usleep(50000);
	return 0;
}
CEOF
	cc -o "$__child" "${__child}.c" || atf_fail "failed to compile helper"

	. /etc/rc.subr

	__hits=0
	__iterations=200
	for _i in $(jot "$__iterations"); do
		rm -f "$__pidfile"
		/usr/sbin/daemon -p "$__pidfile" "$__child"

		# Wait for pidfile with a valid pid (timeout 5s).
		__pid=""
		__wait=0
		while [ -z "$__pid" ] && [ "$__wait" -lt 50 ]; do
			[ -f "$__pidfile" ] && __pid=$(cat "$__pidfile")
			[ -z "$__pid" ] && sleep 0.1
			__wait=$((__wait + 1))
		done
		[ -z "$__pid" ] && continue

		kill -TERM "$__pid"
		wait_for_pids "$__pid" >/dev/null 2>&1

		if [ -f "$__pidfile" ] || \
		    ps -p "$__pid" -o pid= >/dev/null 2>&1; then
			__hits=$((__hits + 1))
		fi

		# Let daemon(8) supervisor finish cleanup (timeout 5s).
		__wait=0
		while [ -f "$__pidfile" ] && [ "$__wait" -lt 50 ]; do
			sleep 0.1
			__wait=$((__wait + 1))
		done
	done

	# Clean up.
	rm -f "$__child" "${__child}.c" "$__pidfile"

	if [ "$__hits" -ne 0 ]; then
		atf_fail "stale pidfile/zombie seen ${__hits}/${__iterations}" \
		    " times after wait_for_pids returned"
	fi
}

atf_init_test_cases()
{
	atf_add_test_case restart_daemon_pidfile_race
}
