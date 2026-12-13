#-
# SPDX-License-Identifier: BSD-2-Clause
#

FLUA=/usr/libexec/flua

atf_test_case modules
modules_head()
{
	atf_set "descr" "posix submodules export the functions lposix(3lua) documents"
}
modules_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/posix_modules.lua
}

atf_test_case examples
examples_head()
{
	atf_set "descr" "The lposix(3lua) uname and fork examples work"
}
examples_body()
{
	atf_check -s exit:0 -o inline:"$(uname -s) $(uname -r)\n" \
	    ${FLUA} $(atf_get_srcdir)/posix_examples.lua
}

atf_test_case socket
socket_head()
{
	atf_set "descr" "Connect to a Unix stream socket and exchange data"
	atf_set "require.progs" "nc"
}
socket_body()
{
	printf 'pong\n' > reply
	timeout 10 nc -N -lU sock < reply > received &
	nc_pid=$!
	tries=0
	while [ ! -S sock ]; do
		sleep 0.1
		tries=$((tries + 1))
		[ ${tries} -lt 50 ] || atf_fail "nc did not create sock"
	done

	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/posix_socket.lua sock
	wait ${nc_pid}
	atf_check -s exit:0 -o inline:"ping\n" cat received
}

atf_test_case socket_server
socket_server_head()
{
	atf_set "descr" "bind(), listen() and accept() a Unix stream socket"
}
socket_server_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/posix_socket_server.lua
	atf_check -s exit:0 test -S server.sock
}

atf_test_case socket_errors
socket_errors_head()
{
	atf_set "descr" "socket() and connect() report errors as documented"
}
socket_errors_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/posix_socket_errors.lua
}

atf_init_test_cases()
{
	atf_add_test_case modules
	atf_add_test_case examples
	atf_add_test_case socket
	atf_add_test_case socket_server
	atf_add_test_case socket_errors
}
