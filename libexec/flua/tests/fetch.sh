#-
# SPDX-License-Identifier: BSD-2-Clause
#

FLUA=/usr/libexec/flua

# Serve the canned HTTP response in ./response once on a free localhost port,
# capturing whatever the client sends in ./request.  Sets ${port} and
# ${nc_pid}; callers wait on ${nc_pid} before inspecting ./request.
http_server()
{
	local nc_child tries

	timeout 10 nc -N -l 127.0.0.1 0 < response > request &
	nc_pid=$!

	# Port 0 lets the kernel pick a free port; read it back from the
	# listening socket of the nc that timeout(1) spawned.
	port=
	tries=0
	while [ -z "${port}" ]; do
		nc_child=$(pgrep -P ${nc_pid})
		if [ -n "${nc_child}" ]; then
			port=$(sockstat -4lq -P tcp | awk -v pid="${nc_child}" \
			    '$3 == pid { sub(".*:", "", $6); print $6 }')
		fi
		[ -n "${port}" ] && break
		sleep 0.1
		tries=$((tries + 1))
		[ ${tries} -lt 50 ] || atf_fail "nc did not start listening"
	done
}

http_response()
{
	local body=$1

	printf 'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
	    ${#body} "${body}" > response
}

atf_test_case parse_url
parse_url_head()
{
	atf_set "descr" "parse_url() splits URLs into their components"
}
parse_url_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_parse_url.lua
}

atf_test_case get_file
get_file_head()
{
	atf_set "descr" "get_url() copies a file:// URL to the output file"
}
get_file_body()
{
	printf 'hello, world\n' > src
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_request.lua \
	    GET "file://$(pwd)/src" out
	atf_check -s exit:0 cmp src out
}

atf_test_case get_errors
get_errors_head()
{
	atf_set "descr" "get_url() returns nil and a message on failure"
}
get_errors_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_get_errors.lua
}

atf_test_case get_http
get_http_head()
{
	atf_set "descr" "get_url() performs an HTTP GET"
	atf_set "require.progs" "nc"
}
get_http_body()
{
	http_response 'hello'
	http_server
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_request.lua \
	    GET "http://127.0.0.1:${port}/path?q=1" out
	wait ${nc_pid}
	atf_check -s exit:0 -o inline:"hello" cat out
	atf_check -s exit:0 -o ignore grep -q '^GET /path?q=1 HTTP/1.1' request
	atf_check -s exit:0 -o ignore grep -q "^Host: 127.0.0.1:${port}" request
}

atf_test_case get_http_headers
get_http_headers_head()
{
	atf_set "descr" "get_url() sends the caller's HTTP headers"
	atf_set "require.progs" "nc"
}
get_http_headers_body()
{
	http_response 'hello'
	http_server
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_request.lua \
	    GET "http://127.0.0.1:${port}/" out \
	    "X-Flua-Test=abc" "Accept=application/json"
	wait ${nc_pid}
	atf_check -s exit:0 -o ignore grep -q '^X-Flua-Test: abc' request
	atf_check -s exit:0 -o ignore grep -q '^Accept: application/json' request
}

upload_body()
{
	local method=$1

	printf 'payload' > body
	http_response 'ok'
	http_server
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_request.lua \
	    ${method} "http://127.0.0.1:${port}/upload" body \
	    "Content-Type=text/plain"
	wait ${nc_pid}
	atf_check -s exit:0 -o ignore \
	    grep -q "^${method} /upload HTTP/1.1" request
	atf_check -s exit:0 -o ignore grep -q '^Content-Type: text/plain' request
	atf_check -s exit:0 -o ignore grep -q '^Content-Length: 7' request
	atf_check -s exit:0 -o ignore grep -q '^payload$' request
}

atf_test_case put_http
put_http_head()
{
	atf_set "descr" "put_url() sends the file as the body of an HTTP PUT"
	atf_set "require.progs" "nc"
}
put_http_body()
{
	upload_body PUT
}

atf_test_case post_http
post_http_head()
{
	atf_set "descr" "post_url() sends the file as the body of an HTTP POST"
	atf_set "require.progs" "nc"
}
post_http_body()
{
	upload_body POST
}

atf_test_case upload_errors
upload_errors_head()
{
	atf_set "descr" "put_url() and post_url() return nil and a message on failure"
}
upload_errors_body()
{
	atf_check -s exit:0 ${FLUA} $(atf_get_srcdir)/fetch_upload_errors.lua
}

atf_init_test_cases()
{
	atf_add_test_case parse_url
	atf_add_test_case get_file
	atf_add_test_case get_errors
	atf_add_test_case get_http
	atf_add_test_case get_http_headers
	atf_add_test_case put_http
	atf_add_test_case post_http
	atf_add_test_case upload_errors
}
