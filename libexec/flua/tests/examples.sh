#-
# SPDX-License-Identifier: BSD-2-Clause
#

# Run the example scripts shipped in share/examples/flua, so they keep
# working as the modules they demonstrate evolve.

FLUA=/usr/libexec/flua
EXAMPLES=/usr/share/examples/flua

atf_test_case fbsd
fbsd_head()
{
	atf_set "descr" "fbsd_example.lua runs programs with fbsd.exec()"
}
fbsd_body()
{
	atf_check -s exit:0 -o match:"hello from a child process" \
	    ${FLUA} ${EXAMPLES}/fbsd_example.lua
}

atf_test_case fetch
fetch_head()
{
	atf_set "descr" "fetch_example.lua parses URLs and transfers files"
	atf_set "require.config" "allow_network_access"
	atf_set "timeout" "120"
}
fetch_body()
{
	atf_check -s exit:0 -o match:"host +www.freebsd.org" \
	    -o match:"POST succeeded" \
	    ${FLUA} ${EXAMPLES}/fetch_example.lua
}

atf_test_case hash
hash_head()
{
	atf_set "descr" "hash_example.lua computes SHA-256 digests"
}
hash_body()
{
	atf_check -s exit:0 \
	    -o match:"dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f" \
	    -o match:"Digest size:.*32" -o match:"Block size:.*64" \
	    ${FLUA} ${EXAMPLES}/hash_example.lua
}

atf_test_case lfs
lfs_head()
{
	atf_set "descr" "lfs_example.lua lists and manipulates the filesystem"
}
lfs_body()
{
	atf_check -s exit:0 -o match:"Removed directory" \
	    ${FLUA} ${EXAMPLES}/lfs_example.lua
	atf_check -s exit:0 test ! -d test_dir
}

atf_test_case posix
posix_head()
{
	atf_set "descr" "posix_example.lua uses the posix module"
}
posix_body()
{
	atf_check -s exit:0 -o match:"matches '\*.lua': yes" \
	    -o match:"Received:.*hello from child" \
	    ${FLUA} ${EXAMPLES}/posix_example.lua
}

atf_test_case ucl
ucl_head()
{
	atf_set "descr" "ucl_example.lua parses and emits UCL"
}
ucl_body()
{
	atf_check -s exit:0 -o match:"Host:.*localhost" \
	    -o match:"Expanded variable:.*example.com" \
	    ${FLUA} ${EXAMPLES}/ucl_example.lua
}

atf_init_test_cases()
{
	atf_add_test_case fbsd
	atf_add_test_case fetch
	atf_add_test_case hash
	atf_add_test_case lfs
	atf_add_test_case posix
	atf_add_test_case ucl
}
