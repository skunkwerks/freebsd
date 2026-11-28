#-
# SPDX-License-Identifier: BSD-2-Clause
#

atf_test_case attributes
attributes_body()
{
	printf "hello" > file
	chmod 640 file
	mkdir subdir
	ln -s file link
	atf_check -s exit:0 /usr/libexec/flua \
	    $(atf_get_srcdir)/lfs_attributes.lua
}

atf_test_case dir
dir_body()
{
	touch a b c
	atf_check -s exit:0 /usr/libexec/flua $(atf_get_srcdir)/lfs_dir.lua
}

atf_test_case mkdir_rmdir
mkdir_rmdir_body()
{
	atf_check -s exit:0 /usr/libexec/flua \
	    $(atf_get_srcdir)/lfs_mkdir_rmdir.lua
}

atf_test_case symlinkattributes
symlinkattributes_body()
{
	printf "hello" > file
	ln -s file link
	ln -s nonexistent dangling
	atf_check -s exit:0 /usr/libexec/flua \
	    $(atf_get_srcdir)/lfs_symlinkattributes.lua
}

atf_init_test_cases()
{
	atf_add_test_case attributes
	atf_add_test_case dir
	atf_add_test_case mkdir_rmdir
	atf_add_test_case symlinkattributes
}
