#
# SPDX-License-Identifier: BSD-2-Clause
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

GUID='<guid isPermaLink="false">15.1-RELEASE-p4</guid>'

# Build a minimal source tree: newvers.sh only needs sys/conf/newvers.sh
# and sys/sys/param.h, found relative to the script's own location.
setup_tree()
{
	mkdir -p src/sys/conf src/sys/sys
	cp "$(atf_get_srcdir)/newvers.sh" src/sys/conf/newvers.sh
	echo '#define __FreeBSD_version 1501000' > src/sys/sys/param.h
	unset SOURCE_DATE_EPOCH RSS_LINK RSS_DESCRIPTION
}

setup_git()
{
	export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.org
	export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.org
	git -C src init -q
	git -C src add .
	GIT_COMMITTER_DATE="2026-09-01T12:00:00+0000" \
	    git -C src commit -qm bump
}

# atf_check execs its command, so this cannot be a shell function.
RSS="sh src/sys/conf/newvers.sh REVISION=15.1 BRANCH=RELEASE-p4 -x"

atf_test_case guid_stable
guid_stable_head()
{
	atf_set "descr" "-x output, including guid, is identical across runs" \
	    "with the same environment variables"
}
guid_stable_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000
	export RSS_LINK=https://www.FreeBSD.org/
	export RSS_DESCRIPTION=test

	atf_check -o save:out1 -o match:"$GUID" $RSS
	atf_check -o save:out2 $RSS

	# Build metadata that -r would strip must not leak into the item.
	mkdir other
	atf_check -o save:out3 env USER=nobody HOSTNAME=elsewhere \
	    sh -c 'cd other && sh ../src/sys/conf/newvers.sh \
	    REVISION=15.1 BRANCH=RELEASE-p4 -x'

	atf_check cmp out1 out2
	atf_check cmp out1 out3
}

atf_test_case guid_ignores_vcs
guid_ignores_vcs_head()
{
	atf_set "descr" "guid and pubDate do not change with later commits" \
	    "or a dirty tree"
	atf_set "require.progs" "git"
}
guid_ignores_vcs_body()
{
	setup_tree
	setup_git

	atf_check -o save:out1 -o match:"$GUID" \
	    -o match:'<pubDate>Tue, 01 Sep 2026 12:00:00 \+0000</pubDate>' $RSS

	echo later > src/other
	git -C src add other
	GIT_COMMITTER_DATE="2026-09-20T12:00:00+0000" \
	    git -C src commit -qm later
	# Only commits that change BRANCH count as a release.
	echo '# unrelated' >> src/sys/conf/newvers.sh
	GIT_COMMITTER_DATE="2026-09-25T12:00:00+0000" \
	    git -C src commit -qam unrelated
	echo dirty >> src/sys/sys/param.h

	atf_check -o save:out2 $RSS
	atf_check cmp out1 out2
}

atf_test_case escaping
escaping_head()
{
	atf_set "descr" "RSS_LINK and RSS_DESCRIPTION are XML-escaped"
}
escaping_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000
	export RSS_LINK='https://example.org/?a=1&b=2'
	export RSS_DESCRIPTION='SA-26:01 <foo> & bar'

	atf_check \
	    -o match:'<link>https://example.org/\?a=1&amp;b=2</link>' \
	    -o match:'<description>SA-26:01 &lt;foo&gt; &amp; bar</description>' \
	    $RSS
}

atf_test_case bad_source_date_epoch
bad_source_date_epoch_head()
{
	atf_set "descr" "An invalid SOURCE_DATE_EPOCH is an error"
}
bad_source_date_epoch_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=bogus

	atf_check -s exit:1 -e match:"Invalid SOURCE_DATE_EPOCH" $RSS
}

atf_test_case no_side_effects
no_side_effects_head()
{
	atf_set "descr" "-x does not create the version file"
}
no_side_effects_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000

	atf_check -o ignore $RSS
	atf_check test ! -e version
}

atf_test_case version_fields
version_fields_head()
{
	atf_set "descr" "major, minor, branch and patch are parsed from" \
	    "REVISION and BRANCH"
}
version_fields_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000
	N=src/sys/conf/newvers.sh

	atf_check \
	    -o match:'<freebsd:major>15</freebsd:major>' \
	    -o match:'<freebsd:minor>1</freebsd:minor>' \
	    -o match:'<freebsd:branch>RELEASE</freebsd:branch>' \
	    -o match:'<freebsd:patch>4</freebsd:patch>' \
	    -o match:'<freebsd:osreldate>1501000</freebsd:osreldate>' \
	    -o match:'<description>FreeBSD 15.1-RELEASE-p4</description>' \
	    $RSS
	atf_check \
	    -o match:'<freebsd:major>15</freebsd:major>' \
	    -o match:'<freebsd:minor>1</freebsd:minor>' \
	    -o match:'<freebsd:branch>RELEASE</freebsd:branch>' \
	    -o match:'<freebsd:patch>0</freebsd:patch>' \
	    sh $N REVISION=15.1 BRANCH=RELEASE -x
	atf_check \
	    -o match:'<freebsd:branch>RC2</freebsd:branch>' \
	    -o match:'<freebsd:patch>0</freebsd:patch>' \
	    sh $N REVISION=15.1 BRANCH=RC2 -x
	atf_check \
	    -o match:'<freebsd:major>16</freebsd:major>' \
	    -o match:'<freebsd:minor>0</freebsd:minor>' \
	    -o match:'<freebsd:branch>CURRENT</freebsd:branch>' \
	    -o match:'<freebsd:patch>0</freebsd:patch>' \
	    sh $N REVISION=16.0 BRANCH=CURRENT -x
}

atf_test_case well_formed
well_formed_head()
{
	atf_set "descr" "The item is well-formed XML inside an RSS channel"
	atf_set "require.progs" "xmllint"
}
well_formed_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000
	export RSS_LINK='https://example.org/?a=1&b=2'
	export RSS_DESCRIPTION='<&>'

	{
		echo '<?xml version="1.0"?><rss version="2.0"><channel>'
		echo '<title>t</title><link>https://example.org/</link>'
		echo '<description>d</description>'
		$RSS
		echo '</channel></rss>'
	} > feed.xml
	atf_check xmllint --noout feed.xml
}

atf_test_case source_tree_from_cwd
source_tree_from_cwd_head()
{
	atf_set "descr" "-x describes the source tree containing the current" \
	    "directory, not the tree the script was run from"
}
source_tree_from_cwd_body()
{
	setup_tree
	export SOURCE_DATE_EPOCH=1790000000
	sed -i '' -e 's/^REVISION=.*/REVISION="15.1"/' \
	    -e 's/^BRANCH=.*/BRANCH="RELEASE-p4"/' src/sys/conf/newvers.sh

	mkdir -p other/sys/conf other/sys/sys other/bin/sh
	sed -e 's/^REVISION=.*/REVISION="14.3"/' \
	    -e 's/^BRANCH=.*/BRANCH="RELEASE-p2"/' \
	    src/sys/conf/newvers.sh > other/sys/conf/newvers.sh
	echo '#define __FreeBSD_version 1403000' > other/sys/sys/param.h
	N="$PWD/src/sys/conf/newvers.sh"

	# Not inside any tree: the script's own tree.
	atf_check -o match:'<title>FreeBSD 15.1-RELEASE-p4</title>' \
	    sh $N -x

	# Inside the other tree, at its top and in a subdirectory.
	for d in other other/bin/sh; do
		atf_check -o match:'<title>FreeBSD 14.3-RELEASE-p2</title>' \
		    -o match:'<guid isPermaLink="false">14.3-RELEASE-p2</guid>' \
		    -o match:'<freebsd:major>14</freebsd:major>' \
		    -o match:'<freebsd:minor>3</freebsd:minor>' \
		    -o match:'<freebsd:patch>2</freebsd:patch>' \
		    -o match:'<freebsd:osreldate>1403000</freebsd:osreldate>' \
		    sh -c "cd $d && sh $N -x"
	done

	# Explicit settings still win over the tree.
	atf_check -o match:'<title>FreeBSD 14.3-RELEASE-p9</title>' \
	    sh -c "cd other && sh $N BRANCH=RELEASE-p9 -x"
	atf_check -o match:'<title>FreeBSD 14.3-RELEASE-p7</title>' \
	    sh -c "cd other && BRANCH_OVERRIDE=RELEASE-p7 sh $N -x"
	# SYSDIR is not an override: the current directory decides.
	atf_check -o match:'<title>FreeBSD 14.3-RELEASE-p2</title>' \
	    sh -c "cd other && sh $N SYSDIR=$PWD/src/sys -x"
}

atf_init_test_cases()
{
	atf_add_test_case source_tree_from_cwd
	atf_add_test_case version_fields
	atf_add_test_case well_formed
	atf_add_test_case guid_stable
	atf_add_test_case guid_ignores_vcs
	atf_add_test_case escaping
	atf_add_test_case bad_source_date_epoch
	atf_add_test_case no_side_effects
}
