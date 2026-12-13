#!/bin/sh -
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright (c) 1984, 1986, 1990, 1993
#	The Regents of the University of California.  All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
# 3. Neither the name of the University nor the names of its contributors
#    may be used to endorse or promote products derived from this software
#    without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.

# Command line options:
#
#	-c	Print the copyright / license statement as a C comment and exit
#
#	-r	Reproducible build.  Do not embed directory names, user	names,
#		time stamps or other dynamic information into the output file.
#		This is intended to allow two builds done at different times
#		and even by different people on different hosts to produce
#		identical output.
#
#	-R	Reproducible build if the tree represents an unmodified
#		checkout from a version control system.  Metadata is included
#		if the tree is modified.
#
#	-V var	Print ${var}="${val-of-var}" and exit
#
#	-v	Print TYPE REVISION BRANCH RELEASE VERSION RELDATE variables
#		like the -V command
#
#	-x	Print an RSS 2.0 <item> describing this release and exit.
#		The release described is that of the source tree containing
#		the current directory, falling back to this script's own
#		tree.
#		The optional <link> and <description> are taken from the
#		RSS_LINK and RSS_DESCRIPTION environment variables.
#		pubDate is SOURCE_DATE_EPOCH if set, otherwise the date of the
#		last commit to change BRANCH in this file.
#		guid is RELEASE, so it depends only on REVISION and BRANCH.
#		freebsd:major, :minor, :branch and :patch are parsed from
#		REVISION and BRANCH.
#

TYPE="FreeBSD"
REVISION="16.0"
BRANCH="CURRENT"
if [ -n "${BRANCH_OVERRIDE}" ]; then
	BRANCH=${BRANCH_OVERRIDE}
fi
unset RELEASE
unset VERSION

if [ -z "${SYSDIR}" ]; then
	SYSDIR=$(dirname $0)/..
fi

# allow random overrides
while :
do
	case "$1" in
	*=*) eval "$1"; overrides="${overrides} ${1%%=*}"; shift;;
	*) break;;
	esac
done

RELEASE="${RELEASE:-${REVISION}-${BRANCH}}"
VERSION="${VERSION:-${TYPE} ${RELEASE}}"

RELDATE=$(awk '/^#define[[:space:]]*__FreeBSD_version/ {print $3}' ${PARAMFILE:-${SYSDIR}/sys/param.h})

if [ -r "${SYSDIR}/../COPYRIGHT" ]; then
	year=$(sed -Ee '/^Copyright .* The FreeBSD Project/!d;s/^.*1992-([0-9]*) .*$/\1/g' ${SYSDIR}/../COPYRIGHT)
else
	year=$(date +%Y)
fi
# look for copyright template
b=share/examples/etc/bsd-style-copyright
for bsd_copyright in $b ../$b ../../$b ../../../$b /usr/src/$b /usr/$b
do
	if [ -r "$bsd_copyright" ]; then
		COPYRIGHT=$(sed \
		    -e "s/\[year\]/1992-$year/" \
		    -e 's/\[your name here\]\.* /The FreeBSD Project./' \
		    -e 's/\[your name\]\.*/The FreeBSD Project./' \
		    -e '/\[id for your version control system, if any\]/d' \
		    $bsd_copyright)
		break
	fi
done

# no copyright found, use a dummy
if [ -z "$COPYRIGHT" ]; then
	COPYRIGHT="/*-
 * Copyright (c) 1992-$year The FreeBSD Project.
 *
 */"
fi

# add newline
COPYRIGHT="$COPYRIGHT
"

# We expand include_metadata later since we may set it to the
# future value of modified.
builddir=$(pwd)
include_metadata=yes
modified=no
while getopts cd:rRvV:x opt; do
	case "$opt" in
	c)
		echo "$COPYRIGHT"
		exit 0
		;;
	d)
		builddir=$OPTARG
		;;
	r)
		include_metadata=no
		;;
	R)
		include_metadata=if-modified
		;;
	v)
		# Only put variables that are single lines here.
		for v in TYPE REVISION BRANCH RELEASE VERSION RELDATE; do
			eval val=\$${v}
			echo ${v}=\"${val}\"
		done
		exit 0
		;;
	V)
		v=$OPTARG
		eval val=\$${v}
		echo ${v}=\"${val}\"
		VARS_ONLY_EXIT=1
		;;
	x)
		rss=yes
		;;
	esac
done
shift $((OPTIND - 1))

# VARS_ONLY means no files should be generated, this is just being
# included.
[ -n "$VARS_ONLY" ] && return 0

# VARS_ONLY_EXIT means no files should be generated, only the value of
# variables are being output.
[ -n "$VARS_ONLY_EXIT" ] && exit 0

#
# findvcs dir
#	Looks up directory dir at world root and up the filesystem
#
findvcs()
{
	local savedir

	savedir=$(pwd)
	cd ${SYSDIR}/..
	while [ $(pwd) != "/" ]; do
		if [ -e "./$1" ]; then
			VCSTOP=$(pwd)
			VCSDIR=${VCSTOP}"/$1"
			cd ${savedir}
			return 0
		fi
		cd ..
	done
	cd ${savedir}
	return 1
}

git_tree_modified()
{
	! $git_cmd "--work-tree=${VCSTOP}" -c core.checkStat=minimal -c core.fileMode=off diff --quiet HEAD
}

got_tree_modified()
{
	( cd ${VCSTOP} && $got_cmd status -S '?m' | grep -q . )
}

xmlesc()
{
	printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

rss_git()
{
	${rss_git_cmd} -C "${SYSDIR}/conf" --git-dir="${VCSDIR}" \
	    --work-tree="${VCSTOP}" "$@" 2>/dev/null
}

if [ -n "$rss" ]; then
	LC_ALL=C; export LC_ALL

	# Describe the source tree containing the current directory rather
	# than the one this script lives in.  Stop short of /, since /sys
	# is usually a link to the installed /usr/src.
	d=$(pwd -P)
	while [ "$d" != / ]; do
		if [ -r "$d/sys/conf/newvers.sh" ]; then
			SYSDIR="$d/sys"
			break
		fi
		d=$(dirname "$d")
	done
	for v in TYPE REVISION BRANCH; do
		case " ${overrides} " in
		*" $v "*)
			;;
		*)
			eval "$(awk -v v="$v" 'index($0, v "=") == 1 { print; exit }' \
			    "${SYSDIR}/conf/newvers.sh")"
			;;
		esac
	done
	if [ -n "${BRANCH_OVERRIDE}" ]; then
		BRANCH=${BRANCH_OVERRIDE}
	fi
	case " ${overrides} " in
	*" RELEASE "*)
		;;
	*)
		RELEASE="${REVISION}-${BRANCH}"
		;;
	esac
	case " ${overrides} " in
	*" VERSION "*)
		;;
	*)
		VERSION="${TYPE} ${RELEASE}"
		;;
	esac
	RELDATE=$(awk '/^#define[[:space:]]*__FreeBSD_version/ {print $3}' \
	    ${PARAMFILE:-${SYSDIR}/sys/param.h})
	rfc822='%a, %d %b %Y %H:%M:%S %z'
	rss_ns="https://www.FreeBSD.org/xmlns/release/1.0"

	if findvcs .git; then
		for dir in /usr/bin /usr/local/bin; do
			if [ -x "${dir}/git" ]; then
				rss_git_cmd="${dir}/git"
				break
			fi
		done
	fi

	if [ -n "$SOURCE_DATE_EPOCH" ]; then
		if ! pubdate=$(date -ur "$SOURCE_DATE_EPOCH" "+$rfc822" 2>/dev/null); then
			echo "Invalid SOURCE_DATE_EPOCH" >&2
			exit 1
		fi
	elif [ -n "$rss_git_cmd" ]; then
		pubdate=$(rss_git log -1 -G'^BRANCH=' --format=%cd \
		    --date=format:"$rfc822" -- newvers.sh)
	fi

	major=${REVISION%%.*}
	minor=${REVISION#*.}
	[ "$minor" = "$REVISION" ] && minor=0
	case "$BRANCH" in
	*-p[0-9]*)
		patch=${BRANCH##*-p}
		branch=${BRANCH%-p*}
		;;
	*)
		patch=0
		branch=$BRANCH
		;;
	esac

	echo "<item xmlns:freebsd=\"${rss_ns}\">"
	echo "	<title>$(xmlesc "${VERSION}")</title>"
	echo "	<guid isPermaLink=\"false\">$(xmlesc "${RELEASE}")</guid>"
	if [ -n "${RSS_LINK}" ]; then
		echo "	<link>$(xmlesc "${RSS_LINK}")</link>"
	fi
	if [ -n "${pubdate}" ]; then
		echo "	<pubDate>${pubdate}</pubDate>"
	fi
	echo "	<description>$(xmlesc "${RSS_DESCRIPTION:-${VERSION}}")</description>"
	echo "	<freebsd:major>$(xmlesc "${major}")</freebsd:major>"
	echo "	<freebsd:minor>$(xmlesc "${minor}")</freebsd:minor>"
	echo "	<freebsd:branch>$(xmlesc "${branch}")</freebsd:branch>"
	echo "	<freebsd:patch>$(xmlesc "${patch}")</freebsd:patch>"
	echo "	<freebsd:osreldate>${RELDATE}</freebsd:osreldate>"
	echo "</item>"
	exit 0
fi

LC_ALL=C; export LC_ALL
if [ ! -r version ]
then
	echo 0 > version
fi

touch version
v=$(cat version)
u=${USER:-root}
d=$builddir
h=${HOSTNAME:-$(hostname)}
if [ -n "$SOURCE_DATE_EPOCH" ]; then
	if ! t=$(date -ur $SOURCE_DATE_EPOCH 2>/dev/null); then
		echo "Invalid SOURCE_DATE_EPOCH" >&2
		exit 1
	fi
else
	t=$(date)
fi
i=$(${MAKE:-make} -V KERN_IDENT)
compiler_v=$($(${MAKE:-make} -V CC) -v 2>&1 | grep -w 'version')

for dir in /usr/bin /usr/local/bin; do
	if [ ! -z "${svnversion}" ] ; then
		break
	fi
	if [ -x "${dir}/svnversion" ] && [ -z ${svnversion} ] ; then
		# Run svnversion from ${dir} on this script; if return code
		# is not zero, the checkout might not be compatible with the
		# svnversion being used.
		${dir}/svnversion $(realpath ${0}) >/dev/null 2>&1
		if [ $? -eq 0 ]; then
			svnversion=${dir}/svnversion
			break
		fi
	fi
done

if findvcs .git; then
	for dir in /usr/bin /usr/local/bin; do
		if [ -x "${dir}/git" ] ; then
			git_cmd="${dir}/git -c help.autocorrect=0 --git-dir=${VCSDIR}"
			break
		fi
	done
fi

if findvcs .gituprevision; then
	gituprevision="${VCSTOP}/.gituprevision"
fi

if findvcs .got; then
	for dir in /usr/bin /usr/local/bin; do
		if [ -x "${dir}/got" ] ; then
			got_cmd="${dir}/got"
			break
		fi
	done
fi

if findvcs .hg; then
	for dir in /usr/bin /usr/local/bin; do
		if [ -x "${dir}/hg" ] ; then
			hg_cmd="${dir}/hg -R ${VCSDIR}"
			break
		fi
	done
fi

if [ -n "$svnversion" ] ; then
	svn=$(cd ${SYSDIR} && $svnversion 2>/dev/null)
	case "$svn" in
	[0-9]*[MSP]|*:*)
		svn=" r${svn}"
		modified=yes
		;;
	[0-9]*)
		svn=" r${svn}"
		;;
	*)
		unset svn
		;;
	esac
fi

if [ -n "$git_cmd" ] ; then
	git=$($git_cmd rev-parse --verify --short=12 HEAD 2>/dev/null)
	if [ $? -eq 0 ]; then
		if [ "$($git_cmd rev-parse --is-shallow-repository)" = false ] ; then
			git_cnt=$($git_cmd rev-list --first-parent --count HEAD 2>/dev/null)
			if [ -n "$git_cnt" ] ; then
				git="n${git_cnt}-${git}"
			fi
		fi
		git_b=$($git_cmd rev-parse --abbrev-ref HEAD)
		if [ -n "$git_b" -a "$git_b" != "HEAD" ] ; then
			git="${git_b}-${git}"
		fi
		if git_tree_modified; then
			git="${git}-dirty"
			modified=yes
		fi
		git=" ${git}"
	fi
fi

if [ -n "$got_cmd" ] ; then
	got=$(cd ${VCSTOP} && ${got_cmd} info | awk '/^work tree base commit:/ { print $NF; exit }' | cut -c 1-12 )
	got_cnt=$(cd ${VCSTOP} && ${got_cmd} log -s | wc -l)
	if [ -n "$got_cnt" ] ; then
		got="n$(echo ${got_cnt})-${got}"
	fi
	got_b=$(cd ${VCSTOP} && ${got_cmd} branch )
	if [ -n "$got_b" -a "$got_b" != "HEAD" ] ; then
		got="${got_b}-${got}"
	fi
	if got_tree_modified; then
		got="${got}-dirty"
		modified=yes
	fi
	got=" ${got}"
fi

if [ -n "$gituprevision" ] ; then
	gitup=" $(awk -F: '{print $2}' $gituprevision)"
fi

if [ -n "$hg_cmd" ] ; then
	hg=$($hg_cmd id 2>/dev/null)
	hgsvn=$($hg_cmd svn info 2>/dev/null | \
		awk -F': ' '/Revision/ { print $2 }')
	if [ -n "$hgsvn" ] ; then
		svn=" r${hgsvn}"
	fi
	if [ -n "$hg" ] ; then
		hg=" ${hg}"
	fi
fi

[ ${include_metadata} = "if-modified" -a ${modified} = "yes" ] && include_metadata=yes
if [ ${include_metadata} != "yes" ]; then
	VERINFO="${VERSION}${svn}${git}${gitup}${got}${hg} ${i}"
	VERSTR="${VERINFO}\\n"
else
	VERINFO="${VERSION} #${v}${svn}${git}${gitup}${got}${hg}: ${t}"
	VERSTR="${VERINFO}\\n    ${u}@${h}:${d}\\n"
fi

vers_content_new=$(cat << EOF
$COPYRIGHT
/*
 * The SCCS stuff is a marker that by convention identifies the kernel.  While
 * the convention originated with SCCS, the current use is more generic and is
 * used by different organizations to identify the kernel, the crash dump,
 * etc. The what(1) utility prints these markers. Better methods exist, so this
 * method is deprecated and will be removed in a future version of FreeBSD. Orgs
 * that use it are encouraged to migrate before then.
 */
#define SCCSSTR "@(#)${VERINFO}"
#define VERSTR "${VERSTR}"
#define RELSTR "${RELEASE}"

const char sccs[sizeof(SCCSSTR) > 128 ? sizeof(SCCSSTR) : 128] = SCCSSTR;
const char version[sizeof(VERSTR) > 256 ? sizeof(VERSTR) : 256] = VERSTR;
const char compiler_version[] = "${compiler_v}";
const char ostype[] = "${TYPE}";
const char osrelease[sizeof(RELSTR) > 32 ? sizeof(RELSTR) : 32] = RELSTR;
const int osreldate = ${RELDATE};
const char kern_ident[] = "${i}";
EOF
)
vers_content_old=$(cat vers.c 2>/dev/null || true)
if [ "$vers_content_new" != "$vers_content_old" ]; then
	printf "%s\n" "$vers_content_new" > vers.c
fi

echo $((v + 1)) > version
