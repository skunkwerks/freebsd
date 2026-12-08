#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Dave Cottlehuber <dch@FreeBSD.org>
#

. $(atf_get_srcdir)/../common/vnet.subr

atf_test_case "create_destroy_ipv4" "cleanup"
create_destroy_ipv4_head()
{
	atf_set descr 'Create and destroy a vxlan(4) interface with an ipv4 underlay in a vnet jail'
	atf_set require.user root
	atf_set require.kmods if_bridge if_epair if_vxlan
}

create_destroy_ipv4_body()
{
	local jailname vni

	jailname=vxlan_create_destroy_v4
	vni=4200

	vnet_init
	vnet_mkjail ${jailname}

	# RFC 5737 TEST-NET-1 documentation addresses; these are tunnel
	# parameters only and are never assigned to an interface.
	atf_check -s exit:0 -o ignore \
	    ifconfig -j ${jailname} vxlan0 create vxlanid ${vni} \
	    vxlanlocal 192.0.2.1 vxlanremote 192.0.2.2

	atf_check -s exit:0 -o match:"vxlan vni ${vni}" \
	    ifconfig -j ${jailname} vxlan0

	atf_check -s exit:0 \
	    ifconfig -j ${jailname} vxlan0 destroy

	atf_check -s not-exit:0 -o ignore -e ignore \
	    ifconfig -j ${jailname} vxlan0
}

create_destroy_ipv4_cleanup()
{
	vnet_cleanup
}

atf_test_case "create_destroy_ipv6" "cleanup"
create_destroy_ipv6_head()
{
	atf_set descr 'Create and destroy a vxlan(4) interface with an ipv6 underlay in a vnet jail'
	atf_set require.user root
	atf_set require.kmods if_bridge if_epair if_vxlan
}

create_destroy_ipv6_body()
{
	local jailname vni

	jailname=vxlan_create_destroy_v6
	vni=4201

	vnet_init
	vnet_mkjail ${jailname}

	# RFC 3849 documentation addresses; these are tunnel parameters
	# only and are never assigned to an interface.
	atf_check -s exit:0 -o ignore \
	    ifconfig -j ${jailname} vxlan0 create vxlanid ${vni} \
	    vxlanlocal 2001:db8::1 vxlanremote 2001:db8::2

	atf_check -s exit:0 -o match:"vxlan vni ${vni}" \
	    ifconfig -j ${jailname} vxlan0

	atf_check -s exit:0 \
	    ifconfig -j ${jailname} vxlan0 destroy

	atf_check -s not-exit:0 -o ignore -e ignore \
	    ifconfig -j ${jailname} vxlan0
}

create_destroy_ipv6_cleanup()
{
	vnet_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "create_destroy_ipv4"
	atf_add_test_case "create_destroy_ipv6"
}
