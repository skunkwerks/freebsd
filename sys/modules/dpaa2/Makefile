.PATH:	${SRCTOP}/sys/dev/dpaa2

KMOD=	dpaa2

SRCS=	dpaa2_mc.c
SRCS+=	dpaa2_rc.c
SRCS+=	dpaa2_io.c
SRCS+=	dpaa2_bp.c
SRCS+=	dpaa2_ni.c
SRCS+=	dpaa2_mcp.c
SRCS+=	dpaa2_swp.c
SRCS+=	dpaa2_mac.c
SRCS+=	dpaa2_con.c
SRCS+=	dpaa2_buf.c
SRCS+=	dpaa2_channel.c
SRCS+=	dpaa2_types.c
SRCS+=	dpaa2_frame.c

SRCS+=	dpaa2_cmd_if.c dpaa2_cmd_if.h
SRCS+=	dpaa2_swp_if.c dpaa2_swp_if.h
SRCS+=	dpaa2_mc_if.c dpaa2_mc_if.h
SRCS+=	memac_mdio_common.c memac_mdio_if.c memac_mdio_if.h

SRCS+=	dpaa2_console.c

SRCS+=	bus_if.h device_if.h miibus_if.h
SRCS+=	pcib_if.h pci_if.h

# dpaa2_mc.c, dpaa2_ni.c and dpaa2_console.c are always compiled and have
# #ifdef FDT blocks which include <dev/ofw/ofw_bus.h>, which in turn includes
# the generated ofw_bus_if.h.  Whether those blocks are compiled is decided by
# opt_platform.h, which config.mk fills in from MK_FDT -- not by OPT_FDT, which
# kern.opts.mk only derives when KERNBUILDDIR is set, i.e. under buildkernel.
# In a standalone module build the two disagree, so this header has to be
# generated unconditionally or the build fails.  It is harmless when unused.
SRCS+=	ofw_bus_if.h

SRCS+=	opt_acpi.h
SRCS+=	opt_platform.h
SRCS+=	opt_rss.h

SRCS.DEV_ACPI=	dpaa2_mc_acpi.c \
		memac_mdio_acpi.c \
		acpi_if.h \
		acpi_bus_if.h

.if !empty(OPT_FDT)
SRCS+=	dpaa2_mc_fdt.c \
	memac_mdio_fdt.c \
	ofw_bus_if.h
.endif

MFILES=	dev/dpaa2/dpaa2_cmd_if.m \
	dev/dpaa2/dpaa2_swp_if.m \
	dev/dpaa2/dpaa2_mc_if.m \
	dev/dpaa2/memac_mdio_if.m

.include <bsd.kmod.mk>
