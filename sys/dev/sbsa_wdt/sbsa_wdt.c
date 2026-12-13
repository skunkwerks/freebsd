/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * SBSA (Server Base System Architecture) Generic Watchdog driver.
 *
 * The ARM SBSA Generic Watchdog has two stage timeouts:
 *   - the first signal (WS0) is an interrupt, meant to alert the OS,
 *   - the second signal (WS1) is a real hardware reset.
 *
 * Reference: ARM DEN0029 - Server Base System Architecture (SBSA), and the
 * Linux drivers/watchdog/sbsa_gwdt.c driver by Fu Wei et al.
 *
 * On several arm64 server platforms (notably NVIDIA GB10 / ASUS Ascent GX10)
 * the firmware arms this watchdog at power-on and expects the OS to adopt it.
 * The watchdog is described by the ACPI GTDT table. If no driver adopts it the
 * firmware never sees a refresh and hard-resets the machine once WS1 is reached
 * (typically 2x the programmed timeout, e.g. ~20m40s on GB10). This driver
 * adopts the watchdog and feeds it through the standard watchdog(9) facility
 * so watchdogd (or a WDIOCPATPAT caller) can keep the system alive, and can
 * optionally panic on WS0 to turn a silent reset into a captured panic.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/callout.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/module.h>
#include <sys/rman.h>
#include <sys/sysctl.h>
#include <sys/watchdog.h>

#include <vm/vm.h>
#include <vm/pmap.h>

#include <machine/bus.h>
#include <machine/cpu.h>
#include <machine/cpufunc.h>
#include <machine/pmap.h>
#include <machine/armreg.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <contrib/dev/acpica/include/accommon.h>
#include <dev/acpica/acpivar.h>

#include <arm64/include/acpica_machdep.h>

#define	SBSA_WDT_DRIVER		"sbsa_wdt"
#define	SBSA_WDT_DESC		"ARM SBSA Generic Watchdog"

/* SBSA Generic Watchdog register definitions */
/* refresh frame */
#define	SBSA_GWDT_WRR		0x000

/* control frame */
#define	SBSA_GWDT_WCS		0x000
#define	SBSA_GWDT_WOR		0x008
#define	SBSA_GWDT_WCV		0x010
/* refresh/control frame */
#define	SBSA_GWDT_W_IIDR	0xfcc

/* Watchdog Control and Status Register */
#define	SBSA_GWDT_WCS_EN	(1 << 0)
#define	SBSA_GWDT_WCS_WS0	(1 << 1)
#define	SBSA_GWDT_WCS_WS1	(1 << 2)

#define	SBSA_GWDT_VERSION_MASK	0x000f
#define	SBSA_GWDT_VERSION_SHIFT	16
#define	SBSA_GWDT_IMPL_MASK	0x0fff
#define	SBSA_GWDT_IMPL_SHIFT	0
#define	SBSA_GWDT_IMPL_MEDIATEK	0x0426

/* Size to map for each frame (covers W_IIDR at 0xfcc). */
#define	SBSA_WDT_FRAME_SIZE	0x1000

/*
 * Default timeout (seconds) programmed at attach so a freshly adopted
 * watchdog is refreshed long before the firmware's reset window. watchdogd
 * will re-arm/pet it later with its own value.
 */
#define	SBSA_WDT_DEFAULT_TIMEOUT	30

struct sbsa_wdt_softc {
	device_t		 sc_dev;
	uintptr_t		 sc_refresh;	/* WRR frame (device VA) */
	uintptr_t		 sc_control;	/* WCS/WOR/WCV frame (device VA) */
	void			*sc_refresh_map;
	void			*sc_control_map;
	struct resource		*sc_irq_res;
	void			*sc_intr_cookie;
	int			 sc_irq_rid;
	eventhandler_tag	 sc_evtag;
	uint32_t		 sc_clk;	/* counter frequency (Hz) */
	int			 sc_armed;
	/* Bootstrap petting until userspace takes over (see below). */
	struct callout		 sc_boot_ch;
	struct mtx		 sc_boot_mtx;
	bool			 sc_boot_active;
	bool			 sc_boot_handoff_reported;
	uint64_t		 sc_boot_ticks;
	uint64_t		 sc_last_timeout_ns;
};

static device_identify_t sbsa_wdt_identify;
static device_probe_t sbsa_wdt_probe;
static device_attach_t sbsa_wdt_attach;
static device_detach_t sbsa_wdt_detach;
static device_shutdown_t sbsa_wdt_shutdown;

static void sbsa_wdt_event(void *arg, u_int cmd, int *error);
static int sbsa_wdt_filter(void *arg);

SYSCTL_NODE(_dev, OID_AUTO, sbsa_wdt, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "ARM SBSA Generic Watchdog");

static int sbsa_wdt_panic_first = 1;
SYSCTL_INT(_dev_sbsa_wdt, OID_AUTO, panic_first,
    CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &sbsa_wdt_panic_first, 0,
    "Panic on the WS0 pre-timeout interrupt instead of silently resetting");

static int sbsa_wdt_debug = 0;
SYSCTL_INT(_dev_sbsa_wdt, OID_AUTO, debug, CTLFLAG_RWTUN | CTLFLAG_MPSAFE,
    &sbsa_wdt_debug, 0, "Enable debugging output");

static inline uint32_t
sbsa_wdt_rd4(struct sbsa_wdt_softc *sc, bus_size_t reg)
{

	return (*(volatile uint32_t *)(sc->sc_control + reg));
}

static inline void
sbsa_wdt_wr4(struct sbsa_wdt_softc *sc, bus_size_t reg, uint32_t val)
{

	*(volatile uint32_t *)(sc->sc_control + reg) = val;
}

static inline void
sbsa_wdt_rwr4(struct sbsa_wdt_softc *sc, bus_size_t reg, uint32_t val)
{

	*(volatile uint32_t *)(sc->sc_refresh + reg) = val;
}

static struct sbsa_wdt_softc *sbsa_wdt_sc;	/* singleton (GTDT has one) */

static int
sbsa_wdt_sysctl_wcs(SYSCTL_HANDLER_ARGS)
{
	struct sbsa_wdt_softc *sc = sbsa_wdt_sc;
	uint32_t wcs;

	if (sc == NULL)
		return (ENXIO);
	wcs = sbsa_wdt_rd4(sc, SBSA_GWDT_WCS);

	return (sysctl_handle_int(oidp, &wcs, 0, req));
}

static int
sbsa_wdt_sysctl_wor(SYSCTL_HANDLER_ARGS)
{
	struct sbsa_wdt_softc *sc = sbsa_wdt_sc;
	uint64_t wor;

	if (sc == NULL)
		return (ENXIO);
	wor = sbsa_wdt_rd4(sc, SBSA_GWDT_WOR);
	wor |= (uint64_t)sbsa_wdt_rd4(sc, SBSA_GWDT_WOR + 4) << 32;

	return (sysctl_handle_64(oidp, &wor, 0, req));
}

static int
sbsa_wdt_sysctl_wcv(SYSCTL_HANDLER_ARGS)
{
	struct sbsa_wdt_softc *sc = sbsa_wdt_sc;
	uint64_t wcv;

	if (sc == NULL)
		return (ENXIO);
	wcv = sbsa_wdt_rd4(sc, SBSA_GWDT_WCV);
	wcv |= (uint64_t)sbsa_wdt_rd4(sc, SBSA_GWDT_WCV + 4) << 32;

	return (sysctl_handle_64(oidp, &wcv, 0, req));
}

static int
sbsa_wdt_sysctl_clk(SYSCTL_HANDLER_ARGS)
{
	struct sbsa_wdt_softc *sc = sbsa_wdt_sc;
	uint32_t clk;

	if (sc == NULL)
		return (ENXIO);
	clk = sc->sc_clk;

	return (sysctl_handle_int(oidp, &clk, 0, req));
}

SYSCTL_PROC(_dev_sbsa_wdt, OID_AUTO, wcs,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, 0, 0,
    sbsa_wdt_sysctl_wcs, "IU", "Watchdog Control/Status register");
SYSCTL_PROC(_dev_sbsa_wdt, OID_AUTO, wor,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, 0, 0,
    sbsa_wdt_sysctl_wor, "QU", "Watchdog Offset register (ticks)");
SYSCTL_PROC(_dev_sbsa_wdt, OID_AUTO, wcv,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, 0, 0,
    sbsa_wdt_sysctl_wcv, "QU", "Watchdog Compare Value register");
SYSCTL_PROC(_dev_sbsa_wdt, OID_AUTO, clk,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, 0, 0,
    sbsa_wdt_sysctl_clk, "IU", "System counter frequency (Hz)");

/*
 * Interrupt flags for the WS0 interrupt.  Only INTR_TYPE_* / INTR_MPSAFE /
 * INTR_EXCL belong in the flags word passed to bus_setup_intr().  The GTDT
 * trigger/polarity are conveyed separately via the interrupt controller's
 * intr_map_data (the GIC already honours ACPI/GTDT), NOT by OR-ing
 * INTR_TRIGGER_* / INTR_POLARITY_* into flags -- those enums share the same
 * numeric space as INTR_TYPE_TTY (bit 0, value 1), so OR-ing them into flags
 * produced INTR_TYPE_TTY|INTR_TYPE_MISC and panicked in intr_priority() with
 * "intr_priority: no interrupt type in flags".
 */
static int
sbsa_wdt_intr_flags(uint32_t timerflags)
{

	(void)timerflags;
	return (INTR_MPSAFE | INTR_TYPE_MISC);
}

/* Pet the watchdog: any write to the refresh frame's WRR does it. */
static inline void
sbsa_wdt_refresh(struct sbsa_wdt_softc *sc)
{

	sbsa_wdt_rwr4(sc, SBSA_GWDT_WRR, 0);
}

static void
sbsa_wdt_set_timeout(struct sbsa_wdt_softc *sc, uint64_t ticks)
{

	/*
	 * WOR/WCV are 32-bit on v0, 48-bit on v1.  Refresh first: while WCS.EN
	 * is set the compare value follows WOR, so raising the timeout before
	 * refreshing could briefly make WCV earlier than the counter and fire
	 * WS0.  Refreshing first leaves the old (shorter) timeout in force for
	 * the duration of the write, and the write itself re-raises WCV.
	 */
	sbsa_wdt_refresh(sc);
	sbsa_wdt_wr4(sc, SBSA_GWDT_WOR, (uint32_t)(ticks & 0xffffffff));
	sbsa_wdt_wr4(sc, SBSA_GWDT_WOR + 4, (uint32_t)(ticks >> 32));
}

static inline void
sbsa_wdt_start(struct sbsa_wdt_softc *sc)
{

	/* Writing WCS with EN also causes an explicit refresh. */
	sbsa_wdt_wr4(sc, SBSA_GWDT_WCS, SBSA_GWDT_WCS_EN);
}

static inline void
sbsa_wdt_stop(struct sbsa_wdt_softc *sc)
{

	sbsa_wdt_wr4(sc, SBSA_GWDT_WCS, 0);
}

/*
 * Between attach and the first userspace WDIOCPATPAT, nothing pets the
 * watchdog: the driver refreshes once in sbsa_wdt_start(), and the only other
 * refresher is a watchdog(9) caller, which on FreeBSD means watchdogd(8)
 * starting late in rc.  Anything that blocks the serial rc path for longer
 * than the armed timeout resets the machine during boot, before any daemon
 * that could log it is running.
 *
 * So the driver keeps the watchdog fed itself for that window and stops the
 * moment userspace arms it.  The handoff is one-way: once watchdogd has pet
 * the watchdog, the driver never pets it again, so a wedged kernel after boot
 * is still caught.  The cost is that a hang during the bootstrap window is
 * not caught -- that is the trade, and it is far cheaper than a remote site
 * visit caused by a slow boot.
 */
static void
sbsa_wdt_boot_pet(void *arg)
{
	struct sbsa_wdt_softc *sc = arg;

	/*
	 * This callout is bound to sc_boot_mtx via callout_init_mtx(), so the
	 * callout subsystem already holds sc_boot_mtx when it invokes us.
	 * Re-acquiring it here would recurse on a non-recursive spin mutex.
	 */
	if (sc->sc_boot_active) {
		sbsa_wdt_refresh(sc);
		callout_reset_sbt(&sc->sc_boot_ch, sc->sc_boot_ticks, 0,
		    sbsa_wdt_boot_pet, sc, C_PREL(1));
	}
}

static void
sbsa_wdt_boot_start(struct sbsa_wdt_softc *sc, uint64_t ticks)
{
	struct callout *c;
	struct mtx *m;

	c = &sc->sc_boot_ch;
	m = &sc->sc_boot_mtx;
	mtx_init(m, "sbsa_wdt boot", NULL, MTX_SPIN);
	callout_init_mtx(c, m, 0);
	sc->sc_boot_ticks = ticks;

	mtx_lock_spin(m);
	sc->sc_boot_active = true;
	callout_reset_sbt(c, ticks, 0, sbsa_wdt_boot_pet, sc, 0);
	mtx_unlock_spin(m);
}

/* Called on the first userspace pet; the driver stops feeding it for good. */
static void
sbsa_wdt_boot_stop(struct sbsa_wdt_softc *sc)
{
	struct callout *c;
	struct mtx *m;

	c = &sc->sc_boot_ch;
	m = &sc->sc_boot_mtx;

	mtx_lock_spin(m);
	if (sc->sc_boot_active) {
		sc->sc_boot_active = false;
		callout_stop(c);
	}
	mtx_unlock_spin(m);
	callout_drain(c);

	/*
	 * Only report the handoff once.  watchdogd pets via WDIOCPATPAT every
	 * -s seconds, so sbsa_wdt_event() calls this on every pet; logging here
	 * unconditionally would spam "userspace took over" every tick.
	 */
	if (sc->sc_boot_handoff_reported == false) {
		sc->sc_boot_handoff_reported = true;
		if (sbsa_wdt_debug)
			device_printf(sc->sc_dev,
			    "userspace took over the watchdog\n");
	}
}

static void
sbsa_wdt_event(void *arg, u_int cmd, int *error)
{
	struct sbsa_wdt_softc *sc = arg;
	uint64_t timeout_ns, ticks;

	if (cmd == 0) {
		sbsa_wdt_stop(sc);
		sbsa_wdt_refresh(sc);
		sc->sc_armed = 0;
		return;
	}

	/* cmd & WD_INTERVAL is a power of two in nanoseconds. */
	timeout_ns = (uint64_t)1 << (cmd & WD_INTERVAL);

	if (sc->sc_clk == 0)
		return;

	ticks = (timeout_ns / 1000000000ULL) * sc->sc_clk;
	/* Round up to at least one counter tick. */
	ticks += sc->sc_clk;
	if (ticks == 0)
		ticks = 1;

	sbsa_wdt_set_timeout(sc, ticks);
	sbsa_wdt_start(sc);
	sc->sc_armed = 1;
	*error = 0;

	/* Userspace is petting now; the bootstrap callout is no longer needed. */
	sbsa_wdt_boot_stop(sc);

	/*
	 * Only report a (re-)arm when the timeout actually changes.  watchdogd
	 * sends a plain WDIOCPATPAT (active bit, no interval) every -s seconds;
	 * logging "armed" on every pet would spam the same way the handoff did.
	 */
	if (sbsa_wdt_debug && sc->sc_last_timeout_ns != timeout_ns) {
		sc->sc_last_timeout_ns = timeout_ns;
		device_printf(sc->sc_dev, "armed %ju s (%ju ticks) @ %u Hz\n",
		    (uintmax_t)(timeout_ns / 1000000000ULL), (uintmax_t)ticks,
		    sc->sc_clk);
	}
}

static int
sbsa_wdt_filter(void *arg)
{
	struct sbsa_wdt_softc *sc = arg;
	uint32_t wcs;

	wcs = sbsa_wdt_rd4(sc, SBSA_GWDT_WCS);
	if ((wcs & SBSA_GWDT_WCS_WS0) == 0)
		return (FILTER_STRAY);

	/* Acknowledge by refreshing (clears WS0). */
	sbsa_wdt_refresh(sc);

	if (sbsa_wdt_panic_first)
		panic("SBSA watchdog WS0 pre-timeout");

	return (FILTER_HANDLED);
}

/*
 * Locate the SBSA watchdog platform timer descriptor in the ACPI GTDT.
 * Returns a pointer into the mapped table, and the mapped table pointer in
 * *gtdt_out for later acpi_unmap_table(). Returns NULL if not present.
 */
static ACPI_GTDT_WATCHDOG *
sbsa_wdt_find(ACPI_TABLE_GTDT **gtdt_out)
{
	ACPI_TABLE_GTDT *gtdt;
	ACPI_GTDT_HEADER *h;
	vm_paddr_t physaddr;
	char *off, *end;

	physaddr = acpi_find_table(ACPI_SIG_GTDT);
	if (physaddr == 0)
		return (NULL);
	gtdt = acpi_map_table(physaddr, ACPI_SIG_GTDT);
	if (gtdt == NULL)
		return (NULL);

	if (gtdt->PlatformTimerCount == 0) {
		acpi_unmap_table(gtdt);
		return (NULL);
	}

	off = (char *)gtdt + gtdt->PlatformTimerOffset;
	end = (char *)gtdt + gtdt->Header.Length;
	while (off + sizeof(ACPI_GTDT_HEADER) <= end) {
		h = (ACPI_GTDT_HEADER *)off;
		if (h->Length == 0)
			break;
		if (h->Type == ACPI_GTDT_TYPE_WATCHDOG) {
			*gtdt_out = gtdt;
			return ((ACPI_GTDT_WATCHDOG *)off);
		}
		off += h->Length;
	}

	acpi_unmap_table(gtdt);
	return (NULL);
}

/*
 * The SBSA watchdog has no ACPI _HID; it is discovered from the GTDT table.
 * Add exactly one child device for it (there is only one GTDT watchdog).
 */
static void
sbsa_wdt_identify(driver_t *driver, device_t parent)
{
	ACPI_TABLE_GTDT *gtdt;
	ACPI_GTDT_WATCHDOG *wd;
	device_t dev;

	if (device_find_child(parent, SBSA_WDT_DRIVER, -1) != NULL)
		return;

	wd = sbsa_wdt_find(&gtdt);
	if (wd == NULL)
		return;

	dev = BUS_ADD_CHILD(parent, 0, SBSA_WDT_DRIVER, -1);
	if (dev == NULL) {
		device_printf(parent, "sbsa_wdt: add child failed\n");
		acpi_unmap_table(gtdt);
		return;
	}

	/* Pass the WS0 interrupt (GSIV) so the interrupt can be set up. */
	if (wd->TimerInterrupt != 0)
		BUS_SET_RESOURCE(parent, dev, SYS_RES_IRQ, 0,
		    wd->TimerInterrupt, 1);

	acpi_unmap_table(gtdt);
}

static int
sbsa_wdt_probe(device_t dev)
{

	/*
	 * Only attach to the device explicitly created by sbsa_wdt_identify();
	 * never wildcard-match arbitrary ACPI children.
	 */
	device_set_desc(dev, SBSA_WDT_DESC);
	return (BUS_PROBE_NOWILDCARD);
}

static int
sbsa_wdt_attach(device_t dev)
{
	struct sbsa_wdt_softc *sc;
	ACPI_TABLE_GTDT *gtdt;
	ACPI_GTDT_WATCHDOG *wd;
	uint32_t iidr, ver, impl;
	int intr_flags;

	sc = device_get_softc(dev);
	sc->sc_dev = dev;

	wd = sbsa_wdt_find(&gtdt);
	if (wd == NULL)
		return (ENXIO);

	/* Map the control and refresh frames as device memory. */
	sc->sc_control_map = pmap_mapdev_attr(wd->ControlFrameAddress,
	    SBSA_WDT_FRAME_SIZE, VM_MEMATTR_DEVICE);
	sc->sc_refresh_map = pmap_mapdev_attr(wd->RefreshFrameAddress,
	    SBSA_WDT_FRAME_SIZE, VM_MEMATTR_DEVICE);
	if (sc->sc_control_map == NULL || sc->sc_refresh_map == NULL) {
		device_printf(dev, "cannot map watchdog frames\n");
		acpi_unmap_table(gtdt);
		goto fail;
	}
	sc->sc_control = (uintptr_t)sc->sc_control_map;
	sc->sc_refresh = (uintptr_t)sc->sc_refresh_map;

	sc->sc_clk = READ_SPECIALREG(cntfrq_el0);
	if (sc->sc_clk == 0) {
		device_printf(dev, "counter frequency is zero\n");
		acpi_unmap_table(gtdt);
		goto fail;
	}

	iidr = sbsa_wdt_rd4(sc, SBSA_GWDT_W_IIDR);
	ver = (iidr >> SBSA_GWDT_VERSION_SHIFT) & SBSA_GWDT_VERSION_MASK;
	impl = (iidr >> SBSA_GWDT_IMPL_SHIFT) & SBSA_GWDT_IMPL_MASK;
	device_printf(dev,
	    "control frame %#jx refresh frame %#jx v%d impl %#x, %u Hz\n",
	    (uintmax_t)wd->ControlFrameAddress,
	    (uintmax_t)wd->RefreshFrameAddress, ver, impl, sc->sc_clk);

	intr_flags = sbsa_wdt_intr_flags(wd->TimerFlags);

	acpi_unmap_table(gtdt);

	/* Optional WS0 interrupt: panic instead of a silent hardware reset. */
	sc->sc_irq_rid = 0;
	sc->sc_irq_res = bus_alloc_resource_any(dev, SYS_RES_IRQ,
	    &sc->sc_irq_rid, RF_ACTIVE);
	if (sc->sc_irq_res != NULL) {
		if (bus_setup_intr(dev, sc->sc_irq_res, intr_flags,
		    sbsa_wdt_filter, NULL, sc, &sc->sc_intr_cookie) != 0) {
			device_printf(dev, "cannot set up WS0 interrupt\n");
			bus_release_resource(dev, SYS_RES_IRQ, sc->sc_irq_rid,
			    sc->sc_irq_res);
			sc->sc_irq_res = NULL;
		}
	} else {
		device_printf(dev,
		    "no WS0 interrupt; single-stage (reset) mode only\n");
	}

	/* Adopt whatever firmware armed: refresh + program our timeout. */
	sbsa_wdt_set_timeout(sc,
	    (uint64_t)SBSA_WDT_DEFAULT_TIMEOUT * sc->sc_clk);
	sbsa_wdt_start(sc);
	sc->sc_armed = 1;

	/*
	 * Keep it fed ourselves until userspace arms it: pet at one third of
	 * the programmed timeout, which is the same 3:1 margin watchdogd and
	 * the hardware both assume.
	 */
	sbsa_wdt_boot_start(sc,
	    (uint64_t)(SBSA_WDT_DEFAULT_TIMEOUT / 3) * sc->sc_clk);

	sc->sc_evtag = EVENTHANDLER_REGISTER(watchdog_list, sbsa_wdt_event, sc,
	    0);
	sbsa_wdt_sc = sc;

	return (0);

fail:
	if (sc->sc_control_map != NULL)
		pmap_unmapdev(sc->sc_control_map, SBSA_WDT_FRAME_SIZE);
	if (sc->sc_refresh_map != NULL)
		pmap_unmapdev(sc->sc_refresh_map, SBSA_WDT_FRAME_SIZE);
	return (ENXIO);
}

static int
sbsa_wdt_detach(device_t dev)
{
	struct sbsa_wdt_softc *sc = device_get_softc(dev);

	sbsa_wdt_boot_stop(sc);
	if (sc->sc_evtag != NULL) {
		EVENTHANDLER_DEREGISTER(watchdog_list, sc->sc_evtag);
		sc->sc_evtag = NULL;
	}
	if (sc->sc_intr_cookie != NULL)
		bus_teardown_intr(dev, sc->sc_irq_res, sc->sc_intr_cookie);
	if (sc->sc_irq_res != NULL)
		bus_release_resource(dev, SYS_RES_IRQ, sc->sc_irq_rid,
		    sc->sc_irq_res);
	if (sc->sc_control_map != NULL) {
		/* Keep the firmware watchdog refreshed; leave it running. */
		sbsa_wdt_refresh(sc);
		pmap_unmapdev(sc->sc_control_map, SBSA_WDT_FRAME_SIZE);
	}
	if (sc->sc_refresh_map != NULL)
		pmap_unmapdev(sc->sc_refresh_map, SBSA_WDT_FRAME_SIZE);
	sc->sc_control_map = sc->sc_refresh_map = NULL;
	if (sbsa_wdt_sc == sc)
		sbsa_wdt_sc = NULL;
	return (0);
}

static int
sbsa_wdt_shutdown(device_t dev)
{
	struct sbsa_wdt_softc *sc = device_get_softc(dev);

	if (sc->sc_control_map != NULL)
		sbsa_wdt_refresh(sc);
	return (0);
}

static device_method_t sbsa_wdt_methods[] = {
	DEVMETHOD(device_identify,	sbsa_wdt_identify),
	DEVMETHOD(device_probe,		sbsa_wdt_probe),
	DEVMETHOD(device_attach,	sbsa_wdt_attach),
	DEVMETHOD(device_detach,	sbsa_wdt_detach),
	DEVMETHOD(device_shutdown,	sbsa_wdt_shutdown),
	DEVMETHOD_END
};

static driver_t sbsa_wdt_driver = {
	SBSA_WDT_DRIVER,
	sbsa_wdt_methods,
	sizeof(struct sbsa_wdt_softc),
};
DRIVER_MODULE(sbsa_wdt, acpi, sbsa_wdt_driver, 0, 0);
MODULE_DEPEND(sbsa_wdt, acpi, 1, 1, 1);
MODULE_VERSION(sbsa_wdt, 1);
