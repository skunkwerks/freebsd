/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Dave Cottlehuber <dch@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * ACPI Collaborative Processor Performance Control (CPPC, ACPI 6.x section
 * 8.4.6) as a cpufreq(4) driver.
 *
 * Firmware that describes CPU performance with _CPC instead of _PSS leaves
 * the request at whatever it chose at boot until the OS writes the Desired
 * Performance register.  On the NVIDIA GB10 (DGX Spark) that is the lowest
 * level: 1378 MHz on cores rated 3900 MHz.  This driver enables CPPC, asks
 * for a boot level (nominal by default, see hw.acpi.cppc.boot_perf) and
 * offers absolute levels between Lowest and Highest Performance to
 * cpufreq(4), so dev.cpu.N.freq and powerd(8) work.
 *
 * Only registers in System Memory and integer constants are supported; a
 * _CPC whose Desired Performance register lives in PCC or FFH space is
 * left alone.  Autonomous selection is not used.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/cpu.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/module.h>

#include <vm/vm.h>
#include <vm/pmap.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <dev/acpica/acpivar.h>

#include "cpufreq_if.h"

/* _CPC package entries, revision 3 (revision 2 ends after REF_PERF). */
enum cppc_reg {
	CPPC_HIGHEST_PERF = 0,
	CPPC_NOMINAL_PERF,
	CPPC_LOWEST_NONLINEAR_PERF,
	CPPC_LOWEST_PERF,
	CPPC_GUARANTEED_PERF,
	CPPC_DESIRED_PERF,
	CPPC_MIN_PERF,
	CPPC_MAX_PERF,
	CPPC_PERF_REDUC_TOLERANCE,
	CPPC_TIME_WINDOW,
	CPPC_COUNTER_WRAPAROUND,
	CPPC_REFERENCE_COUNTER,
	CPPC_DELIVERED_COUNTER,
	CPPC_PERF_LIMITED,
	CPPC_ENABLE,
	CPPC_AUTO_SEL_ENABLE,
	CPPC_AUTO_ACT_WINDOW,
	CPPC_ENERGY_PERF_PREF,
	CPPC_REFERENCE_PERF,
	CPPC_LOWEST_FREQ,
	CPPC_NOMINAL_FREQ,
	CPPC_NREGS
};

/* The package starts with NumEntries and Revision. */
#define	CPPC_PKG_HDR		2
#define	CPPC_MAX_LEVELS		16

struct cppc_reg_desc {
	bool		present;
	bool		is_const;
	uint64_t	value;		/* constant */
	vm_paddr_t	pa;		/* System Memory register */
	void		*va;		/* mapping of the page holding pa */
	uint8_t		width;		/* 8, 16, 32 or 64 */
};

struct acpi_cppc_softc {
	device_t	dev;
	struct cppc_reg_desc regs[CPPC_NREGS];
	uint32_t	highest;
	uint32_t	nominal;
	uint32_t	lowest;
	uint32_t	lowest_nonlinear;
	uint32_t	nominal_mhz;	/* 0: unknown */
	uint32_t	desired;	/* last value written */
	int		nlevels;
	uint32_t	levels[CPPC_MAX_LEVELS];	/* perf values, high to low */
};

/* Loader tunable: performance requested at attach. */
static char cppc_boot_perf[16] = "nominal";
TUNABLE_STR("hw.acpi.cppc.boot_perf", cppc_boot_perf, sizeof(cppc_boot_perf));

static void	acpi_cppc_identify(driver_t *driver, device_t parent);
static int	acpi_cppc_probe(device_t dev);
static int	acpi_cppc_attach(device_t dev);
static int	acpi_cppc_detach(device_t dev);
static int	acpi_cppc_set(device_t dev, const struct cf_setting *set);
static int	acpi_cppc_get(device_t dev, struct cf_setting *set);
static int	acpi_cppc_type(device_t dev, int *type);
static int	acpi_cppc_settings(device_t dev, struct cf_setting *sets,
		    int *count);

static device_method_t acpi_cppc_methods[] = {
	DEVMETHOD(device_identify,	acpi_cppc_identify),
	DEVMETHOD(device_probe,		acpi_cppc_probe),
	DEVMETHOD(device_attach,	acpi_cppc_attach),
	DEVMETHOD(device_detach,	acpi_cppc_detach),

	DEVMETHOD(cpufreq_drv_set,	acpi_cppc_set),
	DEVMETHOD(cpufreq_drv_get,	acpi_cppc_get),
	DEVMETHOD(cpufreq_drv_type,	acpi_cppc_type),
	DEVMETHOD(cpufreq_drv_settings,	acpi_cppc_settings),

	DEVMETHOD_END
};

static driver_t acpi_cppc_driver = {
	"acpi_cppc",
	acpi_cppc_methods,
	sizeof(struct acpi_cppc_softc),
};

DRIVER_MODULE(acpi_cppc, cpu, acpi_cppc_driver, 0, 0);
MODULE_DEPEND(acpi_cppc, acpi, 1, 1, 1);

static ACPI_OBJECT *
acpi_cppc_eval(ACPI_HANDLE handle, ACPI_BUFFER *buf)
{
	ACPI_OBJECT *pkg;

	buf->Pointer = NULL;
	buf->Length = ACPI_ALLOCATE_BUFFER;
	if (ACPI_FAILURE(AcpiEvaluateObject(handle, "_CPC", NULL, buf)))
		return (NULL);
	pkg = buf->Pointer;
	if (!ACPI_PKG_VALID(pkg, CPPC_PKG_HDR + CPPC_REFERENCE_PERF + 1) ||
	    pkg->Package.Elements[1].Type != ACPI_TYPE_INTEGER ||
	    (pkg->Package.Elements[1].Integer.Value != 2 &&
	    pkg->Package.Elements[1].Integer.Value != 3)) {
		AcpiOsFree(buf->Pointer);
		buf->Pointer = NULL;
		return (NULL);
	}
	return (pkg);
}

static void
acpi_cppc_identify(driver_t *driver, device_t parent)
{
	ACPI_BUFFER buf;
	ACPI_HANDLE handle;
	device_t dev;

	if (device_find_child(parent, "acpi_cppc", DEVICE_UNIT_ANY) != NULL)
		return;
	handle = acpi_get_handle(parent);
	if (handle == NULL)
		return;
	if (acpi_cppc_eval(handle, &buf) == NULL)
		return;
	AcpiOsFree(buf.Pointer);

	if ((dev = BUS_ADD_CHILD(parent, 0, "acpi_cppc",
	    device_get_unit(parent))) != NULL)
		device_probe_and_attach(dev);
	else
		device_printf(parent, "add acpi_cppc child failed\n");
}

static int
acpi_cppc_probe(device_t dev)
{
	if (resource_disabled("acpi_cppc", 0))
		return (ENXIO);
	device_set_desc(dev, "ACPI CPPC CPU Frequency Control");
	return (BUS_PROBE_DEFAULT);
}

/*
 * Decode one _CPC entry.  A register is a buffer holding a Generic Register
 * Descriptor (0x82, length, then a GAS); some entries may be integers.
 */
static int
acpi_cppc_parse_reg(ACPI_OBJECT *obj, struct cppc_reg_desc *r)
{
	ACPI_GENERIC_ADDRESS gas;
	vm_paddr_t page;

	memset(r, 0, sizeof(*r));
	if (obj->Type == ACPI_TYPE_INTEGER) {
		r->present = r->is_const = true;
		r->value = obj->Integer.Value;
		return (0);
	}
	if (obj->Type != ACPI_TYPE_BUFFER || obj->Buffer.Length < 3 + sizeof(gas))
		return (EINVAL);
	if (obj->Buffer.Pointer[0] != 0x82)	/* Generic Register Descriptor */
		return (EINVAL);
	memcpy(&gas, obj->Buffer.Pointer + 3, sizeof(gas));
	if (gas.SpaceId == ACPI_ADR_SPACE_SYSTEM_MEMORY && gas.Address == 0)
		return (0);			/* "not supported" */
	if (gas.SpaceId != ACPI_ADR_SPACE_SYSTEM_MEMORY)
		return (EOPNOTSUPP);
	if (gas.BitWidth != 8 && gas.BitWidth != 16 && gas.BitWidth != 32 &&
	    gas.BitWidth != 64)
		return (EINVAL);
	if ((gas.Address & (gas.BitWidth / 8 - 1)) != 0)
		return (EINVAL);
	page = trunc_page(gas.Address);
	r->present = true;
	r->pa = gas.Address;
	r->width = gas.BitWidth;
	r->va = pmap_mapdev(page, PAGE_SIZE);
	return (0);
}

static uint64_t
acpi_cppc_read(struct acpi_cppc_softc *sc, int idx)
{
	struct cppc_reg_desc *r = &sc->regs[idx];
	volatile void *p;

	if (!r->present)
		return (0);
	if (r->is_const)
		return (r->value);
	p = (char *)r->va + (r->pa & PAGE_MASK);
	switch (r->width) {
	case 8:
		return (*(volatile uint8_t *)p);
	case 16:
		return (*(volatile uint16_t *)p);
	case 32:
		return (*(volatile uint32_t *)p);
	default:
		return (*(volatile uint64_t *)p);
	}
}

static int
acpi_cppc_write(struct acpi_cppc_softc *sc, int idx, uint64_t v)
{
	struct cppc_reg_desc *r = &sc->regs[idx];
	volatile void *p;

	if (!r->present || r->is_const)
		return (EOPNOTSUPP);
	p = (char *)r->va + (r->pa & PAGE_MASK);
	switch (r->width) {
	case 8:
		*(volatile uint8_t *)p = v;
		break;
	case 16:
		*(volatile uint16_t *)p = v;
		break;
	case 32:
		*(volatile uint32_t *)p = v;
		break;
	default:
		*(volatile uint64_t *)p = v;
		break;
	}
	return (0);
}

static void
acpi_cppc_unmap(struct acpi_cppc_softc *sc)
{
	int i;

	for (i = 0; i < CPPC_NREGS; i++) {
		if (sc->regs[i].va != NULL)
			pmap_unmapdev(sc->regs[i].va, PAGE_SIZE);
		sc->regs[i].va = NULL;
		sc->regs[i].present = false;
	}
}

static uint32_t
acpi_cppc_perf_to_mhz(struct acpi_cppc_softc *sc, uint32_t perf)
{
	if (sc->nominal_mhz == 0 || sc->nominal == 0)
		return (CPUFREQ_VAL_UNKNOWN);
	return ((uint64_t)perf * sc->nominal_mhz / sc->nominal);
}

static int
acpi_cppc_request(struct acpi_cppc_softc *sc, uint32_t perf)
{
	int error;

	if (perf < sc->lowest)
		perf = sc->lowest;
	if (perf > sc->highest)
		perf = sc->highest;
	error = acpi_cppc_write(sc, CPPC_DESIRED_PERF, perf);
	if (error == 0)
		sc->desired = perf;
	return (error);
}

static void
acpi_cppc_build_levels(struct acpi_cppc_softc *sc)
{
	uint32_t p, step;
	int n = 0;

	sc->levels[n++] = sc->highest;
	if (sc->nominal < sc->highest && sc->nominal > sc->lowest)
		sc->levels[n++] = sc->nominal;
	step = (sc->nominal - sc->lowest) / 8;
	if (step == 0)
		step = 1;
	for (p = sc->nominal - step; p > sc->lowest && n < CPPC_MAX_LEVELS - 1;
	    p -= step) {
		if (p < sc->levels[n - 1])
			sc->levels[n++] = p;
		if (p < step)
			break;
	}
	/* End on Lowest; drop a step that would sit right next to it. */
	if (n > 1 && sc->levels[n - 1] - sc->lowest < step / 2)
		n--;
	if (sc->levels[n - 1] != sc->lowest)
		sc->levels[n++] = sc->lowest;
	sc->nlevels = n;
}

static int
acpi_cppc_attach(device_t dev)
{
	struct acpi_cppc_softc *sc;
	ACPI_BUFFER buf;
	ACPI_OBJECT *pkg;
	uint32_t boot;
	int error, i, n;

	sc = device_get_softc(dev);
	sc->dev = dev;
	pkg = acpi_cppc_eval(acpi_get_handle(dev), &buf);
	if (pkg == NULL)
		return (ENXIO);

	n = pkg->Package.Count - CPPC_PKG_HDR;
	if (n > CPPC_NREGS)
		n = CPPC_NREGS;
	error = 0;
	for (i = 0; i < n; i++) {
		error = acpi_cppc_parse_reg(&pkg->Package.Elements[i +
		    CPPC_PKG_HDR], &sc->regs[i]);
		/* Only the registers we touch must be usable. */
		if (error != 0 && (i == CPPC_HIGHEST_PERF ||
		    i == CPPC_NOMINAL_PERF || i == CPPC_LOWEST_PERF ||
		    i == CPPC_DESIRED_PERF))
			break;
		error = 0;
	}
	AcpiOsFree(buf.Pointer);
	if (error != 0 || !sc->regs[CPPC_DESIRED_PERF].present ||
	    sc->regs[CPPC_DESIRED_PERF].is_const) {
		if (bootverbose)
			device_printf(dev, "unsupported _CPC (error %d)\n",
			    error);
		acpi_cppc_unmap(sc);
		return (ENXIO);
	}

	sc->highest = acpi_cppc_read(sc, CPPC_HIGHEST_PERF);
	sc->nominal = acpi_cppc_read(sc, CPPC_NOMINAL_PERF);
	sc->lowest = acpi_cppc_read(sc, CPPC_LOWEST_PERF);
	sc->lowest_nonlinear = acpi_cppc_read(sc, CPPC_LOWEST_NONLINEAR_PERF);
	sc->nominal_mhz = acpi_cppc_read(sc, CPPC_NOMINAL_FREQ);
	if (sc->highest == 0 || sc->lowest > sc->nominal ||
	    sc->nominal > sc->highest) {
		device_printf(dev, "bad CPPC capabilities: lowest %u "
		    "nominal %u highest %u\n", sc->lowest, sc->nominal,
		    sc->highest);
		acpi_cppc_unmap(sc);
		return (ENXIO);
	}
	if (sc->nominal == 0)
		sc->nominal = sc->highest;
	acpi_cppc_build_levels(sc);

	/* The Enable register is optional; write it where it exists. */
	if (sc->regs[CPPC_ENABLE].present && !sc->regs[CPPC_ENABLE].is_const)
		acpi_cppc_write(sc, CPPC_ENABLE, 1);

	if (strcmp(cppc_boot_perf, "none") == 0)
		boot = 0;
	else if (strcmp(cppc_boot_perf, "highest") == 0)
		boot = sc->highest;
	else if (strcmp(cppc_boot_perf, "nominal") == 0)
		boot = sc->nominal;
	else
		boot = strtoul(cppc_boot_perf, NULL, 0);
	if (boot != 0)
		acpi_cppc_request(sc, boot);
	else
		sc->desired = acpi_cppc_read(sc, CPPC_DESIRED_PERF);

	if (bootverbose || device_get_unit(dev) == 0)
		device_printf(dev, "perf lowest %u nominal %u highest %u, "
		    "%u MHz nominal, requested %u\n", sc->lowest, sc->nominal,
		    sc->highest, sc->nominal_mhz, sc->desired);

	cpufreq_register(dev);
	return (0);
}

static int
acpi_cppc_detach(device_t dev)
{
	struct acpi_cppc_softc *sc = device_get_softc(dev);
	int error;

	error = cpufreq_unregister(dev);
	if (error != 0)
		return (error);
	acpi_cppc_unmap(sc);
	return (0);
}

static int
acpi_cppc_set(device_t dev, const struct cf_setting *set)
{
	struct acpi_cppc_softc *sc = device_get_softc(dev);

	if (set == NULL)
		return (EINVAL);
	/* spec[0] carries the perf value of one of our settings. */
	if (set->spec[0] <= 0)
		return (EINVAL);
	return (acpi_cppc_request(sc, set->spec[0]));
}

static void
acpi_cppc_fill(struct acpi_cppc_softc *sc, uint32_t perf, struct cf_setting *s)
{
	memset(s, CPUFREQ_VAL_UNKNOWN, sizeof(*s));
	s->freq = acpi_cppc_perf_to_mhz(sc, perf);
	s->lat = 100;	/* unknown; the request is a register write */
	s->dev = sc->dev;
	s->spec[0] = perf;
}

static int
acpi_cppc_get(device_t dev, struct cf_setting *set)
{
	struct acpi_cppc_softc *sc = device_get_softc(dev);

	if (set == NULL)
		return (EINVAL);
	acpi_cppc_fill(sc, sc->desired, set);
	return (0);
}

static int
acpi_cppc_type(device_t dev, int *type)
{
	struct acpi_cppc_softc *sc = device_get_softc(dev);

	if (type == NULL)
		return (EINVAL);
	*type = CPUFREQ_TYPE_ABSOLUTE;
	if (sc->nominal_mhz == 0)
		*type |= CPUFREQ_FLAG_UNCACHED;
	return (0);
}

static int
acpi_cppc_settings(device_t dev, struct cf_setting *sets, int *count)
{
	struct acpi_cppc_softc *sc = device_get_softc(dev);
	int i;

	if (sets == NULL || count == NULL)
		return (EINVAL);
	if (*count < sc->nlevels)
		return (E2BIG);
	for (i = 0; i < sc->nlevels; i++)
		acpi_cppc_fill(sc, sc->levels[i], &sets[i]);
	*count = sc->nlevels;
	return (0);
}
