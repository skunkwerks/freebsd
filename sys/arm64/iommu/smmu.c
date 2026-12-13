/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2019-2020 Ruslan Bukin <br@bsdpad.com>
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory (Department of Computer Science and
 * Technology) under DARPA contract HR0011-18-C-0016 ("ECATS"), as part of the
 * DARPA SSITH research programme.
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
 * Hardware overview.
 *
 * An incoming transaction from a peripheral device has an address, size,
 * attributes and StreamID.
 *
 * In case of PCI-based devices, StreamID is a PCI rid.
 *
 * The StreamID is used to select a Stream Table Entry (STE) in a Stream table,
 * which contains per-device configuration.
 *
 * Stream table is a linear or 2-level walk table (this driver supports both).
 * Note that a linear table could occupy 1GB or more of memory depending on
 * sid_bits value.
 *
 * STE is used to locate a Context Descriptor, which is a struct in memory
 * that describes stages of translation, translation table type, pointer to
 * level 0 of page tables, ASID, etc.
 *
 * Hardware supports two stages of translation: Stage1 (S1) and Stage2 (S2):
 *  o S1 is used for the host machine traffic translation
 *  o S2 is for a hypervisor
 *
 * This driver enables S1 stage with standard AArch64 page tables.
 *
 * Note that SMMU does not share TLB with a main CPU.
 * Command queue is used by this driver to Invalidate SMMU TLB, STE cache.
 *
 * An arm64 SoC could have more than one SMMU instance.
 * ACPI IORT table describes which SMMU unit is assigned for a particular
 * peripheral device.
 *
 * Queues.
 *
 * Register interface and Memory-based circular buffer queues are used
 * to interface SMMU.
 *
 * These are a Command queue for commands to send to the SMMU and an Event
 * queue for event/fault reports from the SMMU. Optionally PRI queue is
 * designed for PCIe page requests reception.
 *
 * Note that not every hardware supports PRI services. For instance they were
 * not found in Neoverse N1 SDP machine.
 * (This drivers does not implement PRI queue.)
 *
 * All SMMU queues are arranged as circular buffers in memory. They are used
 * in a producer-consumer fashion so that an output queue contains data
 * produced by the SMMU and consumed by software.
 * An input queue contains data produced by software, consumed by the SMMU.
 *
 * Interrupts.
 *
 * Interrupts are not required by this driver for normal operation.
 * The standard wired interrupt is only triggered when an event comes from
 * the SMMU, which is only in a case of errors (e.g. translation fault).
 */

#include "opt_platform.h"
#include "opt_acpi.h"

#include <sys/param.h>
#include <sys/bitstring.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/rman.h>
#include <sys/lock.h>
#include <sys/sysctl.h>
#include <sys/tree.h>
#include <sys/taskqueue.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#ifdef DEV_ACPI
#include <dev/acpica/acpivar.h>
#endif
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>
#include <dev/iommu/iommu.h>
#include <arm64/iommu/iommu_pmap.h>
#include <arm64/iommu/iommu_pte.h>

#include <machine/bus.h>
#include <machine/cpufunc.h>
#include <machine/pte.h>

#ifdef FDT
#include <dev/fdt/fdt_common.h>
#include <dev/ofw/ofw_bus.h>
#include <dev/ofw/ofw_bus_subr.h>
#endif

#include "iommu.h"
#include "iommu_if.h"

#include "smmureg.h"
#include "smmuvar.h"

#define	STRTAB_L1_SZ_SHIFT	20
#define	STRTAB_SPLIT		8

#define	STRTAB_L1_DESC_L2PTR_M	(0x3fffffffffff << 6)
#define	STRTAB_L1_DESC_DWORDS	1

#define	STRTAB_STE_DWORDS	8

#define	CMDQ_ENTRY_DWORDS	2
#define	EVTQ_ENTRY_DWORDS	4
#define	PRIQ_ENTRY_DWORDS	2

#define	CD_DWORDS		8

#define	Q_WRP(q, p)		((p) & (1 << (q)->size_log2))
#define	Q_IDX(q, p)		((p) & ((1 << (q)->size_log2) - 1))
#define	Q_OVF(p)		((p) & (1u << 31)) /* Event queue overflowed */

#define	SMMU_Q_ALIGN		(64 * 1024)

#define		MAXADDR_48BIT	0xFFFFFFFFFFFFUL
#define		MAXADDR_52BIT	0xFFFFFFFFFFFFFUL

static struct resource_spec smmu_spec[] = {
	{ SYS_RES_MEMORY, 0, RF_ACTIVE },
	{ SYS_RES_IRQ, 0, RF_ACTIVE },
	{ SYS_RES_IRQ, 1, RF_ACTIVE | RF_OPTIONAL },
	{ SYS_RES_IRQ, 2, RF_ACTIVE },
	{ SYS_RES_IRQ, 3, RF_ACTIVE },
	RESOURCE_SPEC_END
};

MALLOC_DEFINE(M_SMMU, "SMMU", SMMU_DEVSTR);

#define	dprintf(fmt, ...)

struct smmu_event {
	int ident;
	char *str;
	char *msg;
};

static struct smmu_event events[] = {
	{ 0x01, "F_UUT",
		"Unsupported Upstream Transaction."},
	{ 0x02, "C_BAD_STREAMID",
		"Transaction StreamID out of range."},
	{ 0x03, "F_STE_FETCH",
		"Fetch of STE caused external abort."},
	{ 0x04, "C_BAD_STE",
		"Used STE invalid."},
	{ 0x05, "F_BAD_ATS_TREQ",
		"Address Translation Request disallowed for a StreamID "
		"and a PCIe ATS Translation Request received."},
	{ 0x06, "F_STREAM_DISABLED",
		"The STE of a transaction marks non-substream transactions "
		"disabled."},
	{ 0x07, "F_TRANSL_FORBIDDEN",
		"An incoming PCIe transaction is marked Translated but "
		"SMMU bypass is disallowed for this StreamID."},
	{ 0x08, "C_BAD_SUBSTREAMID",
		"Incoming SubstreamID present, but configuration is invalid."},
	{ 0x09, "F_CD_FETCH",
		"Fetch of CD caused external abort."},
	{ 0x0a, "C_BAD_CD",
		"Fetched CD invalid."},
	{ 0x0b, "F_WALK_EABT",
		"An external abort occurred fetching (or updating) "
		"a translation table descriptor."},
	{ 0x10, "F_TRANSLATION",
		"Translation fault."},
	{ 0x11, "F_ADDR_SIZE",
		"Address Size fault."},
	{ 0x12, "F_ACCESS",
		"Access flag fault due to AF == 0 in a page or block TTD."},
	{ 0x13, "F_PERMISSION",
		"Permission fault occurred on page access."},
	{ 0x20, "F_TLB_CONFLICT",
		"A TLB conflict occurred because of the transaction."},
	{ 0x21, "F_CFG_CONFLICT",
		"A configuration cache conflict occurred due to "
		"the transaction."},
	{ 0x24, "E_PAGE_REQUEST",
		"Speculative page request hint."},
	{ 0x25, "F_VMS_FETCH",
		"Fetch of VMS caused external abort."},
	{ 0, NULL, NULL },
};

static int
smmu_q_has_space(struct smmu_queue *q)
{

	/*
	 * See 6.3.27 SMMU_CMDQ_PROD
	 *
	 * There is space in the queue for additional commands if:
	 *  SMMU_CMDQ_CONS.RD != SMMU_CMDQ_PROD.WR ||
	 *  SMMU_CMDQ_CONS.RD_WRAP == SMMU_CMDQ_PROD.WR_WRAP
	 */

	if (Q_IDX(q, q->lc.cons) != Q_IDX(q, q->lc.prod) ||
	    Q_WRP(q, q->lc.cons) == Q_WRP(q, q->lc.prod))
		return (1);

	return (0);
}

static int
smmu_q_empty(struct smmu_queue *q)
{

	if (Q_IDX(q, q->lc.cons) == Q_IDX(q, q->lc.prod) &&
	    Q_WRP(q, q->lc.cons) == Q_WRP(q, q->lc.prod))
		return (1);

	return (0);
}

static int
smmu_q_consumed(struct smmu_queue *q, uint32_t cons, uint32_t prod)
{

	if ((Q_WRP(q, cons) == Q_WRP(q, prod)) &&
	    (Q_IDX(q, cons) >= Q_IDX(q, prod)))
		return (1);

	if ((Q_WRP(q, cons) != Q_WRP(q, prod)) &&
	    (Q_IDX(q, cons) < Q_IDX(q, prod)))
		return (1);

	return (0);
}

static uint32_t
smmu_q_inc_cons(struct smmu_queue *q)
{
	uint32_t cons;
	uint32_t val;

	cons = (Q_WRP(q, q->lc.cons) | Q_IDX(q, q->lc.cons)) + 1;
	val = (Q_OVF(q->lc.cons) | Q_WRP(q, cons) | Q_IDX(q, cons));

	return (val);
}

static uint32_t
smmu_q_inc_prod(struct smmu_queue *q)
{
	uint32_t prod;
	uint32_t val;

	prod = (Q_WRP(q, q->lc.prod) | Q_IDX(q, q->lc.prod)) + 1;
	val = (Q_OVF(q->lc.prod) | Q_WRP(q, prod) | Q_IDX(q, prod));

	return (val);
}

static int
smmu_write_ack(struct smmu_softc *sc, uint32_t reg,
    uint32_t reg_ack, uint32_t val)
{
	uint32_t v;
	int timeout;

	timeout = 100000;

	bus_write_4(sc->res[0], reg, val);

	do {
		v = bus_read_4(sc->res[0], reg_ack);
		if (v == val)
			break;
	} while (timeout--);

	if (timeout <= 0) {
		device_printf(sc->dev, "Failed to write reg.\n");
		return (-1);
	}

	return (0);
}

static int
smmu_init_queue(struct smmu_softc *sc, struct smmu_queue *q,
    uint32_t prod_off, uint32_t cons_off, uint32_t dwords)
{
	int sz;

	sz = (1 << q->size_log2) * dwords * 8;

	/* Set up the command circular buffer */
	q->vaddr = contigmalloc(sz, M_SMMU,
	    M_WAITOK | M_ZERO, 0, (1ul << 48) - 1, SMMU_Q_ALIGN, 0);
	if (q->vaddr == NULL) {
		device_printf(sc->dev, "failed to allocate %d bytes\n", sz);
		return (-1);
	}

	q->prod_off = prod_off;
	q->cons_off = cons_off;
	q->paddr = vtophys(q->vaddr);

	q->base = CMDQ_BASE_RA | EVENTQ_BASE_WA | PRIQ_BASE_WA;
	q->base |= q->paddr & Q_BASE_ADDR_M;
	q->base |= q->size_log2 << Q_LOG2SIZE_S;

	return (0);
}

static int
smmu_init_queues(struct smmu_softc *sc)
{
	int err;

	/* Command queue. */
	err = smmu_init_queue(sc, &sc->cmdq,
	    SMMU_CMDQ_PROD, SMMU_CMDQ_CONS, CMDQ_ENTRY_DWORDS);
	if (err)
		return (ENXIO);

	/* Event queue. */
	err = smmu_init_queue(sc, &sc->evtq,
	    SMMU_EVENTQ_PROD, SMMU_EVENTQ_CONS, EVTQ_ENTRY_DWORDS);
	if (err)
		return (ENXIO);

	if (!(sc->features & SMMU_FEATURE_PRI))
		return (0);

	/* PRI queue. */
	err = smmu_init_queue(sc, &sc->priq,
	    SMMU_PRIQ_PROD, SMMU_PRIQ_CONS, PRIQ_ENTRY_DWORDS);
	if (err)
		return (ENXIO);

	return (0);
}

/*
 * Dump 2LVL or linear STE.
 */
static void
smmu_dump_ste(struct smmu_softc *sc, int sid)
{
	struct smmu_strtab *strtab;
	struct l1_desc *l1_desc;
	uint64_t *ste, *l1;
	int i;

	strtab = &sc->strtab;

	if (sc->features & SMMU_FEATURE_2_LVL_STREAM_TABLE) {
		i = sid >> STRTAB_SPLIT;
		l1 = (void *)((uint64_t)strtab->vaddr +
		    STRTAB_L1_DESC_DWORDS * 8 * i);
		device_printf(sc->dev, "L1 ste == %lx\n", l1[0]);

		l1_desc = &strtab->l1[i];
		ste = l1_desc->va;
		if (ste == NULL) /* L2 is not initialized */
			return;
	} else {
		ste = (void *)((uint64_t)strtab->vaddr +
		    sid * (STRTAB_STE_DWORDS << 3));
	}

	/* Dump L2 or linear STE. */
	for (i = 0; i < STRTAB_STE_DWORDS; i++)
		device_printf(sc->dev, "ste[%d] == %lx\n", i, ste[i]);
}

static void __unused
smmu_dump_cd(struct smmu_softc *sc, struct smmu_cd *cd)
{
	uint64_t *vaddr;
	int i;

	device_printf(sc->dev, "%s\n", __func__);

	vaddr = cd->vaddr;
	for (i = 0; i < CD_DWORDS; i++)
		device_printf(sc->dev, "cd[%d] == %lx\n", i, vaddr[i]);
}

static void
smmu_evtq_dequeue(struct smmu_softc *sc, uint32_t *evt)
{
	struct smmu_queue *evtq;
	void *entry_addr;

	evtq = &sc->evtq;

	evtq->lc.val = bus_read_8(sc->res[0], evtq->prod_off);
	entry_addr = (void *)((uint64_t)evtq->vaddr +
	    evtq->lc.cons * EVTQ_ENTRY_DWORDS * 8);
	memcpy(evt, entry_addr, EVTQ_ENTRY_DWORDS * 8);
	evtq->lc.cons = smmu_q_inc_cons(evtq);
	bus_write_4(sc->res[0], evtq->cons_off, evtq->lc.cons);
}

static void
smmu_print_event(struct smmu_softc *sc, uint32_t *evt)
{
	struct smmu_event *ev;
	uintptr_t input_addr;
	uint8_t event_id;
	device_t dev;
	int sid;
	int i;

	dev = sc->dev;

	ev = NULL;
	event_id = evt[0] & 0xff;
	for (i = 0; events[i].ident != 0; i++) {
		if (events[i].ident == event_id) {
			ev = &events[i];
			break;
		}
	}

	sid = evt[1];
	input_addr = evt[5];
	input_addr <<= 32;
	input_addr |= evt[4];

	if (smmu_quirks_check(dev, sid, event_id, input_addr)) {
		/* The event is known. Don't print anything. */
		return;
	}

	if (ev) {
		device_printf(sc->dev,
		    "Event %s (%s) received.\n", ev->str, ev->msg);
	} else
		device_printf(sc->dev, "Event 0x%x received\n", event_id);

	device_printf(sc->dev, "SID %x, Input Address: %jx\n",
	    sid, input_addr);

	for (i = 0; i < 8; i++)
		device_printf(sc->dev, "evt[%d] %x\n", i, evt[i]);

	smmu_dump_ste(sc, sid);
}

static void
make_cmd(struct smmu_softc *sc, uint64_t *cmd,
    struct smmu_cmdq_entry *entry)
{

	memset(cmd, 0, CMDQ_ENTRY_DWORDS * 8);
	cmd[0] = entry->opcode << CMD_QUEUE_OPCODE_S;

	switch (entry->opcode) {
	case CMD_TLBI_NH_VA:
		cmd[0] |= (uint64_t)entry->tlbi.asid << TLBI_0_ASID_S;
		cmd[1] = entry->tlbi.addr & TLBI_1_ADDR_M;
		if (entry->tlbi.leaf) {
			/*
			 * Leaf flag means that only cached entries
			 * for the last level of translation table walk
			 * are required to be invalidated.
			 */
			cmd[1] |= TLBI_1_LEAF;
		}
		if (entry->tlbi.num != 0) {
			/* Range: (NUM + 1) * 2^SCALE 4 KiB pages from addr. */
			cmd[0] |= (uint64_t)(entry->tlbi.num - 1) <<
			    TLBI_0_NUM_S;
			cmd[0] |= (uint64_t)entry->tlbi.scale <<
			    TLBI_0_SCALE_S;
			cmd[1] |= (uint64_t)TLBI_1_TG_4K << TLBI_1_TG_S;
		}
		break;
	case CMD_TLBI_NH_ASID:
		cmd[0] |= (uint64_t)entry->tlbi.asid << TLBI_0_ASID_S;
		break;
	case CMD_TLBI_NSNH_ALL:
	case CMD_TLBI_NH_ALL:
	case CMD_TLBI_EL2_ALL:
		break;
	case CMD_CFGI_CD:
		cmd[0] |= ((uint64_t)entry->cfgi.ssid << CFGI_0_SSID_S);
		/* FALLTROUGH */
	case CMD_CFGI_STE:
		cmd[0] |= ((uint64_t)entry->cfgi.sid << CFGI_0_STE_SID_S);
		cmd[1] |= ((uint64_t)entry->cfgi.leaf << CFGI_1_LEAF_S);
		break;
	case CMD_CFGI_STE_RANGE:
		cmd[1] = (31 << CFGI_1_STE_RANGE_S);
		break;
	case CMD_SYNC:
		cmd[0] |= SYNC_0_MSH_IS | SYNC_0_MSIATTR_OIWB;
		if (entry->sync.msiaddr) {
			cmd[0] |= SYNC_0_CS_SIG_IRQ;
			cmd[1] |= (entry->sync.msiaddr & SYNC_1_MSIADDRESS_M);
		} else
			cmd[0] |= SYNC_0_CS_SIG_SEV;
		break;
	case CMD_PREFETCH_CONFIG:
		cmd[0] |= ((uint64_t)entry->prefetch.sid << PREFETCH_0_SID_S);
		break;
	};
}

/*
 * Write one command into the command queue.  Returns the producer index
 * of the slot the command went into.
 *
 * The slot is only known once the lock is held.  A CMD_SYNC that signals
 * completion with an MSI write to its own slot gets that address filled in
 * here, so concurrent callers cannot point their sync at a slot another
 * CPU has taken in the meantime.
 */
static uint32_t
smmu_cmdq_enqueue_cmd(struct smmu_softc *sc, struct smmu_cmdq_entry *entry)
{
	uint64_t cmd[CMDQ_ENTRY_DWORDS];
	struct smmu_queue *cmdq;
	void *entry_addr;
	uint32_t slot;

	cmdq = &sc->cmdq;

	if (entry->opcode != CMD_SYNC || entry->sync.msiaddr == 0)
		make_cmd(sc, cmd, entry);

	SMMU_LOCK(sc);

	/*
	 * Ensure that a space is available.  The cached CONS only lags
	 * behind the SMMU, so if it already shows room there is room; read
	 * the (uncached, slow) register only when the queue looks full.
	 */
	while (smmu_q_has_space(cmdq) == 0)
		cmdq->lc.cons = bus_read_4(sc->res[0], cmdq->cons_off);

	slot = cmdq->lc.prod;
	entry_addr = (void *)((uint64_t)cmdq->vaddr +
	    Q_IDX(cmdq, slot) * CMDQ_ENTRY_DWORDS * 8);

	if (entry->opcode == CMD_SYNC && entry->sync.msiaddr != 0) {
		entry->sync.msiaddr = cmdq->paddr +
		    Q_IDX(cmdq, slot) * CMDQ_ENTRY_DWORDS * 8;
		make_cmd(sc, cmd, entry);
	}

	/* Write the command to the current prod entry. */
	memcpy(entry_addr, cmd, CMDQ_ENTRY_DWORDS * 8);

	/*
	 * The queue is Normal cacheable memory and PROD is a Device register.
	 * Arm does not order a Normal store before a later Device store, so
	 * without a barrier the SMMU can see the new PROD and fetch the slot
	 * before the command (and any page table or STE/CD update made
	 * before it) is visible.  It then runs stale data: zeroes on the
	 * first pass round the queue (CERROR_ILL, opcode 0), an old command
	 * after that.  Linux orders this with dma_wmb() in writel().
	 */
	wmb();

	if (entry->opcode == CMD_SYNC)
		sc->sync_cmds++;
	else if (entry->opcode == CMD_TLBI_NH_VA ||
	    entry->opcode == CMD_TLBI_NH_ASID)
		sc->tlbi_cmds++;

	/* Increment prod index. */
	cmdq->lc.prod = smmu_q_inc_prod(cmdq);
	bus_write_4(sc->res[0], cmdq->prod_off, cmdq->lc.prod);

	SMMU_UNLOCK(sc);

	return (slot);
}

static void __unused
smmu_poll_until_consumed(struct smmu_softc *sc, struct smmu_queue *q)
{

	while (1) {
		q->lc.val = bus_read_8(sc->res[0], q->prod_off);
		if (smmu_q_empty(q))
			break;
		cpu_spinwait();
	}
}

/*
 * Back off between polls for a CMD_SYNC.  A sync normally completes within a
 * few microseconds, so a flat DELAY(100) made every map and unmap cost at
 * least 100 us.  Spin first, then sleep 1 us, doubling up to 100 us.
 */
static void
smmu_sync_backoff(u_int *delay)
{
	int i;

	if (*delay == 0) {
		for (i = 0; i < 64; i++)
			cpu_spinwait();
		*delay = 1;
		return;
	}
	DELAY(*delay);
	if (*delay < 100)
		*delay = MIN(*delay * 2, 100);
}

/*
 * Wait until the CMD_SYNC in slot "slot" has been consumed.  The local copy
 * of the queue indices is shared and only valid under the lock, so read the
 * consumer index into a local variable.
 */
static void
smmu_sync_wait_poll(struct smmu_softc *sc, struct smmu_queue *q,
    uint32_t slot)
{
	sbintime_t start;
	uint32_t cons, next;
	u_int delay;

	/* The index just past our sync, with the wrap bit. */
	next = (Q_WRP(q, slot) | Q_IDX(q, slot)) + 1;
	next = Q_WRP(q, next) | Q_IDX(q, next);

	start = getsbinuptime();
	delay = 0;
	do {
		cons = bus_read_4(sc->res[0], q->cons_off);
		if (smmu_q_consumed(q, cons, next))
			return;
		if ((sc->features & SMMU_FEATURE_SEV) != 0)
			wfe();
		else
			smmu_sync_backoff(&delay);
	} while ((getsbinuptime() - start) < SBT_1S);

	cons = bus_read_4(sc->res[0], q->cons_off);
	if (!smmu_q_consumed(q, cons, next))
		device_printf(sc->dev, "Failed to sync (slot %#x cons %#x)\n",
		    slot, cons);
}

/* Wait for the SMMU to zero the first word of our CMD_SYNC slot. */
static void
smmu_sync_wait_msi(struct smmu_softc *sc, struct smmu_queue *q,
    uint32_t slot)
{
	sbintime_t start;
	uint32_t *base;
	u_int delay;

	/* Wait for the sync completion. */
	base = (void *)((uint64_t)q->vaddr +
	    Q_IDX(q, slot) * CMDQ_ENTRY_DWORDS * 8);

	start = getsbinuptime();
	delay = 0;
	do {
		if (atomic_load_32(base) == 0) {
			/* MSI write completed. */
			return;
		}
		smmu_sync_backoff(&delay);
	} while ((getsbinuptime() - start) < SBT_1S);

	if (atomic_load_32(base) != 0)
		device_printf(sc->dev, "Failed to sync (slot %#x cons %#x)\n",
		    slot, bus_read_4(sc->res[0], q->cons_off));
}

static int
smmu_sync(struct smmu_softc *sc)
{
	struct smmu_cmdq_entry cmd;
	struct smmu_queue *q;
	uint32_t slot;
	bool msipoll;

	q = &sc->cmdq;

	msipoll = ((sc->options & SMMU_OPT_MSIPOLL) != 0);

	/*
	 * Enqueue sync command.  With MSI polling the address is a
	 * placeholder here: smmu_cmdq_enqueue_cmd() points it at the slot
	 * the command really lands in, under the queue lock.
	 */
	memset(&cmd, 0, sizeof(cmd));
	cmd.opcode = CMD_SYNC;
	if (msipoll)
		cmd.sync.msiaddr = q->paddr;
	slot = smmu_cmdq_enqueue_cmd(sc, &cmd);

	if (msipoll)
		smmu_sync_wait_msi(sc, q, slot);
	else
		smmu_sync_wait_poll(sc, q, slot);

	return (0);
}

static int
smmu_sync_cd(struct smmu_softc *sc, int sid, int ssid, bool leaf)
{
	struct smmu_cmdq_entry cmd;

	cmd.opcode = CMD_CFGI_CD;
	cmd.cfgi.sid = sid;
	cmd.cfgi.ssid = ssid;
	cmd.cfgi.leaf = leaf;
	smmu_cmdq_enqueue_cmd(sc, &cmd);

	return (0);
}

static void
smmu_invalidate_all_sid(struct smmu_softc *sc)
{
	struct smmu_cmdq_entry cmd;

	/* Invalidate cached config */
	cmd.opcode = CMD_CFGI_STE_RANGE;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
	smmu_sync(sc);
}

static void
smmu_tlbi_all(struct smmu_softc *sc)
{
	struct smmu_cmdq_entry cmd;

	/* Invalidate entire TLB */
	cmd.opcode = CMD_TLBI_NSNH_ALL;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
	smmu_sync(sc);
}

static void
smmu_tlbi_asid_nosync(struct smmu_softc *sc, uint16_t asid)
{
	struct smmu_cmdq_entry cmd;

	/* Invalidate TLB for an ASID. */
	cmd.opcode = CMD_TLBI_NH_ASID;
	cmd.tlbi.asid = asid;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
}

static void
smmu_tlbi_asid(struct smmu_softc *sc, uint16_t asid)
{

	smmu_tlbi_asid_nosync(sc, asid);
	smmu_sync(sc);
}

static void
smmu_tlbi_va(struct smmu_softc *sc, vm_offset_t va, uint16_t asid)
{
	struct smmu_cmdq_entry cmd;

	/* Invalidate specific range */
	cmd.opcode = CMD_TLBI_NH_VA;
	cmd.tlbi.asid = asid;
	cmd.tlbi.vmid = 0;
	cmd.tlbi.leaf = true; /* We change only L3. */
	cmd.tlbi.addr = va;
	cmd.tlbi.num = 0;
	cmd.tlbi.scale = 0;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
}

/*
 * Invalidate npages leaf entries from va.  With range invalidation (IDR3.RIL)
 * each command covers (NUM + 1) * 2^SCALE pages, so a typical busdma unmap
 * takes one or two commands instead of one per page.  The caller syncs.
 */
static void
smmu_tlbi_range(struct smmu_softc *sc, vm_offset_t va, u_long npages,
    uint16_t asid)
{
	struct smmu_cmdq_entry cmd;
	u_long num;
	u_int scale;

	if (npages == 0)
		return;

	if (sc->unmap_inv == 2 && npages > sc->unmap_asid_pages) {
		smmu_tlbi_asid_nosync(sc, asid);
		return;
	}

	if (sc->unmap_inv == 0 ||
	    (sc->features & SMMU_FEATURE_RANGE_INV) == 0) {
		for (; npages > 0; npages--, va += PAGE_SIZE)
			smmu_tlbi_va(sc, va, asid);
		return;
	}

	cmd.opcode = CMD_TLBI_NH_VA;
	cmd.tlbi.asid = asid;
	cmd.tlbi.vmid = 0;
	cmd.tlbi.leaf = true;
	while (npages > 0) {
		/* npages >> scale is odd, so num is 1..31. */
		scale = ffsl(npages) - 1;
		num = (npages >> scale) & TLBI_0_NUM_MAX;
		cmd.tlbi.addr = va;
		cmd.tlbi.num = num;
		cmd.tlbi.scale = scale;
		/*
		 * A range command with TTL, NUM and SCALE all zero is
		 * reserved (SMMUv3 4.4.2.1; Linux fixed the same encoding in
		 * 2020).  We leave TTL at 0, so send one page as a plain
		 * non-range TLBI.  On GB10 the reserved form hung the box
		 * within a second (BOOT 191/192).
		 */
		if (num == 1 && scale == 0)
			cmd.tlbi.num = 0;
		smmu_cmdq_enqueue_cmd(sc, &cmd);
		va += (num << scale) * PAGE_SIZE;
		npages -= num << scale;
	}
}

static void
smmu_invalidate_sid(struct smmu_softc *sc, uint32_t sid)
{
	struct smmu_cmdq_entry cmd;

	/* Invalidate cached config */
	cmd.opcode = CMD_CFGI_STE;
	cmd.cfgi.sid = sid;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
	smmu_sync(sc);
}

static void
smmu_prefetch_sid(struct smmu_softc *sc, uint32_t sid)
{
	struct smmu_cmdq_entry cmd;

	cmd.opcode = CMD_PREFETCH_CONFIG;
	cmd.prefetch.sid = sid;
	smmu_cmdq_enqueue_cmd(sc, &cmd);
	smmu_sync(sc);
}

/*
 * Init STE in bypass mode. Traffic is not translated for the sid.
 */
static void
smmu_init_ste_bypass(struct smmu_softc *sc, uint32_t sid, uint64_t *ste)
{
	uint64_t val;

	val = STE0_VALID | STE0_CONFIG_BYPASS;

	ste[1] = STE1_SHCFG_INCOMING | STE1_EATS_FULLATS;
	ste[2] = 0;
	ste[3] = 0;
	ste[4] = 0;
	ste[5] = 0;
	ste[6] = 0;
	ste[7] = 0;

	smmu_invalidate_sid(sc, sid);
	ste[0] = val;
	dsb(sy);
	smmu_invalidate_sid(sc, sid);

	smmu_prefetch_sid(sc, sid);
}

/*
 * Enable Stage1 (S1) translation for the sid.
 */
static int
smmu_init_ste_s1(struct smmu_softc *sc, struct smmu_cd *cd,
    uint32_t sid, uint64_t *ste)
{
	uint64_t val;

	val = STE0_VALID;

	/* S1 */
	ste[1] = STE1_EATS_FULLATS	|
		 STE1_S1CSH_IS		|
		 STE1_S1CIR_WBRA	|
		 STE1_S1COR_WBRA	|
		 STE1_STRW_NS_EL1;
	ste[2] = 0;
	ste[3] = 0;
	ste[4] = 0;
	ste[5] = 0;
	ste[6] = 0;
	ste[7] = 0;

	if (sc->features & SMMU_FEATURE_STALL &&
	    ((sc->features & SMMU_FEATURE_STALL_FORCE) == 0))
		ste[1] |= STE1_S1STALLD;

	/* Configure STE */
	val |= (cd->paddr & STE0_S1CONTEXTPTR_M);
	val |= STE0_CONFIG_S1_TRANS;

	smmu_invalidate_sid(sc, sid);

	/* The STE[0] has to be written in a single blast, last of all. */
	ste[0] = val;
	dsb(sy);

	smmu_invalidate_sid(sc, sid);
	smmu_sync_cd(sc, sid, 0, true);
	smmu_invalidate_sid(sc, sid);

	/* The sid will be used soon most likely. */
	smmu_prefetch_sid(sc, sid);

	return (0);
}

static uint64_t *
smmu_get_ste_addr(struct smmu_softc *sc, int sid)
{
	struct smmu_strtab *strtab;
	struct l1_desc *l1_desc;
	uint64_t *addr;

	strtab = &sc->strtab;

	if (sc->features & SMMU_FEATURE_2_LVL_STREAM_TABLE) {
		l1_desc = &strtab->l1[sid >> STRTAB_SPLIT];
		addr = l1_desc->va;
		addr += (sid & ((1 << STRTAB_SPLIT) - 1)) * STRTAB_STE_DWORDS;
	} else {
		addr = (void *)((uint64_t)strtab->vaddr +
		    STRTAB_STE_DWORDS * 8 * sid);
	};

	return (addr);
}

static int
smmu_init_ste(struct smmu_softc *sc, struct smmu_cd *cd, int sid, bool bypass)
{
	uint64_t *addr;

	addr = smmu_get_ste_addr(sc, sid);

	if (bypass)
		smmu_init_ste_bypass(sc, sid, addr);
	else
		smmu_init_ste_s1(sc, cd, sid, addr);

	smmu_sync(sc);

	return (0);
}

static void
smmu_deinit_ste(struct smmu_softc *sc, int sid)
{
	uint64_t *ste;

	ste = smmu_get_ste_addr(sc, sid);
	ste[0] = 0;

	smmu_invalidate_sid(sc, sid);
	smmu_sync_cd(sc, sid, 0, true);
	smmu_invalidate_sid(sc, sid);

	smmu_sync(sc);
}

/*
 * Build a context descriptor for ASID asid whose TT0 walk starts at the
 * level 0 table at ttb.
 */
static int
smmu_init_cd_ttb(struct smmu_softc *sc, uint16_t asid, vm_paddr_t ttb,
    struct smmu_cd **cdp)
{
	vm_paddr_t paddr;
	uint64_t *ptr;
	uint64_t val;
	vm_size_t size;
	struct smmu_cd *cd;

	size = 1 * (CD_DWORDS << 3);

	cd = *cdp = malloc(sizeof(struct smmu_cd),
	    M_SMMU, M_WAITOK | M_ZERO);

	cd->vaddr = contigmalloc(size, M_SMMU,
	    M_WAITOK | M_ZERO,	/* flags */
	    0,			/* low */
	    (1ul << 40) - 1,	/* high */
	    size,		/* alignment */
	    0);			/* boundary */
	if (cd->vaddr == NULL) {
		device_printf(sc->dev, "Failed to allocate CD\n");
		return (ENXIO);
	}

	cd->paddr = vtophys(cd->vaddr);

	ptr = cd->vaddr;

	val = CD0_VALID;
	val |= CD0_AA64;
	val |= CD0_R;
	val |= CD0_A;
	val |= CD0_ASET;
	val |= (uint64_t)asid << CD0_ASID_S;
	val |= CD0_TG0_4KB;
	val |= CD0_EPD1; /* Disable TT1 */
	val |= ((64 - sc->ias) << CD0_T0SZ_S);
	val |= CD0_IPS_48BITS;
	/*
	 * Walk TT0 as Normal WB Inner Shareable, like the STE/CD fetches and
	 * queues (CR1, STE1_S1C*).  smmu_pmap writes PTEs through cacheable
	 * memory without cleaning them, so NC walks see them only if the
	 * interconnect happens to snoop NC device reads.
	 * hw.smmu.cd_walk_wb=0 restores the old NC/NSH walk attributes.
	 */
	if (sc->cd_walk_wb && (sc->features & SMMU_FEATURE_COHERENCY) != 0)
		val |= CD0_IR0_WBC_RWA | CD0_OR0_WBC_RWA | CD0_SH0_IS;

	paddr = ttb & CD1_TTB0_M;
	KASSERT(paddr == ttb, ("bad allocation 1"));

	ptr[1] = paddr;
	ptr[2] = 0;
	ptr[3] = MAIR_ATTR(MAIR_DEVICE_nGnRnE, VM_MEMATTR_DEVICE)	|
		 MAIR_ATTR(MAIR_NORMAL_NC, VM_MEMATTR_UNCACHEABLE)	|
		 MAIR_ATTR(MAIR_NORMAL_WB, VM_MEMATTR_WRITE_BACK)	|
		 MAIR_ATTR(MAIR_NORMAL_WT, VM_MEMATTR_WRITE_THROUGH);

	/* Install the CD. */
	ptr[0] = val;
	cpu_dcache_wb_range(ptr, size);

	return (0);
}

static int
smmu_init_cd(struct smmu_softc *sc, struct smmu_domain *domain)
{

	return (smmu_init_cd_ttb(sc, domain->asid, domain->p.sp_l0_paddr,
	    &domain->cd));
}

static int
smmu_init_strtab_linear(struct smmu_softc *sc)
{
	struct smmu_strtab *strtab;
	vm_paddr_t base;
	uint32_t size;
	uint64_t reg;

	strtab = &sc->strtab;
	strtab->num_l1_entries = (1 << sc->sid_bits);

	size = strtab->num_l1_entries * (STRTAB_STE_DWORDS << 3);

	if (bootverbose)
		device_printf(sc->dev,
		    "%s: linear strtab size %d, num_l1_entries %d\n",
		    __func__, size, strtab->num_l1_entries);

	strtab->vaddr = contigmalloc(size, M_SMMU,
	    M_WAITOK | M_ZERO,	/* flags */
	    0,			/* low */
	    (1ul << 48) - 1,	/* high */
	    size,		/* alignment */
	    0);			/* boundary */
	if (strtab->vaddr == NULL) {
		device_printf(sc->dev, "failed to allocate strtab\n");
		return (ENXIO);
	}

	reg = STRTAB_BASE_CFG_FMT_LINEAR;
	reg |= sc->sid_bits << STRTAB_BASE_CFG_LOG2SIZE_S;
	strtab->base_cfg = (uint32_t)reg;

	base = vtophys(strtab->vaddr);

	reg = base & STRTAB_BASE_ADDR_M;
	KASSERT(reg == base, ("bad allocation 2"));
	reg |= STRTAB_BASE_RA;
	strtab->base = reg;

	return (0);
}

static int
smmu_init_strtab_2lvl(struct smmu_softc *sc)
{
	struct smmu_strtab *strtab;
	vm_paddr_t base;
	uint64_t reg_base;
	uint32_t l1size;
	uint32_t size;
	uint32_t reg;
	int sz;

	strtab = &sc->strtab;

	size = STRTAB_L1_SZ_SHIFT - (ilog2(STRTAB_L1_DESC_DWORDS) + 3);
	size = min(size, sc->sid_bits - STRTAB_SPLIT);
	strtab->num_l1_entries = (1 << size);
	size += STRTAB_SPLIT;

	l1size = strtab->num_l1_entries * (STRTAB_L1_DESC_DWORDS << 3);

	if (bootverbose)
		device_printf(sc->dev,
		    "%s: size %d, l1 entries %d, l1size %d\n",
		    __func__, size, strtab->num_l1_entries, l1size);

	strtab->vaddr = contigmalloc(l1size, M_SMMU,
	    M_WAITOK | M_ZERO,	/* flags */
	    0,			/* low */
	    (1ul << 48) - 1,	/* high */
	    l1size,		/* alignment */
	    0);			/* boundary */
	if (strtab->vaddr == NULL) {
		device_printf(sc->dev, "Failed to allocate 2lvl strtab.\n");
		return (ENOMEM);
	}

	sz = strtab->num_l1_entries * sizeof(struct l1_desc);

	strtab->l1 = malloc(sz, M_SMMU, M_WAITOK | M_ZERO);

	reg = STRTAB_BASE_CFG_FMT_2LVL;
	reg |= size << STRTAB_BASE_CFG_LOG2SIZE_S;
	reg |= STRTAB_SPLIT << STRTAB_BASE_CFG_SPLIT_S;
	strtab->base_cfg = (uint32_t)reg;

	base = vtophys(strtab->vaddr);

	reg_base = base & STRTAB_BASE_ADDR_M;
	KASSERT(reg_base == base, ("bad allocation 3"));
	reg_base |= STRTAB_BASE_RA;
	strtab->base = reg_base;

	return (0);
}

static int
smmu_init_strtab(struct smmu_softc *sc)
{
	int error;

	if (sc->features & SMMU_FEATURE_2_LVL_STREAM_TABLE)
		error = smmu_init_strtab_2lvl(sc);
	else
		error = smmu_init_strtab_linear(sc);

	return (error);
}

static int
smmu_init_l1_entry(struct smmu_softc *sc, int sid)
{
	struct smmu_strtab *strtab;
	struct l1_desc *l1_desc;
	uint64_t *addr;
	uint64_t val;
	size_t size;
	int i;

	strtab = &sc->strtab;
	l1_desc = &strtab->l1[sid >> STRTAB_SPLIT];
	if (l1_desc->va) {
		/* Already allocated. */
		return (0);
	}

	size = 1 << (STRTAB_SPLIT + ilog2(STRTAB_STE_DWORDS) + 3);

	l1_desc->span = STRTAB_SPLIT + 1;
	l1_desc->va = contigmalloc(size, M_SMMU,
	    M_WAITOK | M_ZERO,	/* flags */
	    0,			/* low */
	    (1ul << 48) - 1,	/* high */
	    size,		/* alignment */
	    0);			/* boundary */
	if (l1_desc->va == NULL) {
		device_printf(sc->dev, "failed to allocate l2 entry\n");
		return (ENXIO);
	}

	l1_desc->pa = vtophys(l1_desc->va);

	i = sid >> STRTAB_SPLIT;
	addr = (void *)((uint64_t)strtab->vaddr +
	    STRTAB_L1_DESC_DWORDS * 8 * i);

	/* Install the L1 entry. */
	val = l1_desc->pa & STRTAB_L1_DESC_L2PTR_M;
	KASSERT(val == l1_desc->pa, ("bad allocation 4"));
	val |= l1_desc->span;
	*addr = val;

	return (0);
}

static void __unused
smmu_deinit_l1_entry(struct smmu_softc *sc, int sid)
{
	struct smmu_strtab *strtab;
	struct l1_desc *l1_desc;
	uint64_t *addr;
	int i;

	strtab = &sc->strtab;

	i = sid >> STRTAB_SPLIT;
	addr = (void *)((uint64_t)strtab->vaddr +
	    STRTAB_L1_DESC_DWORDS * 8 * i);
	*addr = 0;

	l1_desc = &strtab->l1[sid >> STRTAB_SPLIT];
	free(l1_desc->va, M_SMMU);
}

static int
smmu_disable(struct smmu_softc *sc)
{
	uint32_t reg;
	int error;

	/* Disable SMMU */
	reg = bus_read_4(sc->res[0], SMMU_CR0);
	reg &= ~CR0_SMMUEN;
	error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
	if (error)
		device_printf(sc->dev, "Could not disable SMMU.\n");

	return (0);
}

static int
smmu_event_intr(void *arg)
{
	uint32_t evt[EVTQ_ENTRY_DWORDS * 2];
	struct smmu_softc *sc;

	sc = arg;

	do {
		smmu_evtq_dequeue(sc, evt);
		smmu_print_event(sc, evt);
	} while (!smmu_q_empty(&sc->evtq));

	return (FILTER_HANDLED);
}

static int __unused
smmu_sync_intr(void *arg)
{
	struct smmu_softc *sc;

	sc = arg;

	device_printf(sc->dev, "%s\n", __func__);

	return (FILTER_HANDLED);
}

static bool
smmu_cmd_opcode_known(uint8_t op)
{

	switch (op) {
	case CMD_PREFETCH_CONFIG:
	case CMD_PREFETCH_ADDR:
	case CMD_CFGI_STE:
	case CMD_CFGI_STE_RANGE:
	case CMD_CFGI_CD:
	case CMD_CFGI_CD_ALL:
	case CMD_TLBI_NH_ALL:
	case CMD_TLBI_NH_ASID:
	case CMD_TLBI_NH_VA:
	case CMD_TLBI_NH_VAA:
	case CMD_TLBI_EL2_ALL:
	case CMD_TLBI_EL2_ASID:
	case CMD_TLBI_EL2_VA:
	case CMD_TLBI_EL2_VAA:
	case CMD_TLBI_S12_VMALL:
	case CMD_TLBI_S2_IPA:
	case CMD_TLBI_NSNH_ALL:
	case CMD_ATC_INV:
	case CMD_SYNC:
		return (true);
	default:
		return (false);
	}
}

/*
 * The command queue stops at CONS when a command fails, sets CMDQ_CONS.ERR
 * and toggles GERROR.CMDQ_ERR.  It does not move again until software acks
 * the error in GERRORN, so without this every later CMD_SYNC times out and
 * every enqueuer eventually spins in smmu_cmdq_enqueue_cmd() waiting for
 * space.  On ack the SMMU retries the command at CONS.
 *
 * For CERROR_ILL: if the slot now holds a known opcode the SMMU fetched it
 * before our store landed, so retry it as is.  If the slot is still
 * illegal, or the same slot fails twice, overwrite it with a CMD_SYNC (as
 * Linux does) so the queue moves on.
 *
 * This runs as an interrupt filter, so it must not take sc_mtx (MTX_DEF).
 * The slot at CONS is already published and no CPU writes it again until
 * the queue wraps, which cannot happen while CONS is stuck.
 */
static void
smmu_gerr_cmdq(struct smmu_softc *sc)
{
	struct smmu_queue *q;
	uint64_t *slot;
	uint32_t cons, prod, err;
	uint8_t op;

	q = &sc->cmdq;
	cons = bus_read_4(sc->res[0], SMMU_CMDQ_CONS);
	prod = bus_read_4(sc->res[0], SMMU_CMDQ_PROD);
	err = (cons & CMDQ_CONS_ERR_M) >> CMDQ_CONS_ERR_S;
	slot = (uint64_t *)((uint64_t)q->vaddr +
	    Q_IDX(q, cons) * CMDQ_ENTRY_DWORDS * 8);
	op = (slot[0] & CMD_QUEUE_OPCODE_M) >> CMD_QUEUE_OPCODE_S;

	device_printf(sc->dev, "CMDQ error %u at cons %#x (prod %#x): "
	    "slot %#jx %#jx\n", err, cons, prod, (uintmax_t)slot[0],
	    (uintmax_t)slot[1]);

	switch (err) {
	case CMDQ_CERROR_ILL:
		sc->cmdq_ill++;
		if (smmu_cmd_opcode_known(op) &&
		    (cons & ~CMDQ_CONS_ERR_M) != sc->cmdq_ill_last) {
			device_printf(sc->dev, "CERROR_ILL: slot now holds "
			    "opcode %#x, retrying\n", op);
			sc->cmdq_ill_last = cons & ~CMDQ_CONS_ERR_M;
			break;
		}
		device_printf(sc->dev, "CERROR_ILL: opcode %#x, replacing "
		    "with CMD_SYNC\n", op);
		sc->cmdq_ill_skip++;
		slot[1] = 0;
		slot[0] = (CMD_SYNC << CMD_QUEUE_OPCODE_S) | SYNC_0_MSH_IS |
		    SYNC_0_MSIATTR_OIWB | SYNC_0_CS_SIG_SEV;
		break;
	case CMDQ_CERROR_ABT:
		sc->cmdq_abt++;
		device_printf(sc->dev, "CERROR_ABT: retrying fetch\n");
		break;
	case CMDQ_CERROR_ATC_INV_SYNC:
		sc->cmdq_atc++;
		device_printf(sc->dev, "CERROR_ATC_INV_SYNC: retrying\n");
		break;
	default:
		break;
	}
	wmb();
}

static int
smmu_gerr_intr(void *arg)
{
	struct smmu_softc *sc;
	uint32_t gerror, gerrorn, active;

	sc = arg;

	gerror = bus_read_4(sc->res[0], SMMU_GERROR);
	gerrorn = bus_read_4(sc->res[0], SMMU_GERRORN);
	active = (gerror ^ gerrorn) & GERROR_ERR_MASK;
	sc->gerr_count++;

	device_printf(sc->dev, "SMMU Global Error: GERROR %#x GERRORN %#x "
	    "active %#x\n", gerror, gerrorn, active);
	if (active == 0)
		return (FILTER_HANDLED);

	if (active & GERROR_CMDQ_ERR)
		smmu_gerr_cmdq(sc);
	if (active & GERROR_SFM_ERR)
		device_printf(sc->dev, "service failure mode\n");
	if (active & (GERROR_EVTQ_ABT_ERR | GERROR_PRIQ_ABT_ERR))
		device_printf(sc->dev, "queue write abort\n");
	if (active & (GERROR_MSI_CMDQ_ABT_ERR | GERROR_MSI_EVTQ_ABT_ERR |
	    GERROR_MSI_PRIQ_ABT_ERR | GERROR_MSI_GERROR_ABT_ERR))
		device_printf(sc->dev, "MSI write abort\n");

	/* Ack: make GERRORN equal GERROR for the errors we handled. */
	bus_write_4(sc->res[0], SMMU_GERRORN, gerrorn ^ active);

	return (FILTER_HANDLED);
}

static int
smmu_enable_interrupts(struct smmu_softc *sc)
{
	uint32_t reg;
	int error;

	/* Disable MSI. */
	bus_write_8(sc->res[0], SMMU_GERROR_IRQ_CFG0, 0);
	bus_write_4(sc->res[0], SMMU_GERROR_IRQ_CFG1, 0);
	bus_write_4(sc->res[0], SMMU_GERROR_IRQ_CFG2, 0);

	bus_write_8(sc->res[0], SMMU_EVENTQ_IRQ_CFG0, 0);
	bus_write_4(sc->res[0], SMMU_EVENTQ_IRQ_CFG1, 0);
	bus_write_4(sc->res[0], SMMU_EVENTQ_IRQ_CFG2, 0);

	if (sc->features & CR0_PRIQEN) {
		bus_write_8(sc->res[0], SMMU_PRIQ_IRQ_CFG0, 0);
		bus_write_4(sc->res[0], SMMU_PRIQ_IRQ_CFG1, 0);
		bus_write_4(sc->res[0], SMMU_PRIQ_IRQ_CFG2, 0);
	}

	/* Disable any interrupts. */
	error = smmu_write_ack(sc, SMMU_IRQ_CTRL, SMMU_IRQ_CTRLACK, 0);
	if (error) {
		device_printf(sc->dev, "Could not disable interrupts.\n");
		return (ENXIO);
	}

	/* Enable interrupts. */
	reg = IRQ_CTRL_EVENTQ_IRQEN | IRQ_CTRL_GERROR_IRQEN;
	if (sc->features & SMMU_FEATURE_PRI)
		reg |= IRQ_CTRL_PRIQ_IRQEN;

	error = smmu_write_ack(sc, SMMU_IRQ_CTRL, SMMU_IRQ_CTRLACK, reg);
	if (error) {
		device_printf(sc->dev, "Could not enable interrupts.\n");
		return (ENXIO);
	}

	return (0);
}

#ifdef DEV_ACPI
static void
smmu_configure_intr(struct smmu_softc *sc, struct resource *res)
{
	struct intr_map_data_acpi *ad;
	struct intr_map_data *data;

	data = rman_get_virtual(res);
	KASSERT(data != NULL, ("data is NULL"));

	if (data->type == INTR_MAP_DATA_ACPI) {
		ad = (struct intr_map_data_acpi *)data;
		ad->trig = INTR_TRIGGER_EDGE;
		ad->pol = INTR_POLARITY_HIGH;
	}
}
#endif

static int
smmu_setup_interrupts(struct smmu_softc *sc)
{
	device_t dev;
	int error;

	dev = sc->dev;

#ifdef DEV_ACPI
	/*
	 * Configure SMMU interrupts as EDGE triggered manually
	 * as ACPI tables carries no information for that.
	 */
	smmu_configure_intr(sc, sc->res[1]);
	/* PRIQ is not in use. */
	smmu_configure_intr(sc, sc->res[3]);
	smmu_configure_intr(sc, sc->res[4]);
#endif

	error = bus_setup_intr(dev, sc->res[1], INTR_TYPE_MISC,
	    smmu_event_intr, NULL, sc, &sc->intr_cookie[0]);
	if (error) {
		device_printf(dev, "Couldn't setup Event interrupt handler\n");
		return (ENXIO);
	}

	error = bus_setup_intr(dev, sc->res[4], INTR_TYPE_MISC,
	    smmu_gerr_intr, NULL, sc, &sc->intr_cookie[2]);
	if (error) {
		device_printf(dev, "Couldn't setup Gerr interrupt handler\n");
		return (ENXIO);
	}

	return (0);
}

#ifdef DEV_ACPI
static int smmu_asid_alloc(struct smmu_softc *sc, int *new_asid);

/*
 * Identity domain for the stream IDs of IORT RMR nodes.  Firmware hands
 * these devices physical addresses (GSP firmware regions on NVIDIA GB10,
 * for example) and may keep them busy across the hand-over, so they need a
 * translating STE that maps all memory 1:1 from the moment SMMUEN is set.
 * A stage-1 STE (with EATS, so ATS translation requests are answered) and
 * one CD whose tables map the first 512 GiB in 2 MiB blocks, all
 * Device-nGnRnE as smmu_pmap_enter() maps DMA.  Shared by all RMR SIDs of
 * the unit, never freed.
 */
static int
smmu_identity_init(struct smmu_softc *sc)
{
	pd_entry_t *l0, *l1;
	pt_entry_t *l2;
	uint64_t attr;
	int asid, error, i;

	if (sc->ident_cd != NULL)
		return (0);
	if (sc->ias != 40)	/* The walk below starts at level 0. */
		return (ENXIO);

	error = smmu_asid_alloc(sc, &asid);
	if (error != 0)
		return (error);

	l0 = contigmalloc(PAGE_SIZE, M_SMMU, M_WAITOK | M_ZERO, 0,
	    (1ul << 48) - 1, PAGE_SIZE, 0);
	l1 = contigmalloc(PAGE_SIZE, M_SMMU, M_WAITOK | M_ZERO, 0,
	    (1ul << 48) - 1, PAGE_SIZE, 0);
	l2 = contigmalloc(IOMMU_Ln_ENTRIES * PAGE_SIZE, M_SMMU,
	    M_WAITOK | M_ZERO, 0, (1ul << 48) - 1, PAGE_SIZE, 0);
	if (l0 == NULL || l1 == NULL || l2 == NULL)
		return (ENOMEM);

	attr = ATTR_AF | ATTR_SH(ATTR_SH_IS) |
	    ATTR_S1_IDX(VM_MEMATTR_DEVICE) | ATTR_S1_XN |
	    ATTR_S1_AP(ATTR_S1_AP_USER) | ATTR_S1_nG | IOMMU_L2_BLOCK;
	for (i = 0; i < IOMMU_Ln_ENTRIES * IOMMU_Ln_ENTRIES; i++)
		l2[i] = ((vm_paddr_t)i << IOMMU_L2_SHIFT) | attr;
	for (i = 0; i < IOMMU_Ln_ENTRIES; i++)
		l1[i] = vtophys(&l2[i * IOMMU_Ln_ENTRIES]) | IOMMU_L1_TABLE;
	l0[0] = vtophys(l1) | IOMMU_L0_TABLE;
	cpu_dcache_wb_range(l2, IOMMU_Ln_ENTRIES * PAGE_SIZE);
	cpu_dcache_wb_range(l1, PAGE_SIZE);
	cpu_dcache_wb_range(l0, PAGE_SIZE);

	error = smmu_init_cd_ttb(sc, asid, vtophys(l0), &sc->ident_cd);
	if (error != 0)
		return (error);
	sc->ident_asid = asid;
	smmu_tlbi_asid(sc, asid);

	return (0);
}

struct smmu_fw_sids_arg {
	struct smmu_softc	*sc;
	int			flags;
#define	SMMU_FW_SIDS_RMR	0x1
#define	SMMU_FW_SIDS_NAMED	0x2
};

static void
smmu_fw_sid_cb(void *arg, int kind, u_int sid, u_int count, const char *name)
{
	struct smmu_fw_sids_arg *a;
	struct smmu_softc *sc;
	struct smmu_cd *cd;
	bool bypass;
	u_int i;
	int error;

	a = arg;
	sc = a->sc;

	if (kind == ACPI_IORT_SID_RMR && (a->flags & SMMU_FW_SIDS_RMR) != 0) {
		if (sc->nrsv == nitems(sc->rsv)) {
			device_printf(sc->dev, "IORT RMR: too many ranges, "
			    "SIDs %#x-%#x left out\n", sid, sid + count - 1);
			return;
		}
		error = smmu_identity_init(sc);
		if (error != 0) {
			device_printf(sc->dev, "IORT RMR: no identity "
			    "domain (error %d), SIDs %#x-%#x left out\n",
			    error, sid, sid + count - 1);
			return;
		}
		sc->rsv[sc->nrsv].sid = sid;
		sc->rsv[sc->nrsv].count = count;
		sc->nrsv++;
		cd = sc->ident_cd;
		bypass = false;
	} else if (kind == ACPI_IORT_SID_NAMED &&
	    (a->flags & SMMU_FW_SIDS_NAMED) != 0) {
		cd = NULL;
		bypass = true;
	} else
		return;

	for (i = 0; i < count; i++) {
		if ((uint64_t)sid + i >= (1ul << sc->sid_bits))
			break;
		if (sc->features & SMMU_FEATURE_2_LVL_STREAM_TABLE) {
			error = smmu_init_l1_entry(sc, sid + i);
			if (error != 0)
				break;
		}
		smmu_init_ste(sc, cd, sid + i, bypass);
	}

	device_printf(sc->dev, "IORT %s: SIDs %#x-%#x %s\n",
	    name != NULL ? name : "RMR", sid, sid + i - 1,
	    bypass ? "bypass" : "identity (stage 1, EATS)");
}

/*
 * Give the stream IDs that busdma will never make a context for (IORT RMR
 * nodes and named components) their STEs before the SMMU is enabled.
 * hw.smmu.fw_sids: 0x1 RMR identity, 0x2 named components in bypass.
 */
static void
smmu_setup_fw_sids(struct smmu_softc *sc)
{
	struct smmu_fw_sids_arg a;

	a.sc = sc;
	a.flags = SMMU_FW_SIDS_RMR | SMMU_FW_SIDS_NAMED;
	TUNABLE_INT_FETCH("hw.smmu.fw_sids", &a.flags);
	if (a.flags == 0)
		return;
	acpi_iort_smmuv3_fw_sids(rman_get_start(sc->res[0]), smmu_fw_sid_cb,
	    &a);
}
#endif

static int
smmu_reset(struct smmu_softc *sc)
{
	struct smmu_cmdq_entry cmd;
	struct smmu_strtab *strtab;
	int error;
	int reg;

	reg = bus_read_4(sc->res[0], SMMU_CR0);

	if (reg & CR0_SMMUEN)
		device_printf(sc->dev,
		    "%s: Warning: SMMU is enabled\n", __func__);

	error = smmu_disable(sc);
	if (error)
		device_printf(sc->dev,
		    "%s: Could not disable SMMU.\n", __func__);

	if (smmu_enable_interrupts(sc) != 0) {
		device_printf(sc->dev, "Could not enable interrupts.\n");
		return (ENXIO);
	}

	reg = CR1_TABLE_SH_IS	|
	      CR1_TABLE_OC_WBC	|
	      CR1_TABLE_IC_WBC	|
	      CR1_QUEUE_SH_IS	|
	      CR1_QUEUE_OC_WBC	|
	      CR1_QUEUE_IC_WBC;
	bus_write_4(sc->res[0], SMMU_CR1, reg);

	reg = CR2_PTM | CR2_RECINVSID | CR2_E2H;
	bus_write_4(sc->res[0], SMMU_CR2, reg);

	/* Stream table. */
	strtab = &sc->strtab;
	bus_write_8(sc->res[0], SMMU_STRTAB_BASE, strtab->base);
	bus_write_4(sc->res[0], SMMU_STRTAB_BASE_CFG, strtab->base_cfg);

	/* Command queue. */
	bus_write_8(sc->res[0], SMMU_CMDQ_BASE, sc->cmdq.base);
	bus_write_4(sc->res[0], SMMU_CMDQ_PROD, sc->cmdq.lc.prod);
	bus_write_4(sc->res[0], SMMU_CMDQ_CONS, sc->cmdq.lc.cons);

	reg = CR0_CMDQEN;
	error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
	if (error) {
		device_printf(sc->dev, "Could not enable command queue\n");
		return (ENXIO);
	}

	/* Invalidate cached configuration. */
	smmu_invalidate_all_sid(sc);

	if (sc->features & SMMU_FEATURE_HYP) {
		cmd.opcode = CMD_TLBI_EL2_ALL;
		smmu_cmdq_enqueue_cmd(sc, &cmd);
	};

	/* Invalidate TLB. */
	smmu_tlbi_all(sc);

	/* Event queue */
	bus_write_8(sc->res[0], SMMU_EVENTQ_BASE, sc->evtq.base);
	bus_write_4(sc->res[0], SMMU_EVENTQ_PROD, sc->evtq.lc.prod);
	bus_write_4(sc->res[0], SMMU_EVENTQ_CONS, sc->evtq.lc.cons);

	reg |= CR0_EVENTQEN;
	error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
	if (error) {
		device_printf(sc->dev, "Could not enable event queue\n");
		return (ENXIO);
	}

	if (sc->features & SMMU_FEATURE_PRI) {
		/* PRI queue */
		bus_write_8(sc->res[0], SMMU_PRIQ_BASE, sc->priq.base);
		bus_write_4(sc->res[0], SMMU_PRIQ_PROD, sc->priq.lc.prod);
		bus_write_4(sc->res[0], SMMU_PRIQ_CONS, sc->priq.lc.cons);

		reg |= CR0_PRIQEN;
		error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
		if (error) {
			device_printf(sc->dev, "Could not enable PRI queue\n");
			return (ENXIO);
		}
	}

#ifdef DEV_ACPI
	smmu_setup_fw_sids(sc);
#endif

	if (sc->features & SMMU_FEATURE_ATS) {
		reg |= CR0_ATSCHK;
		error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
		if (error) {
			device_printf(sc->dev, "Could not enable ATS check.\n");
			return (ENXIO);
		}
	}

	reg |= CR0_SMMUEN;
	error = smmu_write_ack(sc, SMMU_CR0, SMMU_CR0ACK, reg);
	if (error) {
		device_printf(sc->dev, "Could not enable SMMU.\n");
		return (ENXIO);
	}

	return (0);
}

static int
smmu_check_features(struct smmu_softc *sc)
{
	uint32_t reg;
	uint32_t val;

	reg = bus_read_4(sc->res[0], SMMU_IDR0);

	if (reg & IDR0_ST_LVL_2) {
		if (bootverbose)
			device_printf(sc->dev,
			    "2-level stream table supported.\n");
		sc->features |= SMMU_FEATURE_2_LVL_STREAM_TABLE;
	}

	if (reg & IDR0_CD2L) {
		if (bootverbose)
			device_printf(sc->dev,
			    "2-level CD table supported.\n");
		sc->features |= SMMU_FEATURE_2_LVL_CD;
	}

	switch (reg & IDR0_TTENDIAN_M) {
	case IDR0_TTENDIAN_MIXED:
		if (bootverbose)
			device_printf(sc->dev, "Mixed endianness supported.\n");
		sc->features |= SMMU_FEATURE_TT_LE;
		sc->features |= SMMU_FEATURE_TT_BE;
		break;
	case IDR0_TTENDIAN_LITTLE:
		if (bootverbose)
			device_printf(sc->dev,
			    "Little endian supported only.\n");
		sc->features |= SMMU_FEATURE_TT_LE;
		break;
	case IDR0_TTENDIAN_BIG:
		if (bootverbose)
			device_printf(sc->dev, "Big endian supported only.\n");
		sc->features |= SMMU_FEATURE_TT_BE;
		break;
	default:
		device_printf(sc->dev, "Unsupported endianness.\n");
		return (ENXIO);
	}

	if (reg & IDR0_SEV)
		sc->features |= SMMU_FEATURE_SEV;

	if (reg & IDR0_MSI) {
		if (bootverbose)
			device_printf(sc->dev, "MSI feature present.\n");
		sc->features |= SMMU_FEATURE_MSI;
		/* Support polling if we support MSI & are cache-coherent */
		if ((sc->features & SMMU_FEATURE_COHERENCY) != 0)
			sc->options |= SMMU_OPT_MSIPOLL;
	}

	if (reg & IDR0_HYP) {
		if (bootverbose)
			device_printf(sc->dev, "HYP feature present.\n");
		sc->features |= SMMU_FEATURE_HYP;
	}

	if (reg & IDR0_ATS)
		sc->features |= SMMU_FEATURE_ATS;

	if (reg & IDR0_PRI)
		sc->features |= SMMU_FEATURE_PRI;

	switch (reg & IDR0_STALL_MODEL_M) {
	case IDR0_STALL_MODEL_FORCE:
		/* Stall is forced. */
		sc->features |= SMMU_FEATURE_STALL_FORCE;
		/* FALLTHROUGH */
	case IDR0_STALL_MODEL_STALL:
		sc->features |= SMMU_FEATURE_STALL;
		break;
	}

	/* Grab translation stages supported. */
	if (reg & IDR0_S1P) {
		if (bootverbose)
			device_printf(sc->dev,
			    "Stage 1 translation supported.\n");
		sc->features |= SMMU_FEATURE_S1P;
	}
	if (reg & IDR0_S2P) {
		if (bootverbose)
			device_printf(sc->dev,
			    "Stage 2 translation supported.\n");
		sc->features |= SMMU_FEATURE_S2P;
	}

	switch (reg & IDR0_TTF_M) {
	case IDR0_TTF_ALL:
	case IDR0_TTF_AA64:
		sc->ias = 40;
		break;
	default:
		device_printf(sc->dev, "No AArch64 table format support.\n");
		return (ENXIO);
	}

	if (reg & IDR0_ASID16)
		sc->asid_bits = 16;
	else
		sc->asid_bits = 8;

	if (bootverbose)
		device_printf(sc->dev, "ASID bits %d\n", sc->asid_bits);

	if (reg & IDR0_VMID16)
		sc->vmid_bits = 16;
	else
		sc->vmid_bits = 8;

	reg = bus_read_4(sc->res[0], SMMU_IDR1);

	if (reg & (IDR1_TABLES_PRESET | IDR1_QUEUES_PRESET | IDR1_REL)) {
		device_printf(sc->dev,
		    "Embedded implementations not supported by this driver.\n");
		return (ENXIO);
	}

	val = (reg & IDR1_CMDQS_M) >> IDR1_CMDQS_S;
	sc->cmdq.size_log2 = val;
	if (bootverbose)
		device_printf(sc->dev, "CMD queue bits %d\n", val);

	val = (reg & IDR1_EVENTQS_M) >> IDR1_EVENTQS_S;
	sc->evtq.size_log2 = val;
	if (bootverbose)
		device_printf(sc->dev, "EVENT queue bits %d\n", val);

	if (sc->features & SMMU_FEATURE_PRI) {
		val = (reg & IDR1_PRIQS_M) >> IDR1_PRIQS_S;
		sc->priq.size_log2 = val;
		if (bootverbose)
			device_printf(sc->dev, "PRI queue bits %d\n", val);
	}

	sc->ssid_bits = (reg & IDR1_SSIDSIZE_M) >> IDR1_SSIDSIZE_S;
	sc->sid_bits = (reg & IDR1_SIDSIZE_M) >> IDR1_SIDSIZE_S;

	if (sc->sid_bits <= STRTAB_SPLIT)
		sc->features &= ~SMMU_FEATURE_2_LVL_STREAM_TABLE;

	if (bootverbose) {
		device_printf(sc->dev, "SSID bits %d\n", sc->ssid_bits);
		device_printf(sc->dev, "SID bits %d\n", sc->sid_bits);
	}

	/* IDR3 */
	reg = bus_read_4(sc->res[0], SMMU_IDR3);
	if (reg & IDR3_RIL)
		sc->features |= SMMU_FEATURE_RANGE_INV;

	/* IDR5 */
	reg = bus_read_4(sc->res[0], SMMU_IDR5);

	switch (reg & IDR5_OAS_M) {
	case IDR5_OAS_32:
		sc->oas = 32;
		break;
	case IDR5_OAS_36:
		sc->oas = 36;
		break;
	case IDR5_OAS_40:
		sc->oas = 40;
		break;
	case IDR5_OAS_42:
		sc->oas = 42;
		break;
	case IDR5_OAS_44:
		sc->oas = 44;
		break;
	case IDR5_OAS_48:
		sc->oas = 48;
		break;
	case IDR5_OAS_52:
		sc->oas = 52;
		break;
	}

	sc->pgsizes = 0;
	if (reg & IDR5_GRAN64K)
		sc->pgsizes |= 64 * 1024;
	if (reg & IDR5_GRAN16K)
		sc->pgsizes |= 16 * 1024;
	if (reg & IDR5_GRAN4K)
		sc->pgsizes |= 4 * 1024;

	if ((reg & IDR5_VAX_M) == IDR5_VAX_52)
		sc->features |= SMMU_FEATURE_VAX;

	return (0);
}

static void
smmu_check_errata(struct smmu_softc *sc)
{
	uint32_t reg;
	u_int variant;

#define	 SMMU_Implementer_ARM		0x43b
#define	 SMMU_ProductID_ARM_MMU_600	0x483

	reg = bus_read_4(sc->res[0], SMMU_IIDR);
	variant = SMMU_Variant_GET(reg);

	switch(SMMU_Implementer_GET(reg)) {
	case SMMU_Implementer_ARM:
		switch (SMMU_ProductID_GET(reg)) {
		case SMMU_ProductID_ARM_MMU_600:
			/* Arm erratum 1076982 */
			if (variant < 1)
				sc->features &= ~SMMU_FEATURE_SEV;
			break;
		default:
			break;
		}
	default:
		break;
	}
}

static void
smmu_init_asids(struct smmu_softc *sc)
{

	sc->asid_set_size = (1 << sc->asid_bits);
	sc->asid_set = bit_alloc(sc->asid_set_size, M_SMMU, M_WAITOK);
	mtx_init(&sc->asid_set_mutex, "asid set", NULL, MTX_SPIN);
}

static int
smmu_asid_alloc(struct smmu_softc *sc, int *new_asid)
{

	mtx_lock_spin(&sc->asid_set_mutex);
	bit_ffc(sc->asid_set, sc->asid_set_size, new_asid);
	if (*new_asid == -1) {
		mtx_unlock_spin(&sc->asid_set_mutex);
		return (ENOMEM);
	}
	bit_set(sc->asid_set, *new_asid);
	mtx_unlock_spin(&sc->asid_set_mutex);

	return (0);
}

static void
smmu_asid_free(struct smmu_softc *sc, int asid)
{

	mtx_lock_spin(&sc->asid_set_mutex);
	bit_clear(sc->asid_set, asid);
	mtx_unlock_spin(&sc->asid_set_mutex);
}

/*
 * Device interface.
 */
static void
smmu_add_sysctls(struct smmu_softc *sc)
{
	struct sysctl_ctx_list *ctx;
	struct sysctl_oid_list *child;

	ctx = device_get_sysctl_ctx(sc->dev);
	child = SYSCTL_CHILDREN(device_get_sysctl_tree(sc->dev));

	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "gerr_count", CTLFLAG_RD,
	    &sc->gerr_count, 0, "Global error interrupts");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "cmdq_ill", CTLFLAG_RD,
	    &sc->cmdq_ill, 0, "Command queue CERROR_ILL errors");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "cmdq_ill_skip", CTLFLAG_RD,
	    &sc->cmdq_ill_skip, 0, "Illegal commands replaced by CMD_SYNC");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "cmdq_abt", CTLFLAG_RD,
	    &sc->cmdq_abt, 0, "Command queue CERROR_ABT errors");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "cmdq_atc", CTLFLAG_RD,
	    &sc->cmdq_atc, 0, "Command queue CERROR_ATC_INV_SYNC errors");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "features", CTLFLAG_RD,
	    &sc->features, 0, "SMMU_FEATURE_* bits (0x8000 range invalidation)");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "cd_walk_wb", CTLFLAG_RD,
	    &sc->cd_walk_wb, 0, "TT0 walks WB/IS (tunable hw.smmu.cd_walk_wb)");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "map_tlbi", CTLFLAG_RW,
	    &sc->map_tlbi, 0, "TLBI each page and sync on map (old behaviour)");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "unmap_inv", CTLFLAG_RW,
	    &sc->unmap_inv, 0,
	    "Unmap invalidation: 0 per page, 1 range (RIL), 2 range or ASID");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "unmap_asid_pages", CTLFLAG_RW,
	    &sc->unmap_asid_pages, 0,
	    "unmap_inv=2: invalidate the whole ASID above this many pages");
	SYSCTL_ADD_UINT(ctx, child, OID_AUTO, "dma_wb", CTLFLAG_RW,
	    &smmu_pmap_dma_wb, 0,
	    "Map DMA pages Normal WB instead of Device-nGnRnE (all SMMUs)");
	SYSCTL_ADD_U64(ctx, child, OID_AUTO, "tlbi_cmds", CTLFLAG_RD,
	    &sc->tlbi_cmds, 0, "TLBI_NH_VA/ASID commands queued");
	SYSCTL_ADD_U64(ctx, child, OID_AUTO, "sync_cmds", CTLFLAG_RD,
	    &sc->sync_cmds, 0, "CMD_SYNC commands queued");
}

int
smmu_attach(device_t dev)
{
	struct smmu_softc *sc;
	int error;

	sc = device_get_softc(dev);
	sc->dev = dev;

	mtx_init(&sc->sc_mtx, device_get_nameunit(sc->dev), "smmu", MTX_DEF);

	error = smmu_setup_interrupts(sc);
	if (error) {
		bus_release_resources(dev, smmu_spec, sc->res);
		return (ENXIO);
	}

	error = smmu_check_features(sc);
	if (error) {
		device_printf(dev, "Some features are required "
		    "but not supported by hardware.\n");
		return (ENXIO);
	}

	smmu_check_errata(sc);

	smmu_init_asids(sc);

	error = smmu_init_queues(sc);
	if (error) {
		device_printf(dev, "Couldn't allocate queues.\n");
		return (ENXIO);
	}

	error = smmu_init_strtab(sc);
	if (error) {
		device_printf(dev, "Couldn't allocate strtab.\n");
		return (ENXIO);
	}

	/* Read before smmu_reset(): it may already build CDs. */
	sc->cd_walk_wb = 1;
	getenv_uint("hw.smmu.cd_walk_wb", &sc->cd_walk_wb);

	error = smmu_reset(sc);
	if (error) {
		device_printf(dev, "Couldn't reset SMMU.\n");
		return (ENXIO);
	}

	/* New invalidation behaviour by default; the tunables undo it. */
	sc->map_tlbi = 0;
	sc->unmap_inv = 1;
	sc->unmap_asid_pages = 512;
	getenv_uint("hw.smmu.map_tlbi", &sc->map_tlbi);
	getenv_uint("hw.smmu.unmap_inv", &sc->unmap_inv);
	getenv_uint("hw.smmu.unmap_asid_pages", &sc->unmap_asid_pages);
	getenv_uint("hw.smmu.dma_wb", &smmu_pmap_dma_wb);
	if (smmu_pmap_dma_wb && (sc->features & SMMU_FEATURE_COHERENCY) == 0) {
		/* WB DMA mappings need a coherent SMMU; the setting is global. */
		device_printf(dev, "not coherent, DMA mappings Device-nGnRnE\n");
		smmu_pmap_dma_wb = 0;
	}
	smmu_add_sysctls(sc);

	return (0);
}

int
smmu_detach(device_t dev)
{
	struct smmu_softc *sc;

	sc = device_get_softc(dev);

	bus_release_resources(dev, smmu_spec, sc->res);

	return (0);
}

static int
smmu_read_ivar(device_t dev, device_t child, int which, uintptr_t *result)
{
	struct smmu_softc *sc;

	sc = device_get_softc(dev);

	device_printf(sc->dev, "%s\n", __func__);

	return (ENOENT);
}

static int
smmu_unmap(device_t dev, struct iommu_domain *iodom,
    vm_offset_t va, bus_size_t size, int flags)
{
	struct smmu_domain *domain;
	struct smmu_softc *sc;
	int err;
	int i;

	sc = device_get_softc(dev);

	domain = (struct smmu_domain *)iodom;

	err = 0;

	dprintf("%s: %lx, %ld, domain %d\n", __func__, va, size, domain->asid);

	/* Clear the PTEs, then invalidate what was removed in one go. */
	for (i = 0; i < size; i += PAGE_SIZE) {
		if (smmu_pmap_remove(&domain->p, va + i) != 0) {
			err = ENOENT;
			break;
		}
	}

	smmu_tlbi_range(sc, va, i / PAGE_SIZE, domain->asid);
	if ((flags & IOMMU_UNMAP_NOSYNC) == 0)
		smmu_sync(sc);

	return (err);
}

static void
smmu_unmap_sync(device_t dev, struct iommu_domain *iodom)
{

	smmu_sync(device_get_softc(dev));
}

static int
smmu_map(device_t dev, struct iommu_domain *iodom,
    vm_offset_t va, vm_page_t *ma, vm_size_t size,
    vm_prot_t prot)
{
	struct smmu_domain *domain;
	struct smmu_softc *sc;
	vm_paddr_t pa;
	int error;
	int i;

	sc = device_get_softc(dev);

	domain = (struct smmu_domain *)iodom;

	dprintf("%s: %lx -> %lx, %ld, domain %d\n", __func__, va, pa, size,
	    domain->asid);

	for (i = 0; size > 0; size -= PAGE_SIZE) {
		pa = VM_PAGE_TO_PHYS(ma[i++]);
		error = smmu_pmap_enter(&domain->p, va, pa, prot, 0);
		if (error)
			return (error);
		if (sc->map_tlbi)
			smmu_tlbi_va(sc, va, domain->asid);
		va += PAGE_SIZE;
	}

	/*
	 * An invalid -> valid change needs no invalidation: the SMMU does not
	 * cache faulting walks, smmu_pmap_enter() ends with dsb(ishst), and
	 * the IOVA was invalidated and synced at unmap before it was freed.
	 * dev.smmu.N.map_tlbi=1 (or hw.smmu.map_tlbi) restores the old TLBIs.
	 */
	if (sc->map_tlbi)
		smmu_sync(sc);

	return (0);
}

static struct iommu_domain *
smmu_domain_alloc(device_t dev, struct iommu_unit *iommu)
{
	struct iommu_domain *iodom;
	struct smmu_domain *domain;
	struct smmu_unit *unit;
	struct smmu_softc *sc;
	int error;
	int new_asid;

	sc = device_get_softc(dev);

	unit = (struct smmu_unit *)iommu;

	error = smmu_asid_alloc(sc, &new_asid);
	if (error) {
		device_printf(sc->dev,
		    "Could not allocate ASID for a new domain.\n");
		return (NULL);
	}

	domain = malloc(sizeof(*domain), M_SMMU, M_WAITOK | M_ZERO);
	domain->asid = (uint16_t)new_asid;

	smmu_pmap_pinit(&domain->p);

	error = smmu_init_cd(sc, domain);
	if (error) {
		smmu_asid_free(sc, domain->asid);
		free(domain, M_SMMU);
		device_printf(sc->dev, "Could not initialize CD\n");
		return (NULL);
	}

	smmu_tlbi_asid(sc, domain->asid);

	LIST_INIT(&domain->ctx_list);

	IOMMU_LOCK(iommu);
	LIST_INSERT_HEAD(&unit->domain_list, domain, next);
	IOMMU_UNLOCK(iommu);

	iodom = &domain->iodom;

	/*
	 * Use 48-bit address space regardless of VAX bit
	 * as we need 64k IOMMU_PAGE_SIZE for 52-bit space.
	 */
	iodom->end = MAXADDR_48BIT;

	return (iodom);
}

static void
smmu_domain_free(device_t dev, struct iommu_domain *iodom)
{
	struct smmu_domain *domain;
	struct smmu_softc *sc;
	struct smmu_cd *cd;

	sc = device_get_softc(dev);

	domain = (struct smmu_domain *)iodom;

	LIST_REMOVE(domain, next);

	cd = domain->cd;

	smmu_pmap_remove_pages(&domain->p);
	smmu_pmap_release(&domain->p);

	smmu_tlbi_asid(sc, domain->asid);
	smmu_asid_free(sc, domain->asid);

	free(cd->vaddr, M_SMMU);
	free(cd, M_SMMU);

	free(domain, M_SMMU);
}

static int
smmu_set_buswide(device_t dev, struct smmu_domain *domain,
    struct smmu_ctx *ctx)
{
	struct smmu_softc *sc;
	int i;

	sc = device_get_softc(dev);

	for (i = 0; i < PCI_SLOTMAX; i++)
		smmu_init_ste(sc, domain->cd, (ctx->sid | i), ctx->bypass);

	return (0);
}

static int
smmu_pci_get_sid(device_t child, uintptr_t *xref0, u_int *sid0)
{
	struct pci_id_ofw_iommu pi;
	int err;

	err = pci_get_id(child, PCI_ID_OFW_IOMMU, (uintptr_t *)&pi);
	if (err == 0) {
		if (sid0)
			*sid0 = pi.id;
		if (xref0)
			*xref0 = pi.xref;
	}

	return (err);
}

static struct iommu_ctx *
smmu_ctx_alloc(device_t dev, struct iommu_domain *iodom, device_t child,
    bool disabled)
{
	struct smmu_domain *domain;
	struct smmu_ctx *ctx;

	domain = (struct smmu_domain *)iodom;

	ctx = malloc(sizeof(struct smmu_ctx), M_SMMU, M_WAITOK | M_ZERO);
	ctx->dev = child;
	ctx->domain = domain;
	if (disabled)
		ctx->bypass = true;

	IOMMU_DOMAIN_LOCK(iodom);
	LIST_INSERT_HEAD(&domain->ctx_list, ctx, next);
	IOMMU_DOMAIN_UNLOCK(iodom);

	return (&ctx->ioctx);
}

static int
smmu_ctx_init(device_t dev, struct iommu_ctx *ioctx)
{
	struct smmu_domain *domain;
	struct iommu_domain *iodom;
	struct smmu_softc *sc;
	struct smmu_ctx *ctx;
	u_int sid;
	int err;

	ctx = (struct smmu_ctx *)ioctx;

	sc = device_get_softc(dev);

	domain = ctx->domain;
	iodom = (struct iommu_domain *)domain;

	if (is_pci_device(ctx->dev)) {
		err = smmu_pci_get_sid(ctx->dev, NULL, &sid);
		if (err)
			return (err);

		ioctx->rid = pci_get_rid(dev);
		ctx->sid = sid;
		ctx->vendor = pci_get_vendor(ctx->dev);
		ctx->device = pci_get_device(ctx->dev);
	}

	if (sc->features & SMMU_FEATURE_2_LVL_STREAM_TABLE) {
		err = smmu_init_l1_entry(sc, ctx->sid);
		if (err)
			return (err);
	}

	/*
	 * Neoverse N1 SDP:
	 * 0x800 xhci
	 * 0x700 re
	 * 0x600 sata
	 */

	smmu_init_ste(sc, domain->cd, ctx->sid, ctx->bypass);

	if (is_pci_device((ctx->dev)))
		if (iommu_is_buswide_ctx(iodom->iommu, pci_get_bus(ctx->dev)))
			smmu_set_buswide(dev, domain, ctx);

	return (0);
}

static void
smmu_ctx_free(device_t dev, struct iommu_ctx *ioctx)
{
	struct smmu_softc *sc;
	struct smmu_ctx *ctx;

	IOMMU_ASSERT_LOCKED(ioctx->domain->iommu);

	sc = device_get_softc(dev);
	ctx = (struct smmu_ctx *)ioctx;

	smmu_deinit_ste(sc, ctx->sid);

	LIST_REMOVE(ctx, next);

	free(ctx, M_SMMU);
}

struct smmu_ctx *
smmu_ctx_lookup_by_sid(device_t dev, u_int sid)
{
	struct smmu_softc *sc;
	struct smmu_domain *domain;
	struct smmu_unit *unit;
	struct smmu_ctx *ctx;

	sc = device_get_softc(dev);

	unit = &sc->unit;

	LIST_FOREACH(domain, &unit->domain_list, next) {
		LIST_FOREACH(ctx, &domain->ctx_list, next) {
			if (ctx->sid == sid)
				return (ctx);
		}
	}

	return (NULL);
}

static struct iommu_ctx *
smmu_ctx_lookup(device_t dev, device_t child)
{
	struct iommu_unit *iommu __diagused;
	struct smmu_softc *sc;
	struct smmu_domain *domain;
	struct smmu_unit *unit;
	struct smmu_ctx *ctx;

	sc = device_get_softc(dev);

	unit = &sc->unit;
	iommu = &unit->iommu;

	IOMMU_ASSERT_LOCKED(iommu);

	LIST_FOREACH(domain, &unit->domain_list, next) {
		IOMMU_DOMAIN_LOCK(&domain->iodom);
		LIST_FOREACH(ctx, &domain->ctx_list, next) {
			if (ctx->dev == child) {
				IOMMU_DOMAIN_UNLOCK(&domain->iodom);
				return (&ctx->ioctx);
			}
		}
		IOMMU_DOMAIN_UNLOCK(&domain->iodom);
	}

	return (NULL);
}

static int
smmu_find(device_t dev, device_t child)
{
	struct smmu_softc *sc;
	uintptr_t xref;
	u_int i, sid;
	int err;

	sc = device_get_softc(dev);

	err = smmu_pci_get_sid(child, &xref, &sid);
	if (err)
		return (ENOENT);

	/* Check if xref is ours. */
	if (xref != sc->xref)
		return (EFAULT);

	/*
	 * SIDs of IORT RMR nodes keep the identity domain set up at attach:
	 * no busdma context (it would replace the STE with an empty domain),
	 * so the device gets the parent's DMA tag and physical addresses.
	 */
	for (i = 0; i < sc->nrsv; i++) {
		if (sid >= sc->rsv[i].sid &&
		    sid - sc->rsv[i].sid < sc->rsv[i].count) {
			if (bootverbose)
				device_printf(dev, "%s: SID %#x is reserved "
				    "(IORT RMR), identity-mapped\n",
				    device_get_nameunit(child), sid);
			return (ENOENT);
		}
	}

	return (0);
}

#ifdef FDT
static int
smmu_ofw_md_data(device_t dev, struct iommu_ctx *ioctx, pcell_t *cells,
    int ncells)
{
	struct smmu_ctx *ctx;

	ctx = (struct smmu_ctx *)ioctx;

	if (ncells != 1)
		return (-1);

	ctx->sid = cells[0];

	return (0);
}
#endif

static device_method_t smmu_methods[] = {
	/* Device interface */
	DEVMETHOD(device_detach,	smmu_detach),

	/* SMMU interface */
	DEVMETHOD(iommu_find,		smmu_find),
	DEVMETHOD(iommu_map,		smmu_map),
	DEVMETHOD(iommu_unmap,		smmu_unmap),
	DEVMETHOD(iommu_unmap_sync,	smmu_unmap_sync),
	DEVMETHOD(iommu_domain_alloc,	smmu_domain_alloc),
	DEVMETHOD(iommu_domain_free,	smmu_domain_free),
	DEVMETHOD(iommu_ctx_alloc,	smmu_ctx_alloc),
	DEVMETHOD(iommu_ctx_init,	smmu_ctx_init),
	DEVMETHOD(iommu_ctx_free,	smmu_ctx_free),
	DEVMETHOD(iommu_ctx_lookup,	smmu_ctx_lookup),
#ifdef FDT
	DEVMETHOD(iommu_ofw_md_data,	smmu_ofw_md_data),
#endif

	/* Bus interface */
	DEVMETHOD(bus_read_ivar,	smmu_read_ivar),

	/* End */
	DEVMETHOD_END
};

DEFINE_CLASS_0(smmu, smmu_driver, smmu_methods, sizeof(struct smmu_softc));
