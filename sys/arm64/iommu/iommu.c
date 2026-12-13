/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2020 Ruslan Bukin <br@bsdpad.com>
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory (Department of Computer Science and
 * Technology) under DARPA contract HR0011-18-C-0016 ("ECATS"), as part of the
 * DARPA SSITH research programme.
 *
 * Portions of this work was supported by Innovate UK project 105694,
 * "Digital Security by Design (DSbD) Technology Platform Prototype".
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

#include "opt_platform.h"

#include <sys/param.h>
#include <sys/bus.h>
#include <sys/callout.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/memdesc.h>
#include <sys/tree.h>
#include <sys/taskqueue.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <vm/vm.h>

#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>
#include <machine/bus.h>
#include <dev/iommu/busdma_iommu.h>
#include <machine/vmparam.h>

#ifdef FDT
#include <dev/fdt/fdt_common.h>
#include <dev/ofw/ofw_bus.h>
#include <dev/ofw/ofw_bus_subr.h>
#endif

#include "iommu.h"
#include "iommu_if.h"

static MALLOC_DEFINE(M_IOMMU, "IOMMU", "IOMMU framework");

#define	IOMMU_LIST_LOCK()		sx_xlock(&iommu_sx)
#define	IOMMU_LIST_UNLOCK()		sx_xunlock(&iommu_sx)
#define	IOMMU_LIST_ASSERT_LOCKED()	sx_assert(&iommu_sx, SA_XLOCKED)

#define dprintf(fmt, ...)

static struct sx iommu_sx;

struct iommu_entry {
	struct iommu_unit *iommu;
	LIST_ENTRY(iommu_entry) next;
};
static LIST_HEAD(, iommu_entry) iommu_list = LIST_HEAD_INITIALIZER(iommu_list);

/*
 * Lazy unmap.  A busdma unload clears the PTEs at once but does not wait for
 * the SMMU: its entries go on a per-domain list, and one sync completes a
 * batch of them before their IOVA ranges are freed.  An IOVA range is never
 * reused before that, but until then the device can still reach the old
 * pages through a cached translation.  The batch is completed when it holds
 * lazy_max entries or lazy_ms after its first entry, whichever comes first.
 */
static int iommu_lazy_unmap = 1;
SYSCTL_INT(_hw_iommu, OID_AUTO, lazy_unmap, CTLFLAG_RWTUN,
    &iommu_lazy_unmap, 0,
    "Batch the waits of busdma unloads: one sync per batch");
static u_int iommu_lazy_max = 256;
SYSCTL_UINT(_hw_iommu, OID_AUTO, lazy_max, CTLFLAG_RWTUN,
    &iommu_lazy_max, 0, "Entries that complete a lazy unmap batch");
static u_int iommu_lazy_ms = 10;
SYSCTL_UINT(_hw_iommu, OID_AUTO, lazy_ms, CTLFLAG_RWTUN,
    &iommu_lazy_ms, 0, "Longest wait of a lazy unmap batch, in ms");
static u_long iommu_lazy_flush_full, iommu_lazy_flush_timer;
static u_long iommu_lazy_flush_entries;
SYSCTL_ULONG(_hw_iommu, OID_AUTO, lazy_flush_full, CTLFLAG_RD,
    &iommu_lazy_flush_full, 0, "Lazy unmap batches completed when full");
SYSCTL_ULONG(_hw_iommu, OID_AUTO, lazy_flush_timer, CTLFLAG_RD,
    &iommu_lazy_flush_timer, 0, "Lazy unmap batches completed by the timer");
SYSCTL_ULONG(_hw_iommu, OID_AUTO, lazy_flush_entries, CTLFLAG_RD,
    &iommu_lazy_flush_entries, 0, "Entries completed by lazy unmap batches");

/* The mapped part of an entry: a chain entry is mapped up to map_end. */
static iommu_gaddr_t
iommu_entry_mapped_size(struct iommu_map_entry *entry)
{

	if ((entry->flags & IOMMU_MAP_ENTRY_CHAIN) != 0)
		return (entry->map_end - entry->start);
	return (entry->end - entry->start);
}

static int
iommu_domain_unmap_buf(struct iommu_domain *iodom,
    struct iommu_map_entry *entry, int flags)
{
	struct iommu_unit *iommu;
	iommu_gaddr_t size;
	int error;

	iommu = iodom->iommu;
	size = iommu_entry_mapped_size(entry);
	if (size == 0)
		return (0);
	error = IOMMU_UNMAP(iommu->dev, iodom, entry->start, size, 0);
	return (error);
}

static int
iommu_domain_map_buf(struct iommu_domain *iodom, struct iommu_map_entry *entry,
    vm_page_t *ma, uint64_t eflags, int flags)
{
	struct iommu_unit *iommu;
	vm_prot_t prot;
	vm_offset_t va;
	int error;

	dprintf("%s: base %lx, size %lx\n", __func__, base, size);

	prot = 0;
	if (eflags & IOMMU_MAP_ENTRY_READ)
		prot |= VM_PROT_READ;
	if (eflags & IOMMU_MAP_ENTRY_WRITE)
		prot |= VM_PROT_WRITE;

	va = entry->start;
	iommu = iodom->iommu;
	error = IOMMU_MAP(iommu->dev, iodom, va, ma, entry->end -
	    entry->start, prot);
	return (error);
}

static int
iommu_domain_map_range(struct iommu_domain *iodom, iommu_gaddr_t base,
    iommu_gaddr_t size, vm_page_t *ma, uint64_t eflags, int flags)
{
	vm_prot_t prot;

	prot = 0;
	if (eflags & IOMMU_MAP_ENTRY_READ)
		prot |= VM_PROT_READ;
	if (eflags & IOMMU_MAP_ENTRY_WRITE)
		prot |= VM_PROT_WRITE;

	return (IOMMU_MAP(iodom->iommu->dev, iodom, base, ma, size, prot));
}

static const struct iommu_domain_map_ops domain_map_ops = {
	.map = iommu_domain_map_buf,
	.unmap = iommu_domain_unmap_buf,
	.map_range = iommu_domain_map_range,
};

static struct iommu_domain *
iommu_domain_alloc(struct iommu_unit *iommu)
{
	struct iommu_domain *iodom;

	iodom = IOMMU_DOMAIN_ALLOC(iommu->dev, iommu);
	if (iodom == NULL)
		return (NULL);

	KASSERT(iodom->end != 0, ("domain end is not set"));

	iommu_domain_init(iommu, iodom, &domain_map_ops);
	iodom->iommu = iommu;
	TAILQ_INIT(&iodom->lazy_entries);
	iodom->lazy_cnt = 0;
	callout_init_mtx(&iodom->lazy_callout, &iodom->lock,
	    CALLOUT_RETURNUNLOCKED);
	iommu_gas_init_domain(iodom);

	return (iodom);
}

static void iommu_domain_lazy_flush_locked(struct iommu_domain *iodom);

static int
iommu_domain_free(struct iommu_domain *iodom)
{
	struct iommu_unit *iommu;

	iommu = iodom->iommu;

	/* Complete the unloads still waiting before the ranges go away. */
	callout_drain(&iodom->lazy_callout);
	IOMMU_DOMAIN_LOCK(iodom);
	iommu_domain_lazy_flush_locked(iodom);

	IOMMU_LOCK(iommu);

	if ((iodom->flags & IOMMU_DOMAIN_GAS_INITED) != 0) {
		IOMMU_DOMAIN_LOCK(iodom);
		iommu_gas_fini_domain(iodom);
		IOMMU_DOMAIN_UNLOCK(iodom);
	}

	iommu_domain_fini(iodom);

	IOMMU_DOMAIN_FREE(iommu->dev, iodom);
	IOMMU_UNLOCK(iommu);

	return (0);
}

static void
iommu_tag_init(struct iommu_domain *iodom, struct bus_dma_tag_iommu *t)
{
	bus_addr_t maxaddr;

	maxaddr = MIN(iodom->end, BUS_SPACE_MAXADDR);

	t->common.impl = &bus_dma_iommu_impl;
	t->common.alignment = 1;
	t->common.boundary = 0;
	t->common.lowaddr = maxaddr;
	t->common.highaddr = maxaddr;
	t->common.maxsize = maxaddr;
	t->common.nsegments = BUS_SPACE_UNRESTRICTED;
	t->common.maxsegsz = maxaddr;
}

static struct iommu_ctx *
iommu_ctx_alloc(device_t requester, struct iommu_domain *iodom, bool disabled)
{
	struct iommu_unit *iommu;
	struct iommu_ctx *ioctx;

	iommu = iodom->iommu;

	ioctx = IOMMU_CTX_ALLOC(iommu->dev, iodom, requester, disabled);
	if (ioctx == NULL)
		return (NULL);

	ioctx->domain = iodom;
	ioctx->refs = 1;

	return (ioctx);
}

static int
iommu_ctx_init(device_t requester, struct iommu_ctx *ioctx)
{
	struct bus_dma_tag_iommu *tag;
	struct iommu_domain *iodom;
	struct iommu_unit *iommu;
	int error;

	iodom = ioctx->domain;
	iommu = iodom->iommu;

	error = IOMMU_CTX_INIT(iommu->dev, ioctx);
	if (error)
		return (error);

	tag = ioctx->tag = malloc(sizeof(struct bus_dma_tag_iommu),
	    M_IOMMU, M_WAITOK | M_ZERO);
	tag->owner = requester;
	tag->ctx = ioctx;
	tag->ctx->domain = iodom;

	iommu_tag_init(iodom, tag);

	return (error);
}

static struct iommu_unit *
iommu_lookup(device_t dev)
{
	struct iommu_entry *entry;
	struct iommu_unit *iommu;

	IOMMU_LIST_LOCK();
	LIST_FOREACH(entry, &iommu_list, next) {
		iommu = entry->iommu;
		if (iommu->dev == dev) {
			IOMMU_LIST_UNLOCK();
			return (iommu);
		}
	}
	IOMMU_LIST_UNLOCK();

	return (NULL);
}

#ifdef FDT
struct iommu_ctx *
iommu_get_ctx_ofw(device_t dev, int channel)
{
	struct iommu_domain *iodom;
	struct iommu_unit *iommu;
	struct iommu_ctx *ioctx;
	phandle_t node, parent;
	device_t iommu_dev;
	pcell_t *cells;
	int niommus;
	int ncells;
	int error;

	node = ofw_bus_get_node(dev);
	if (node <= 0) {
		device_printf(dev,
		    "%s called on not ofw based device.\n", __func__);
		return (NULL);
	}

	error = ofw_bus_parse_xref_list_get_length(node,
	    "iommus", "#iommu-cells", &niommus);
	if (error) {
		device_printf(dev, "%s can't get iommu list.\n", __func__);
		return (NULL);
	}

	if (niommus == 0) {
		device_printf(dev, "%s iommu list is empty.\n", __func__);
		return (NULL);
	}

	error = ofw_bus_parse_xref_list_alloc(node, "iommus", "#iommu-cells",
	    channel, &parent, &ncells, &cells);
	if (error != 0) {
		device_printf(dev, "%s can't get iommu device xref.\n",
		    __func__);
		return (NULL);
	}

	iommu_dev = OF_device_from_xref(parent);
	if (iommu_dev == NULL) {
		device_printf(dev, "%s can't get iommu device.\n", __func__);
		return (NULL);
	}

	iommu = iommu_lookup(iommu_dev);
	if (iommu == NULL) {
		device_printf(dev, "%s can't lookup iommu.\n", __func__);
		return (NULL);
	}

	/*
	 * In our current configuration we have a domain per each ctx,
	 * so allocate a domain first.
	 */
	iodom = iommu_domain_alloc(iommu);
	if (iodom == NULL) {
		device_printf(dev, "%s can't allocate domain.\n", __func__);
		return (NULL);
	}

	ioctx = iommu_ctx_alloc(dev, iodom, false);
	if (ioctx == NULL) {
		iommu_domain_free(iodom);
		return (NULL);
	}

	ioctx->domain = iodom;

	error = IOMMU_OFW_MD_DATA(iommu->dev, ioctx, cells, ncells);
	if (error) {
		device_printf(dev, "%s can't set MD data\n", __func__);
		return (NULL);
	}

	error = iommu_ctx_init(dev, ioctx);
	if (error) {
		IOMMU_CTX_FREE(iommu->dev, ioctx);
		iommu_domain_free(iodom);
		return (NULL);
	}

	return (ioctx);
}
#endif

struct iommu_ctx *
iommu_get_ctx(struct iommu_unit *iommu, device_t requester,
    uint16_t rid, bool disabled, bool rmrr)
{
	struct iommu_domain *iodom;
	struct iommu_ctx *ioctx;
	int error;

	IOMMU_LOCK(iommu);
	ioctx = IOMMU_CTX_LOOKUP(iommu->dev, requester);
	if (ioctx) {
		/*
		 * Each lookup takes a reference, as on x86:
		 * iommu_instantiate_ctx() drops the extra ones for a
		 * disabled (bypass) context with iommu_free_ctx_locked().
		 */
		ioctx->refs++;
		IOMMU_UNLOCK(iommu);
		return (ioctx);
	}
	IOMMU_UNLOCK(iommu);

	/*
	 * In our current configuration we have a domain per each ctx.
	 * So allocate a domain first.
	 */
	iodom = iommu_domain_alloc(iommu);
	if (iodom == NULL)
		return (NULL);

	ioctx = iommu_ctx_alloc(requester, iodom, disabled);
	if (ioctx == NULL) {
		iommu_domain_free(iodom);
		return (NULL);
	}

	error = iommu_ctx_init(requester, ioctx);
	if (error) {
		IOMMU_CTX_FREE(iommu->dev, ioctx);
		iommu_domain_free(iodom);
		return (NULL);
	}

	return (ioctx);
}

void
iommu_free_ctx_locked(struct iommu_unit *iommu, struct iommu_ctx *ioctx)
{
	struct bus_dma_tag_iommu *tag;
	int error;

	IOMMU_ASSERT_LOCKED(iommu);
	KASSERT(ioctx->refs >= 1, ("iommu ctx %p refs %u", ioctx, ioctx->refs));

	/*
	 * Only the last reference tears the context down.  Without this
	 * a second bus_get_dma_tag() for a device in bounce mode freed its
	 * context, cleared its bypass STE and left the caller with a
	 * dangling pointer.
	 */
	if (ioctx->refs > 1) {
		ioctx->refs--;
		IOMMU_UNLOCK(iommu);
		return;
	}

	tag = ioctx->tag;

	IOMMU_CTX_FREE(iommu->dev, ioctx);
	IOMMU_UNLOCK(iommu);

	free(tag, M_IOMMU);

	/* Since we have a domain per each ctx, remove the domain too. */
	error = iommu_domain_free(ioctx->domain);
	if (error)
		device_printf(iommu->dev, "Could not free a domain\n");
}

static void
iommu_domain_free_entry(struct iommu_map_entry *entry, bool free)
{
	iommu_gas_free_space(entry);

	if (free)
		iommu_gas_free_entry(entry);
	else
		entry->flags = 0;
}

/*
 * Complete a lazy batch: wait for the unmaps of every entry on the list, then free their IOVA ranges.  Called with the
 * domain lock held, returns with it released.
 */
static void
iommu_domain_lazy_flush_locked(struct iommu_domain *iodom)
{
	struct iommu_map_entries_tailq entries;
	struct iommu_map_entry *entry, *entry1;
	u_int n;

	IOMMU_DOMAIN_ASSERT_LOCKED(iodom);
	TAILQ_INIT(&entries);
	TAILQ_SWAP(&iodom->lazy_entries, &entries, iommu_map_entry,
	    dmamap_link);
	n = iodom->lazy_cnt;
	iodom->lazy_cnt = 0;
	IOMMU_DOMAIN_UNLOCK(iodom);
	if (TAILQ_EMPTY(&entries))
		return;

	/*
	 * Every entry was unmapped, and its invalidation queued, before it
	 * went on the list, so this sync is behind all of them in the
	 * command queue.
	 */
	IOMMU_UNMAP_SYNC(iodom->iommu->dev, iodom);
	atomic_add_long(&iommu_lazy_flush_entries, n);
	TAILQ_FOREACH_SAFE(entry, &entries, dmamap_link, entry1) {
		TAILQ_REMOVE(&entries, entry, dmamap_link);
		iommu_domain_free_entry(entry, true);
	}
}

static void
iommu_domain_lazy_timeout(void *arg)
{
	struct iommu_domain *iodom;

	iodom = arg;
	if (iodom->lazy_cnt != 0)
		atomic_add_long(&iommu_lazy_flush_timer, 1);
	iommu_domain_lazy_flush_locked(iodom);
}

void
iommu_domain_unload(struct iommu_domain *iodom,
    struct iommu_map_entries_tailq *entries, bool cansleep)
{
	struct iommu_map_entry *entry, *entry1;
	struct iommu_unit *iommu;
	iommu_gaddr_t size;
	int error __diagused;
	u_int n;

	/*
	 * Clear and invalidate every entry first and wait for the
	 * invalidations once, then free the address ranges.  A load of an
	 * mbuf chain is one entry per page, and a wait per entry (about 2 us
	 * each on GB10) held a 200G NIC's completion thread to ~6 Gbit/s.
	 * With lazy unmap the wait is shared by a batch of unloads.
	 */
	iommu = iodom->iommu;
	n = 0;
	TAILQ_FOREACH(entry, entries, dmamap_link) {
		KASSERT((entry->flags & IOMMU_MAP_ENTRY_MAP) != 0,
		    ("not mapped entry %p %p", iodom, entry));
		n++;
		size = iommu_entry_mapped_size(entry);
		if (size == 0)
			continue;
		error = IOMMU_UNMAP(iommu->dev, iodom, entry->start, size,
		    IOMMU_UNMAP_NOSYNC);
		KASSERT(error == 0, ("unmap %p error %d", iodom, error));
	}
	if (n == 0)
		return;

	if (atomic_load_int(&iommu_lazy_unmap) != 0) {
		IOMMU_DOMAIN_LOCK(iodom);
		TAILQ_CONCAT(&iodom->lazy_entries, entries, dmamap_link);
		iodom->lazy_cnt += n;
		if (iodom->lazy_cnt >= iommu_lazy_max) {
			atomic_add_long(&iommu_lazy_flush_full, 1);
			iommu_domain_lazy_flush_locked(iodom);
			return;
		}
		if (!callout_pending(&iodom->lazy_callout))
			callout_reset_sbt(&iodom->lazy_callout,
			    SBT_1MS * MAX(iommu_lazy_ms, 1), 0,
			    iommu_domain_lazy_timeout, iodom, 0);
		IOMMU_DOMAIN_UNLOCK(iodom);
		return;
	}

	IOMMU_UNMAP_SYNC(iommu->dev, iodom);
	TAILQ_FOREACH_SAFE(entry, entries, dmamap_link, entry1) {
		TAILQ_REMOVE(entries, entry, dmamap_link);
		iommu_domain_free_entry(entry, true);
	}
}

int
iommu_register(struct iommu_unit *iommu)
{
	struct iommu_entry *entry;

	mtx_init(&iommu->lock, "IOMMU", NULL, MTX_DEF);

	entry = malloc(sizeof(struct iommu_entry), M_IOMMU, M_WAITOK | M_ZERO);
	entry->iommu = iommu;

	IOMMU_LIST_LOCK();
	LIST_INSERT_HEAD(&iommu_list, entry, next);
	IOMMU_LIST_UNLOCK();

	sysctl_ctx_init(&iommu->sysctl_ctx);
	iommu_init_busdma(iommu);

	return (0);
}

int
iommu_unregister(struct iommu_unit *iommu)
{
	struct iommu_entry *entry, *tmp;

	IOMMU_LIST_LOCK();
	LIST_FOREACH_SAFE(entry, &iommu_list, next, tmp) {
		if (entry->iommu == iommu) {
			LIST_REMOVE(entry, next);
			free(entry, M_IOMMU);
		}
	}
	IOMMU_LIST_UNLOCK();

	iommu_fini_busdma(iommu);
	sysctl_ctx_free(&iommu->sysctl_ctx);

	mtx_destroy(&iommu->lock);

	return (0);
}

struct iommu_unit *
iommu_find(device_t dev, bool verbose)
{
	struct iommu_entry *entry;
	struct iommu_unit *iommu;
	int error;

	IOMMU_LIST_LOCK();
	LIST_FOREACH(entry, &iommu_list, next) {
		iommu = entry->iommu;
		error = IOMMU_FIND(iommu->dev, dev);
		if (error == 0) {
			IOMMU_LIST_UNLOCK();
			return (entry->iommu);
		}
	}
	IOMMU_LIST_UNLOCK();

	return (NULL);
}

void
iommu_unit_pre_instantiate_ctx(struct iommu_unit *unit)
{
}

void
iommu_domain_unload_entry(struct iommu_map_entry *entry, bool free,
    bool cansleep __unused)
{

	dprintf("%s\n", __func__);

	iommu_domain_free_entry(entry, free);
}

static void
iommu_init(void)
{

	sx_init(&iommu_sx, "IOMMU list");
}

SYSINIT(iommu, SI_SUB_DRIVERS, SI_ORDER_FIRST, iommu_init, NULL);
