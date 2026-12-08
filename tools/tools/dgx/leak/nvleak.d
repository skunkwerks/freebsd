#!/usr/sbin/dtrace -s
/*
 * nvleak.d - account for the nvidia driver's page allocations (64-bit allocation size leak, found 2026-11-25).
 * Run as root while a CUDA or Vulkan program runs; Ctrl-C (or the runner's kill) prints the totals.
 * nv_alloc_pages(nv, count, page_size, contiguous, cache, zeroed, unencrypted, node, pte_array, private)
 * nv_free_pages(nv, count, contiguous, cache, private)
 * Net pages after every GPU client has exited must be 0.
 */
#pragma D option quiet
#pragma D option dynvarsize=64m

fbt:nvidia:nv_alloc_pages:entry
{
	self->cnt = (uint64_t)arg1; self->ps = (uint64_t)arg2; self->contig = (int)arg3; self->in = 1;
	self->priv = (uintptr_t)arg9;
}
fbt:nvidia:nv_alloc_pages:return
/self->in && arg1 == 0/
{
	@calls["alloc ok", self->contig, self->ps] = count();
	@pages["alloc ok", self->contig, self->ps] = sum(self->cnt);
	this->p = *(uintptr_t *)self->priv;
	live[this->p] = self->cnt;
	@net = sum(self->cnt);
	@big["largest ok alloc (pages)"] = max(self->cnt);
}
fbt:nvidia:nv_alloc_pages:return
/self->in && arg1 != 0/
{
	@calls["alloc FAILED", self->contig, self->ps] = count();
	@pages["alloc FAILED", self->contig, self->ps] = sum(self->cnt);
	printf("%Y nv_alloc_pages FAILED status 0x%x: %d pages, page_size %d, contig %d, pid %d %s\n",
	    walltimestamp, (int)arg1, self->cnt, self->ps, self->contig, pid, execname);
	stack(12);
}
fbt:nvidia:nv_alloc_pages:return
/self->in/
{
	self->in = 0; self->cnt = 0; self->ps = 0; self->contig = 0; self->priv = 0;
}
fbt:nvidia:nv_free_pages:entry
{
	@calls["free", (int)arg2, 0] = count();
	@pages["free", (int)arg2, 0] = sum((uint64_t)arg1);
	@net = sum(-(int64_t)arg1);
	this->known = live[(uintptr_t)arg4];
	@mismatch[this->known == 0 ? "free of an allocation not seen" :
	    (this->known == (uint64_t)arg1 ? "free count equals alloc count" : "free count DIFFERS from alloc count")] = count();
	live[(uintptr_t)arg4] = 0;
}
/* the inner allocators, to see a failure below nv_alloc_pages */
fbt:nvidia:nv_alias_pages:entry { @calls["alias", 1, 0] = count(); }

tick-10s
{
	printf("%Y  net pages: ", walltimestamp); printa("%@d\n", @net);
}
END
{
	printf("\n== calls (what, contiguous, page_size)\n"); printa("%-14s %d %8d  %@d calls\n", @calls);
	printf("== pages  (what, contiguous, page_size)\n"); printa("%-14s %d %8d  %@d pages\n", @pages);
	printf("== frees against allocations seen\n"); printa("%-40s %@d\n", @mismatch);
	printa("%s %@d\n", @big);
	printf("== net pages still allocated (alloc ok - free): "); printa("%@d\n", @net);
}
