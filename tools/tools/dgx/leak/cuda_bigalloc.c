/*
 * Copyright (c) 2026 SkunkWerks, GmbH
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * cuda_bigalloc GIB [free|nofree|touch] - one cuMemAlloc of GIB gibibytes through libcuda.so.1.
 * free (default): cuMemFree before exit; nofree: exit with it allocated; touch: memset it on the GPU first.
 * Prints every result. Linux aarch64, run under the Linuxulator. Used to find the driver memory leak of 2026-11-25.
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
	double gib = argc > 1 ? atof(argv[1]) : 1.0;
	const char *mode = argc > 2 ? argv[2] : "free";
	size_t sz = (size_t)(gib * 1024.0 * 1024.0 * 1024.0);
	void *h = dlopen("libcuda.so.1", RTLD_NOW);
	if (h == NULL) { printf("dlopen libcuda.so.1: %s\n", dlerror()); return 1; }
	int (*cuInit)(unsigned) = dlsym(h, "cuInit");
	int (*cuDeviceGet)(int *, int) = dlsym(h, "cuDeviceGet");
	int (*cuCtxCreate)(void **, unsigned, int) = dlsym(h, "cuCtxCreate_v2");
	int (*cuMemAlloc)(unsigned long long *, size_t) = dlsym(h, "cuMemAlloc_v2");
	int (*cuMemFree)(unsigned long long) = dlsym(h, "cuMemFree_v2");
	int (*cuMemsetD8)(unsigned long long, unsigned char, size_t) = dlsym(h, "cuMemsetD8_v2");
	int (*cuMemGetInfo)(size_t *, size_t *) = dlsym(h, "cuMemGetInfo_v2");
	int (*cuCtxSynchronize)(void) = dlsym(h, "cuCtxSynchronize");
	int dev = 0, rc; void *ctx = NULL; unsigned long long d = 0; size_t fr = 0, tot = 0;
	rc = cuInit(0); printf("cuInit rc=%d\n", rc); if (rc) return 1;
	rc = cuDeviceGet(&dev, 0); printf("cuDeviceGet rc=%d\n", rc); if (rc) return 1;
	rc = cuCtxCreate(&ctx, 0, dev); printf("cuCtxCreate rc=%d\n", rc); if (rc) return 1;
	rc = cuMemGetInfo(&fr, &tot); printf("cuMemGetInfo rc=%d free=%zu MiB total=%zu MiB\n", rc, fr >> 20, tot >> 20);
	rc = cuMemAlloc(&d, sz); printf("cuMemAlloc(%.2f GiB) rc=%d ptr=0x%llx\n", gib, rc, d);
	if (rc == 0 && strcmp(mode, "touch") == 0) {
		rc = cuMemsetD8(d, 0x5a, sz); printf("cuMemsetD8 rc=%d\n", rc);
		rc = cuCtxSynchronize(); printf("cuCtxSynchronize rc=%d\n", rc);
	}
	if (d != 0 && strcmp(mode, "nofree") != 0) { rc = cuMemFree(d); printf("cuMemFree rc=%d\n", rc); }
	else if (d != 0) printf("exiting without cuMemFree\n");
	fflush(stdout);
	return 0;
}
