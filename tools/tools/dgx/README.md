# NVIDIA GB10 GPU on FreeBSD arm64: short guide

For the DGX Spark and the ASUS Ascent GX10 (GPU `10de:2e12`, GB20B). Everything is driven
by `Makefile.dgx` at the top of this branch (`feature/dgx-spark`):

    cd /usr/src && make -f Makefile.dgx          # fetch and build everything
    cd /usr/src && make -f Makefile.dgx help

The default target needs no root and installs nothing. All work files go to
`tools/tools/dgx/work/` (ignored by git).

State on 2026-11-25: the GPU boots, sets a display mode and runs llama.cpp through Vulkan
(Llama-3.2-3B Q4_K_M: about 85 tokens/s) and through CUDA with the separate `uvm-bsd`
`nvidia-uvm.ko` loaded by hand (Qwen3.8-Flash-Next UD-IQ4_XS, 87 GiB: about 32 tokens/s).

## What comes from where

| Part | Where | Note |
|---|---|---|
| Kernel changes | this branch | the LinuxKPI arm64 write-combining commit is required |
| Driver | port `x11/nvidia-kmod-gb10` in `/usr/ports` | fetches NVIDIA's FreeBSD package 580.178.04, open-gpu-kernel-modules, drm-kmod and the driver repository; carries the GB10 patches and `gb10smmu` (enables the GPU's SMMU; without it the GPU firmware does not boot). `PORTSDIR=` or `KMODPORT=` to point elsewhere. |
| Driver repository | `cloudbsdorg/nvidia-gb10-freebsd` | not public yet: `make -C /usr/ports/x11/nvidia-kmod-gb10 gb10-distfile` makes the distfile from a local checkout (`GB10_REPO=`) |
| Linux userland | fetched by `userland` | NVIDIA Linux arm64 installer (unpacked, never run), Ubuntu 24.04 arm64 debs, llama.cpp `b12531`, a 2 GiB test model; all checksum-pinned |
| `kmsprobe`, Linux root and launcher scripts | `tools/tools/dgx/` | |
| Packages | `git`, `gmake`, `doas` | stock packages |

The driver's build refuses kernel sources that do not match the running kernel's version, so
build on a machine that runs this branch.

## Steps

    make -f Makefile.dgx                      # kernel, driver (port), kmsprobe, userland
    make -f Makefile.dgx be BE=dgx-1 KERNEL=yes   # new boot environment at /mnt; omit
                                              # KERNEL=yes if the base BE has this kernel
    make -f Makefile.dgx arm BE=dgx-1         # one-shot activation
    doas shutdown -r now

After the boot (check `make -f Makefile.dgx status`: root must be `dgx-1`):

    make -f Makefile.dgx load                 # modules in order + first device open
    make -f Makefile.dgx check                # nvrm-info, KMS buffer, nvidia-smi, vulkaninfo
    make -f Makefile.dgx bench                # llama-bench on the GPU
    make -f Makefile.dgx serve                # llama-server on 127.0.0.1:8080
    make -f Makefile.dgx bars                 # colour bars, needs a monitor

A crash, or any later reboot, returns to the previous boot environment. To keep a working
one: `doas bectl activate <name>`.

## Rules

- Modules are never loaded at boot. `load` does it by hand, and writes `sysctl -a` and
  `dmesg -a` to `~/ai/spark/{sysctls,dmesg}.txt` after every module (`NOTES=` to move).
- `gb10smmu` goes first and is never unloaded. Never unload `nvidia-drm`. A new driver
  build means a new boot environment and a reboot.
- Never install into the running boot environment; `be` only writes to `/mnt`.
- Never read `/dev/mem` on this machine. Never stop `watchdogd` or unload `sbsa_wdt`.
- A panic dumps to `/dev/gpt/swap0`; read it with
  `doas head -c 16m /var/crash/vmcore.N | strings -n 4 | less`.

## What was run, and what was not

Run on the live system (2026-11-24): the default target from an empty work directory (the
Linux installer, the debs and the llama.cpp archive were copied in from an earlier download
rather than fetched again), `check`, `status`, and `load` with everything already loaded.
Only dry-run (`make -n`): `be`, `arm`. `bench`, `serve` and `bars` were run by hand with
the same commands, not through the Makefile.

The modules the port builds were booted on 2026-11-25 (driver repository `1c32b5c`): `load`
and `check` pass, and CUDA allocations of 8, 61.5 and 110 GiB are freed completely.

`leak/` holds what found the driver's memory leak (allocations of 4 GiB or more were never
freed; fixed in the driver repository): `nvleak.d` (DTrace accounting of the driver's page
allocations), `leaktrace.sh` (runs a command under it and records `vmstat -m` around it) and
`cuda_bigalloc.c` (one large `cuMemAlloc`; a Linux arm64 program, built by hand against the
Ubuntu root and not by the Makefile).

Known gaps: a base boot environment without `nvrm-info` gets it copied in by `be`, which is
untested; the WITNESS lock order reversal per Linux process is still reported; the model
name shows as `<Unknown>` on the FreeBSD side.

History, measurements and reasons: `~/ai/spark/PLAN.md` and `~/ai/spark/CHECKPOINT-20261124.md`.
