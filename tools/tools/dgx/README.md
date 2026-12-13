# NVIDIA GB10 GPU on FreeBSD arm64

For the NVIDIA DGX Spark and the ASUS Ascent GX10 (GB10 SoC, GPU `10de:2e12`). This branch
(`feature/dgx-spark`) carries the kernel side: SMMUv3/IOMMU, ConnectX-7, the ULE big-core
scheduling and page reclaim work, `sbsa_wdt`. The ports tree's `feature/dgx-spark` branch
builds the rest: the GPU driver, `nvidia-uvm.ko`, and vLLM in a Linuxulator root.

What runs today: vLLM serving `nvidia/Qwen3.8-Flash-Next-FP4-Local` on one Spark, or split over
two with tensor parallel 2. On one Spark it is about as fast as Ubuntu on the same hardware.

## Building it

The full guide, from source to a running server, on one Spark or two:
<https://docs.skunkwerks.at/s/l7e6ZgjqR5>

The short version:

1. Build world and the `GENERIC-IOMMU-NODEBUG` kernel from this branch. Install them into a new
   boot environment, add the loader tunables from the guide, and boot it.
2. Build `misc/dgx-spark-suite` from the ports branch, in poudriere or with `make install`. It
   pulls `x11/nvidia-kmod-gb10`, `x11/nvidia-kmod-gb10-uvm`, `misc/vllm-gb10` and
   `net-mgmt/dgx-spark-prometheus`.
3. Fetch the model with `linux/dgx-fetch-model.sh`, then `service vllm_gb10 onestart`.

The kernel modules must match the kernel's `__FreeBSD_version`. The ports pin a commit of this
branch (`DGXSRC_COMMIT` in `x11/nvidia-kmod-gb10`): build from that commit, or from a later one
with no changes under `sys/` since.

## What is here

| Path | What it is |
|---|---|
| `linux/vllmroot.sh` | runs a command in the vLLM Linux root as a Linuxulator chroot, with NVIDIA's Linux `libcuda`, the CUDA shim and `uring_emu.so`. `misc/vllm-gb10` installs it, and the `vllm_gb10` rc script uses it |
| `linux/vllm-qwen38.sh`, `linux/vllm-qwen38.env` | `vllm serve` with the model card's settings for Qwen3.8 |
| `linux/uring_emu.c`, `linux/uring_emu_test.c` | a userspace stand-in for io_uring, which the Linuxulator lacks. The checkpoint loader reads through liburing |
| `linux/dgx-fetch-model.sh` | downloads a Hugging Face checkpoint with `curl`: resumable, sha256-checked, a revision can be pinned |
| `linux/fetch-vllm-image.sh` | pulls the vLLM container image without docker and unpacks it. The port has its own copy of this logic. This one is for working outside the ports tree |
| `linux/mkroot.sh`, `linux/nvvk.sh` | the private Linux roots for NVIDIA's Vulkan driver, used for llama.cpp over Vulkan in the early days |
| `kmsprobe/` | a minimal KMS test without libdrm: lists connectors and modes, draws colour bars |
| `leak/` | what found the driver's memory leak (fixed): DTrace accounting of the driver's page allocations, and a large `cuMemAlloc` test |
| `../../../Makefile.dgx` | the hand-driven workflow from before the ports existed (November 2026). Its `load` order still names `gb10smmu`, which the in-kernel SMMU driver has replaced. Not maintained. Use the ports and the guide instead |

## Rules that save a reboot

- Never unload the GPU modules, `nvidia-drm` least of all. A new driver build means a new boot
  environment and a reboot.
- Do not put the GPU modules in `kld_list`. The `vllm_gb10` rc script loads them in order, enables
  the GPU's SMMUs first and boots the GPU firmware.
- Never stop `watchdogd` or unload `sbsa_wdt` while the GPU is loaded. Never read `/dev/mem`.
- Install into a new boot environment and boot it once with `bectl activate -t`. A crash returns
  to the previous one.

Questions: `#freebsd-ai` on EFnet.
