#!/bin/sh
# nvvk.sh <program in the llama.cpp dir | vulkaninfo | absolute path> [args]
# Run a Linux arm64 program against NVIDIA's Linux Vulkan ICD through the
# Linuxulator, using the private roots built by mkroot.sh.
# W = the driver repo's work directory (Makefile.dgx passes it).
W=${W:-$HOME/src/nvidia-gb10-freebsd/work}
R=$W/linuxroot
L=$W/llm/llama-vulkan-arm64/llama-${LLAMA:-b12531}
export VK_DRIVER_FILES=$R/nv/nvidia_icd.json __EGL_VENDOR_LIBRARY_FILENAMES=$R/nv/10_nvidia.json
p=$1; shift
case $p in vulkaninfo) p=$R/noble/usr/bin/vulkaninfo;; /*) ;; *) p=$L/$p;; esac
cd "$L" && exec "$R/noble/lib/ld-linux-aarch64.so.1" \
    --library-path "$L:$R/noble/lib/aarch64-linux-gnu:$R/nv" "$p" "$@"
