#!/bin/sh
# vllmroot.sh CMD [ARGS] - run CMD inside the unpacked vLLM container (~/src/vllm-root/root, from
# fetch-vllm-image.sh) as a Linuxulator chroot, with NVIDIA's Linux libcuda of the driver's version (what
# nvidia-container-toolkit would inject on Linux), the driver repo's CUDA shim and, where the root
# has liburing, uring_emu.so preloaded.  CMD runs as root in the chroot (vLLM's libzmq needs
# sched_setscheduler, which the Linuxulator refuses to other users); VLLM_CHROOT_USER=name runs it
# as that user instead.
# Needs the GPU stack and nvidia-uvm loaded, and doas.  Mounts made under the root stay until
# reboot:   vllmroot.sh --umount   removes them.
# Extra environment for CMD: put VAR=value lines in $VLLM_ENV_FILE (default: none).
# D = where the root is, W = the driver repo's work directory, MODELS = mounted read-only at
# MODELS_AT (/models).  A file mapped from a nullfs mount shows in /proc/self/maps under its host
# path, so a model that looks itself up there (Qwen4's PLE disk offload) needs MODELS_AT=$MODELS.
# VLLMRS = a native, static vllm-rs (misc/vllm-rs) to use in place of the image's Linux build: it
# is copied into the root and named in VLLM_RUST_FRONTEND_PATH, which vLLM reads only when
# VLLM_USE_RUST_FRONTEND=1.  Unset: the image's own.
S=$(cd "$(dirname "$0")" && pwd)
D=${D:-$HOME/src/vllm-root}; R=${R:-$D/root}
W=${W:-$HOME/src/nvidia-gb10-freebsd/work}
NVLIB=${NVLIB:-$W/linuxroot/nv}; SHIM=${SHIM:-$W/build-linux-cuda/shim.so}
MODELS=${MODELS:-$HOME/models}; MODELS_AT=${MODELS_AT:-/models}
m() { mount | grep -q " on $R$2 " || ${DOAS-doas} mount -t $1 $3 $1 $R$2; }
if [ "${1:-}" = --umount ]; then
    for p in /dev/shm /dev/fd /dev /sys /proc $MODELS_AT; do ${DOAS-doas} umount $R$p 2>/dev/null; done
    mount | grep " on $R" ; exit 0
fi
mkdir -p $R/usr/local/nvidia/lib64 $R/opt/shim $R$MODELS_AT $R/root/.cache/sa
# host driver libraries, as the container toolkit would provide them
for f in $NVLIB/libcuda.so* $NVLIB/libnvidia-ml.so* $NVLIB/libnvidia-nvvm*.so* \
         $NVLIB/libnvidia-ptxjitcompiler.so* $NVLIB/libcudadebugger.so*; do
    [ -e $R/usr/local/nvidia/lib64/$(basename $f) ] || cp -P $f $R/usr/local/nvidia/lib64/
done
# the toolkit also provides the unversioned name; b12x's native loader links with -lcuda (LIBRARY_PATH below)
[ -e $R/usr/local/nvidia/lib64/libcuda.so ] || ln -s libcuda.so.1 $R/usr/local/nvidia/lib64/libcuda.so
cmp -s $SHIM $R/opt/shim/shim.so || cp $SHIM $R/opt/shim/shim.so
rsenv=
if [ -n "${VLLMRS:-}" ]; then
    mkdir -p $R/opt/vllm-rs
    cmp -s $VLLMRS $R/opt/vllm-rs/vllm-rs || cp $VLLMRS $R/opt/vllm-rs/vllm-rs || exit 1
    rsenv=VLLM_RUST_FRONTEND_PATH=/opt/vllm-rs/vllm-rs
fi
printf '65536\n' > $R/root/.cache/sa/mmap_min_addr.txt; printf 'cuda\n' > $R/root/.cache/sa/comm.txt
m linprocfs /proc; m linsysfs /sys; m devfs /dev; m fdescfs /dev/fd "-o linrdlnk"; m tmpfs /dev/shm "-o mode=1777"
mount | grep -q " on $R$MODELS_AT " || ${DOAS-doas} mount -t nullfs -o ro $MODELS $R$MODELS_AT
# io_uring stand-in (the Linuxulator has no io_uring_setup): built once, inside the root, for a
# root whose vLLM links liburing dynamically (b12x).  A root without liburing.h has no use for it.
preload=/opt/shim/shim.so
if [ -e $R/usr/include/liburing.h ]; then
    if [ ! -e $R/opt/shim/uring_emu.so ] || [ $S/uring_emu.c -nt $R/opt/shim/uring_emu.so ]; then
        ${DOAS-doas} mkdir -p $R/opt/shim/src && ${DOAS-doas} cp $S/uring_emu.c $R/opt/shim/src/ &&
        ${DOAS-doas} chroot $R /usr/bin/cc -O2 -fPIC -shared -pthread -o /opt/shim/uring_emu.so /opt/shim/src/uring_emu.c || exit 1
    fi
    preload=$preload:/opt/shim/uring_emu.so
fi
# the image's own environment (docker would set it; "env -i" below drops it): everything in the image
# config except what this script sets itself.  Values with white space are skipped (NVIDIA_REQUIRE_CUDA).
imgenv=; wd=/
if [ -r $D/config.json ]; then
    imgenv=$(python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))["config"]
skip = ("PATH", "LD_LIBRARY_PATH", "LIBRARY_PATH", "NVIDIA_REQUIRE_CUDA", "NVIDIA_VISIBLE_DEVICES", "HOME", "USER", "TERM", "LANG")
print(" ".join(e for e in c.get("Env", []) if e.split("=", 1)[0] not in skip and not any(ch.isspace() for ch in e)))
' $D/config.json)
    wd=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["config"].get("WorkingDir") or "/")' $D/config.json)
fi
extra=; [ -n "${VLLM_ENV_FILE:-}" ] && extra=$(grep -v '^#' $VLLM_ENV_FILE | tr '\n' ' ')
exec ${DOAS-doas} chroot ${VLLM_CHROOT_USER:+-u $VLLM_CHROOT_USER} $R /usr/bin/env -i -C $wd $imgenv HOME=/root USER=root TERM=${TERM:-dumb} LANG=C.UTF-8 \
    PATH=/workspace/vllm:/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LD_LIBRARY_PATH=/usr/local/nvidia/lib:/usr/local/nvidia/lib64:/usr/local/cuda/lib64 \
    LIBRARY_PATH=/usr/local/nvidia/lib64:/usr/local/cuda/lib64/stubs \
    LD_PRELOAD=$preload SHIM_MMAP_MIN_ADDR=/root/.cache/sa/mmap_min_addr.txt \
    SHIM_COMM=/root/.cache/sa/comm.txt SHIM_ABSTRACT_DIR=/root/.cache/sa \
    NVIDIA_VISIBLE_DEVICES=all NVIDIA_DRIVER_CAPABILITIES=compute,utility \
    TRITON_PTXAS_PATH=/usr/local/cuda/bin/ptxas VLLM_BASE_DIR=/workspace/vllm \
    $rsenv $extra "$@"
