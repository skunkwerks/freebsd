#!/bin/sh
# vllm-qwen4.sh [extra vllm args] - serve Qwen/Qwen4-35B-A3B-FP8 with vLLM in the container root
# (vllmroot.sh), settings from github.com/jensenloke/qwen4-35b-a3b-fp8-dual-dgx-spark (recipe.py),
# environment in vllm-qwen4.env.  Served names "qwen4" and "Qwen4-35B-A3B-FP8".
#
# One Spark (default): TP=1, 600000 tokens, 12 GiB KV cache, MTP off (the recipe's tp1-off).
# Two Sparks: TP=2 on both, with NODE_RANK (0 serves the API, 1 is headless), MASTER (rank 0's
# address on the link), MPORT (29536) and LINK (the link interface, for NCCL and gloo; VLLM_HOST_IP
# is this machine's address on it); 1000000 tokens, 16 GiB KV cache per rank, MTP 1 (tp2-mtp1).
# NCCL runs over TCP sockets: the Linuxulator has no RDMA.
#
# Other settings: VLLM_MODEL (/models/hf/Qwen4-35B-A3B-FP8), HOST:PORT (127.0.0.1:8000),
# GPUMEM (0.62), MAXLEN, KVGIB, MTP (0 or 1), MMATTN (the vision encoder's attention: FLASH_ATTN
# on driver 595 or newer, else TORCH_SDPA; vllm_flash_attn has no SASS for sm_12x and its PTX is
# from CUDA 13.2, which the 580 driver cannot JIT).
# VLLM_MODEL must be the checkpoint's path on the host as well (vllmroot.sh MODELS_AT): the PLE
# disk offload finds its shard files through /proc/self/maps, which shows host paths for nullfs.
S=$(cd "$(dirname "$0")" && pwd)
M=${VLLM_MODEL:-/models/hf/Qwen4-35B-A3B-FP8}
TP=${TP:-1}
case $TP in
1)  dist=; : ${MAXLEN:=600000} ${KVGIB:=12} ${MTP:=0} ;;
2)  [ -n "${MASTER:-}" ] && [ -n "${NODE_RANK:-}" ] && [ -n "${VLLM_HOST_IP:-}" ] ||
        { echo "TP=2 needs MASTER, NODE_RANK and VLLM_HOST_IP" >&2; exit 1; }
    : ${MAXLEN:=1000000} ${KVGIB:=16} ${MTP:=1}
    dist="--distributed-executor-backend mp --nnodes 2
        --node-rank $NODE_RANK --master-addr $MASTER --master-port ${MPORT:-29536}"
    [ "$NODE_RANK" = 0 ] || dist="$dist --headless" ;;
*)  echo "TP is 1 or 2" >&2; exit 1 ;;
esac
# hw.nvidia.version: "NVIDIA UNIX Open Kernel Module for aarch64  595.112.13  Release Build ..."
drv=$(sysctl -n hw.nvidia.version 2>/dev/null | sed -n 's/.*aarch64  *\([0-9][0-9]*\)\..*/\1/p')
if [ "${drv:-0}" -ge 595 ]; then : ${MMATTN:=FLASH_ATTN}; else : ${MMATTN:=TORCH_SDPA}; fi
spec=; [ "$MTP" = 1 ] &&
    spec='{"method":"mtp","num_speculative_tokens":1,"index_share_for_mtp_iteration":true}'
# the link settings go to the root's environment through VLLM_ENV_FILE's companion below
linkenv=$(mktemp -t vllm-qwen4-env)
trap 'rm -f $linkenv' EXIT
{ [ -n "${VLLM_ENV_FILE:-}" ] && cat "$VLLM_ENV_FILE" || cat $S/vllm-qwen4.env
  if [ "$TP" = 2 ]; then
      echo VLLM_HOST_IP=$VLLM_HOST_IP
      echo NCCL_SOCKET_IFNAME=${LINK:-mce0}; echo GLOO_SOCKET_IFNAME=${LINK:-mce0}
      echo NCCL_IB_DISABLE=1
      case $VLLM_HOST_IP in *:*) echo NCCL_SOCKET_FAMILY=AF_INET6 ;; esac
  fi; } > $linkenv
VLLM_ENV_FILE=$linkenv sh $S/vllmroot.sh vllm serve $M \
    --served-model-name qwen4 Qwen4-35B-A3B-FP8 --trust-remote-code \
    --tensor-parallel-size $TP $dist \
    --max-model-len $MAXLEN --max-num-seqs 3 --max-num-batched-tokens 8192 \
    --enable-chunked-prefill --enable-prefix-caching \
    --gpu-memory-utilization ${GPUMEM:-0.62} --kv-cache-memory-bytes $((KVGIB * 1073741824)) \
    --kv-cache-dtype fp8 --engram-config '{"disk_offload":true}' \
    --disable-flashinfer-autotune --mm-encoder-attn-backend $MMATTN \
    --enable-auto-tool-choice --tool-call-parser qwen4 --reasoning-parser qwen4 \
    ${spec:+--speculative-config "$spec"} \
    $( [ "${NODE_RANK:-0}" = 0 ] && echo --host ${HOST:-127.0.0.1} --port ${PORT:-8000} ) "$@"
