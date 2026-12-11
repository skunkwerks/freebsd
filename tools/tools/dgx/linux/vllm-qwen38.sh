#!/bin/sh
# vllm-qwen38.sh [extra vllm args] - serve nvidia/Qwen3.8-Flash-Next-FP4-Local with vLLM in the
# container root (vllmroot.sh), settings from the model card ("NVIDIA DGX Spark"; environment in
# vllm-qwen38.env).  Listens on HOST:PORT (default 127.0.0.1:8000), served names "qwen38" and the
# repository name.  Needs the GPU stack + nvidia-uvm loaded and the complete checkpoint in
# $MODELS/hf/Qwen3.8-Flash-Next-FP4-Local (MODELS defaults to ~/models).
# READ_MODE=bounce (default here) makes the b12x loader read through liburing (uring_emu.so); its own
# choice, "auto", picks GPUDirect Storage on this stack, which has no cuFile (cuFile error 5027).
S=$(cd "$(dirname "$0")" && pwd)
M=${VLLM_MODEL:-/models/hf/Qwen3.8-Flash-Next-FP4-Local}
VLLM_ENV_FILE=${VLLM_ENV_FILE:-$S/vllm-qwen38.env} exec sh $S/vllmroot.sh vllm serve $M \
    --served-model-name qwen38 nvidia/Qwen3.8-Flash-Next-FP4-Local \
    --host ${HOST:-127.0.0.1} --port ${PORT:-8000} \
    --tensor-parallel-size 1 --pipeline-parallel-size 1 \
    --mamba-cache-mode align --enable-prefix-caching --enable-chunked-prefill \
    --dtype bfloat16 --kv-cache-dtype fp8 --quantization modelopt_mixed \
    --block-size 16 --load-format b12x \
    --model-loader-extra-config "{\"read_mode\":\"${READ_MODE:-bounce}\"}" \
    --max-model-len 262144 --max-num-seqs 8 --max-num-batched-tokens 4096 \
    --speculative-config '{"method":"mtp","num_speculative_tokens":4}' \
    --gdn-decode-kernel b12x --linear-backend b12x --moe-backend b12x \
    --no-enable-flashinfer-autotune --mm-encoder-tp-mode data \
    --reasoning-parser qwen3 --tool-call-parser qwen3_xml --enable-auto-tool-choice \
    --compilation-config '{"pass_config":{"fuse_act_quant":true}}' \
    --gpu-memory-utilization ${GPUMEM:-0.8} "$@"
