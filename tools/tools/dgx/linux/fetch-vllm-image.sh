#!/bin/sh
# fetch-vllm-image.sh [TAG | sha256:DIGEST] - pull eugr/spark-vllm-b12x:latest (the vLLM container
# named by the nvidia/Qwen3.8-Flash-Next-FP4-Local model card; REPO=owner/name for another image)
# from Docker Hub without docker and unpack it as a Linuxulator root. Anonymous pull. Output: ~/src/vllm-root/{blobs,root} (D overrides the directory).
# The blobs can be removed once it says "unpacked".
# Unpacked as the calling user: device nodes and foreign owners are skipped on purpose.
set -u
REPO=${REPO:-eugr/spark-vllm-b12x}; TAG=${1:-latest}
D=${D:-$HOME/src/vllm-root}; B=$D/blobs; R=$D/root
mkdir -p $B $R
tok() { curl -s -m 30 "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$REPO:pull" |
    python3 -I -c 'import sys,json;print(json.load(sys.stdin)["token"])'; }
T=$(tok)
curl -s -m 30 -H "Authorization: Bearer $T" \
    -H 'Accept: application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json' \
    https://registry-1.docker.io/v2/$REPO/manifests/$TAG -o $D/manifest.json || exit 1
python3 -I -c 'import sys,json;d=json.load(open(sys.argv[1]));print(d["config"]["digest"]);[print(l["digest"]) for l in d["layers"]]' \
    $D/manifest.json > $D/digests.txt || exit 1
n=0
for dg in $(cat $D/digests.txt); do
    f=$B/$(echo $dg | tr : _)
    want=${dg#sha256:}
    if [ ! -f $f ] || [ "$(sha256 -q $f)" != "$want" ]; then
        T=$(tok)
        curl -sSL --retry 5 -C - -H "Authorization: Bearer $T" https://registry-1.docker.io/v2/$REPO/blobs/$dg -o $f
        [ "$(sha256 -q $f)" = "$want" ] || { echo "sha256 mismatch $dg"; exit 1; }
    fi
    echo "have $n $dg $(stat -f %z $f)"
    n=$((n+1))
done
cp $B/$(head -1 $D/digests.txt | tr : _) $D/config.json
[ -f $D/unpacked ] && { echo "already unpacked"; exit 0; }
for dg in $(tail -n +2 $D/digests.txt); do
    f=$B/$(echo $dg | tr : _)
    # whiteouts first: ".wh.NAME" removes NAME from the lower layers, ".wh..wh..opq" empties the directory
    tar -tf $f | grep -E '(^|/)\.wh\.' | while read -r w; do
        dir=$(dirname "$w"); base=$(basename "$w")
        if [ "$base" = .wh..wh..opq ]; then find "$R/$dir" -mindepth 1 -delete 2>/dev/null
        else rm -rf "$R/$dir/${base#.wh.}"; fi
    done
    tar -xf $f -C $R --no-same-owner --exclude '.wh.*' 2>> $D/tar-errors.txt
    chmod -R u+rwX $R 2>/dev/null
    echo "unpacked $dg"
done
touch $D/unpacked
du -sh $R
