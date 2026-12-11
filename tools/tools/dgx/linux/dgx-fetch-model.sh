#!/bin/sh
# dgx-fetch-model.sh fetch|verify [DEST] - a Hugging Face checkpoint for vLLM, by default
# nvidia/Qwen3.8-Flash-Next-FP4-Local (95.2 GiB, 33 files).
#
#   fetch   download what is missing into DEST, resumable, 3 files at a time, sha256 checked
#           against the LFS oid; a file that passed gets a NAME.ok marker beside it
#   verify  no download: compare every file's size and sha256 with the repository listing
#
# REPO=owner/name picks another checkpoint, REV=commit pins its revision (default main).
# DEST defaults to /models/hf/<name part of REPO>.  ONLY=regex limits both commands to
# matching paths, for example to write some shards with a different ZFS record size.
# Needs curl and python3.  Public repositories only: no token.
set -u
REPO=${REPO:-nvidia/Qwen3.8-Flash-Next-FP4-Local}; REV=${REV:-main}
cmd=${1:-}; M=${2:-/models/hf/${REPO#*/}}; ONLY=${ONLY:-.}
case $cmd in fetch|verify) ;; *) sed -n '2,12p' "$0"; exit 1 ;; esac
mkdir -p "$M" && cd "$M" || exit 1
L=$(mktemp -t dgx-model-list)
curl -sf -m 60 "https://huggingface.co/api/models/$REPO/tree/$REV?recursive=1" | python3 -I -c '
import sys, json
for x in json.load(sys.stdin):
    if x["type"] == "file":
        print(x["path"], x["size"], (x.get("lfs") or {}).get("oid", "-"))
' | grep -E -- "$ONLY" > "$L"
[ -s "$L" ] || { echo "no file list from huggingface.co (network? REV?) or nothing matches ONLY"; exit 1; }
echo "$REPO@$REV: $(wc -l < "$L" | tr -d ' ') files, $(awk '{s += $2} END {printf "%.1f GiB", s / 1073741824}' "$L") in the listing"

size() { stat -f %z "$1" 2>/dev/null || echo 0; }

if [ "$cmd" = verify ]; then
    bad=0
    while read -r path sz oid; do
        if [ "$(size "$path")" != "$sz" ]; then echo "BAD size $path"; bad=$((bad + 1)); continue; fi
        if [ "$oid" != - ] && [ "$(sha256 -q "$path")" != "$oid" ]; then echo "BAD sha256 $path"; bad=$((bad + 1)); continue; fi
        echo "ok $path"
    done < "$L"
    rm -f "$L"; echo "VERIFY FINISHED bad=$bad"; [ "$bad" = 0 ]; exit
fi

one() {  # path size oid
    if [ "$(size "$1")" = "$2" ] && [ -f "$1.ok" ]; then echo "have $1"; return 0; fi
    mkdir -p "$(dirname "$1")"
    until curl -sSfL -C - --speed-limit 200000 --speed-time 60 --retry 20 --retry-delay 10 \
        -o "$1" "https://huggingface.co/$REPO/resolve/$REV/$1"; do
        [ "$(size "$1")" = "$2" ] && break; sleep 15; done
    if [ "$3" != - ] && [ "$(sha256 -q "$1")" != "$3" ]; then echo "BAD $1"; return 1; fi
    touch "$1.ok"; echo "done $1 $(date -u +%T)"
}
n=0
while read -r path sz oid; do
    one "$path" "$sz" "$oid" &
    n=$((n + 1)); [ $((n % 3)) -eq 0 ] && wait
done < "$L"
wait
missing=$(while read -r p s o; do [ -f "$p.ok" ] || echo "$p"; done < "$L" | wc -l | tr -d ' ')
rm -f "$L"; echo "FETCH FINISHED missing=$missing $(date -u +%FT%TZ)"
[ "$missing" = 0 ]
