#!/bin/sh
# mkroot.sh - build the private Linux roots for the NVIDIA Vulkan ICD (PLAN 3.2b).
# nv/: all user libraries from the verified NVIDIA Linux aarch64 installer (never run).
# noble/: Ubuntu 24.04 arm64 debs (glibc 2.39, libstdc++, loader, vulkaninfo, glvnd, X11).
set -eu
R=$(cd "$(dirname "$0")" && pwd); cd "$R"
RUN=$R/../nvidia-smi/NVIDIA-Linux-aarch64-580.178.04.run
[ "$(sha256 -q "$RUN")" = ef59ec5d24850e12d6f7550ec1f7cf84db53a84ce9c63eb3ba55ef5ed0c4f049 ] || { echo bad installer; exit 1; }
if [ ! -d nv ]; then
  rm -rf nv.new; mkdir nv.new
  tail -n +1186 "$RUN" > nv.zst; tar -C nv.new -xf nv.zst; rm nv.zst
  mv nv.new nv
fi
M=http://ports.ubuntu.com/ubuntu-ports
mkdir -p debs idx noble
for s in noble/main noble/universe noble-updates/main noble-updates/universe; do
  f=idx/$(echo $s | tr / _).xz
  [ -s "$f" ] || fetch -q -o "$f" "$M/dists/${s%/*}/${s#*/}/binary-arm64/Packages.xz"
done
PK="libc6 libgcc-s1 libstdc++6 libgomp1 libvulkan1 vulkan-tools libglvnd0 libegl1 libgl1 libglx0 libx11-6 libxcb1 libxext6 libxau6 libxdmcp6 libbsd0 libmd0 libwayland-client0 libffi8 zlib1g libssl3t64 libcurl4t64 libxcb-xkb1 libxkbcommon0 $*"
for p in $PK; do
  # newest listing wins: updates indexes are read last
  fn=$(xzcat idx/noble_main.xz idx/noble_universe.xz idx/noble-updates_main.xz idx/noble-updates_universe.xz |
       awk -v p="$p" '$1=="Package:"{ok=($2==p)} ok&&$1=="Filename:"{f=$2} ok&&$1=="SHA256:"{h=$2; r=f" "h} END{print r}')
  [ -n "$fn" ] || { echo "no package $p"; exit 1; }
  deb=debs/$(basename "${fn% *}")
  [ -s "$deb" ] || fetch -q -o "$deb" "$M/${fn% *}"
  [ "$(sha256 -q "$deb")" = "${fn#* }" ] || { echo "sha mismatch $p"; exit 1; }
  mkdir -p x.$$; ( cd x.$$ && ar x "../$deb" && tar -C ../noble -xf data.tar.* ); rm -rf x.$$
  echo "ok $p $(basename "$deb")"
done
# Ubuntu is usr-merged; the lib -> usr/lib link comes from base-files, which is not unpacked.
[ -e noble/lib ] || ln -s usr/lib noble/lib
# The installer's own script would create the SONAME links; it is never run, so make them here.
for f in nv/lib*.so.*; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  so=$(readelf -d "$f" 2>/dev/null | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
  [ -n "$so" ] && [ ! -e "nv/$so" ] && ln -s "$(basename "$f")" "nv/$so"
done
echo "mkroot: done"
