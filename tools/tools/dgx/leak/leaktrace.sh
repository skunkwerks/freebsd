#!/bin/sh
# leaktrace.sh LABEL CMD... - run CMD with nvleak.d tracing the nvidia driver, and record
# memory counters around it. Output: ${NOTES:-$HOME/ai/spark}/tmp/leak-LABEL.txt.
# Run with the GPU stack (and nvidia-uvm for CUDA) loaded and no other GPU client.
# Pass: "nvidia" in vmstat -m returns to its value before CMD and DTrace reports net 0 pages.
S=$(dirname "$(realpath "$0")"); D=${NOTES:-$HOME/ai/spark}/tmp; mkdir -p $D
label=$1; shift; out=$D/leak-$label.txt
stat() { printf '%s nvidia(vmstat -m count bytes): %s | wired pages: %s | free pages: %s | arc: %s\n' "$1" \
    "$(vmstat -m | awk '$1=="nvidia"{print $2, $3}')" "$(sysctl -n vm.stats.vm.v_wire_count)" \
    "$(sysctl -n vm.stats.vm.v_free_count)" "$(sysctl -n kstat.zfs.misc.arcstats.size)"; }
{ echo "# $label: $*"; date -u +%FT%TZ; stat before; } > $out
doas dtrace -s $S/nvleak.d >> $out.dtrace 2>&1 &
sleep 4
"$@" > $out.cmd 2>&1; echo "command rc=$?" >> $out
sleep 6                                   # let the close path finish
doas pkill -TERM -x dtrace; wait
{ stat after; echo "--- command output (tail)"; grep -v '^shim:' $out.cmd | tail -12; echo "--- dtrace"; cat $out.dtrace; } >> $out
rm -f $out.dtrace $out.cmd; sync
tail -40 $out
