#!/usr/bin/env bash
# Median-of-N wall-clock per op against a live binary. Usage:
#   scripts/bench.sh <binary> <addr-hex> [runs]
# Prints "op median_ms" sorted descending. Compares nothing by itself;
# capture before/after output to diff.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
BIN="${1:?binary}"; ADDR="${2:?addr 0x..}"; RUNS="${3:-5}"
AIRE=./zig-out/bin/aire
[ -x "$AIRE" ] || { echo "missing $AIRE (build ReleaseFast first)"; exit 2; }

run_ms() {
  local start end
  start=$(date +%s%N)
  "$@" >/dev/null 2>&1
  end=$(date +%s%N)
  echo $(( (end - start) / 1000000 ))
}

bench() {
  local name="$1"; shift
  local -a samples=()
  local i
  for i in $(seq 1 "$RUNS"); do samples+=("$(run_ms "$@")"); done
  local med
  med=$(printf '%s\n' "${samples[@]}" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}')
  printf '%8s ms  %s\n' "$med" "$name"
}

{
bench "info"              "$AIRE" "$BIN" info
bench "survey"            "$AIRE" "$BIN" survey
bench "sections"          "$AIRE" "$BIN" sections
bench "imports"           "$AIRE" "$BIN" imports
bench "exports"           "$AIRE" "$BIN" exports
bench "functions"         "$AIRE" "$BIN" functions --limit 1000
bench "strings"           "$AIRE" "$BIN" strings --limit 100
bench "disasm"            "$AIRE" "$BIN" disasm --addr "$ADDR" --len 256
bench "entry"             "$AIRE" "$BIN" entry --len 256
bench "xrefs_to"          "$AIRE" "$BIN" xrefs_to --addr "$ADDR" --limit 100
bench "xrefs_from"        "$AIRE" "$BIN" xrefs_from --addr "$ADDR"
bench "cfg"               "$AIRE" "$BIN" cfg --addr "$ADDR"
bench "callgraph fwd d1"  "$AIRE" "$BIN" callgraph --addr "$ADDR" --depth 1
bench "callgraph rev d1"  "$AIRE" "$BIN" callgraph --addr "$ADDR" --depth 1 --reverse
bench "decompile"         "$AIRE" "$BIN" decompile --addr "$ADDR"
bench "find_funcs"        "$AIRE" "$BIN" find_funcs --limit 100
bench "relocs"            "$AIRE" "$BIN" relocs --limit 100
bench "sigscan"           "$AIRE" "$BIN" sigscan "48 8B ?? ?? ?? ?? ??" --limit 100
} | sort -rn
