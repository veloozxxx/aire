#!/usr/bin/env bash
# Pinned benchmark: aire vs grep on a fixed corpus.
# Corpus is generated deterministically in a temp dir (override KEEP=1 to keep).
# Cases:
#   1. find_text on one 64 MiB file  (aire find_text  vs  grep -aob -F)
#   2. find_text over a tree         (aire ws         vs  grep -raob -F)
#   3. find_bytes AOB over the tree  (aire ws find_bytes vs grep -raob on the
#      literal byte string aire's pattern matches)
#   4. find_bytes wildcard over tree (aire ws only; grep has no equivalent)
#   5. sigscan ELF magic on one file (aire sigscan vs grep -aob literal)
# Best of 3 runs each. Exit non-zero if hit counts disagree.
set -u
cd "$(dirname "$0")/.." || exit 2
AIRE=${1:-./zig-out/bin/aire}
[ -x "$AIRE" ] || { echo "no aire binary at $AIRE (build first)" >&2; exit 2; }
command -v grep >/dev/null || { echo "grep missing" >&2; exit 2; }

WORK=$(mktemp -d /tmp/aire-bench.XXXXXX)
cleanup() { [ "${KEEP:-}" = 1 ] || rm -rf "$WORK"; }
trap cleanup EXIT
CORPUS="$WORK/corpus"
mkdir -p "$CORPUS/sub"

# --- fixed corpus -----------------------------------------------------------
# 64 MiB filler with the needle planted at 3 known offsets.
yes 'airebenchfillerline0123456789' | head -c 67108864 > "$CORPUS/big.bin"
printf 'AIRENEEDLE' | dd of="$CORPUS/big.bin" bs=1 seek=1000000 conv=notrunc status=none
printf 'AIRENEEDLE' | dd of="$CORPUS/big.bin" bs=1 seek=33554432 conv=notrunc status=none
printf 'AIRENEEDLE' | dd of="$CORPUS/big.bin" bs=1 seek=67108800 conv=notrunc status=none
mkdir -p "$CORPUS/single" && cp "$CORPUS/big.bin" "$CORPUS/single/big.bin"
# small files + real ELF copies with needles appended
for i in 1 2 3 4 5; do
  printf 'file %d AIRENEEDLE tail\n' "$i" > "$CORPUS/sub/small$i.txt"
done
cp /bin/ls "$CORPUS/ls_copy" 2>/dev/null || cp /usr/bin/true "$CORPUS/ls_copy"
printf 'AIRENEEDLE' >> "$CORPUS/ls_copy"
head -c 4194304 /dev/zero > "$CORPUS/sub/zeros.bin"
printf 'AIRENEEDLE' | dd of="$CORPUS/sub/zeros.bin" bs=1 seek=2000000 conv=notrunc status=none

best_of_3() { # $1 label, rest: command
  local label=$1; shift
  local best=999999999999999999
  local out="" i ns t0 t1
  for i in 1 2 3; do
    t0=$(date +%s%N)
    out=$("$@" 2>/dev/null)
    t1=$(date +%s%N)
    ns=$((t1 - t0))
    [ "$ns" -lt "$best" ] && best=$ns
  done
  printf '%s' "$out" > "$WORK/last_out_$label"
  echo "$best"
}

fmt_ms() { awk -v ns="$1" 'BEGIN{printf "%.2f ms", ns/1e6}'; }

count_hits() { # lines, plus a final unterminated line
  local f=$1 n=0
  [ -f "$f" ] || { echo 0; return; }
  n=$(wc -l < "$f")
  if [ -s "$f" ] && [ "$(tail -c 1 "$f" | wc -l)" = "0" ]; then n=$((n + 1)); fi
  echo "$n"
}
fail=0
check_eq() { # $1 label $2 got $3 want
  if [ "$2" != "$3" ]; then echo "MISMATCH $1: got $2 want $3" >&2; fail=1; fi
}

echo "corpus: $CORPUS ($(du -sh "$CORPUS" | cut -f1))"

# --- case 1: single ELF file, literal text ----------------------------------
# (CLI ops need a parseable PE/ELF/Mach-O; raw non-binary files go through ws.)
aire_t=$(best_of_3 aire1 "$AIRE" "$CORPUS/ls_copy" find_text "AIRENEEDLE" --ignore-case)
aire_n=$(count_hits "$WORK/last_out_aire1")
grep_t=$(best_of_3 grep1 grep -aob -F "AIRENEEDLE" "$CORPUS/ls_copy")
grep_n=$(count_hits "$WORK/last_out_grep1")
echo "case1 find_text ELF file   : aire $(fmt_ms "$aire_t") (hits=$aire_n) | grep $(fmt_ms "$grep_t") (hits=$grep_n)"
check_eq case1 "$aire_n" "$grep_n"

# --- case 1b: single raw 64 MiB file via ws ----------------------------------
aire_t=$(best_of_3 aire1b "$AIRE" ws "$CORPUS/single" find_text "AIRENEEDLE" --ignore-case)
aire_n=$(count_hits "$WORK/last_out_aire1b")
grep_t=$(best_of_3 grep1b grep -raob -F "AIRENEEDLE" "$CORPUS/single")
grep_n=$(count_hits "$WORK/last_out_grep1b")
echo "case1b find_text raw 64MiB : aire ws $(fmt_ms "$aire_t") (hits=$aire_n) | grep -r $(fmt_ms "$grep_t") (hits=$grep_n)"
check_eq case1b "$aire_n" "$grep_n"

# --- case 2: tree text search ----------------------------------------------
aire_t=$(best_of_3 aire2 "$AIRE" ws "$CORPUS" find_text "AIRENEEDLE" --ignore-case)
aire_n=$(count_hits "$WORK/last_out_aire2")
grep_t=$(best_of_3 grep2 grep -raob -F "AIRENEEDLE" "$CORPUS")
grep_n=$(count_hits "$WORK/last_out_grep2")
echo "case2 find_text tree       : aire $(fmt_ms "$aire_t") (hits=$aire_n) | grep -r $(fmt_ms "$grep_t") (hits=$grep_n)"
check_eq case2 "$aire_n" "$grep_n"

# --- case 3: tree binary AOB -------------------------------------------------
# needle bytes 41 49 52 45 4e 45 45 44 4c 45 == "AIRENEEDLE"; grep gets the literal.
aire_t=$(best_of_3 aire3 "$AIRE" ws "$CORPUS" find_bytes "41 49 52 45 4e 45 45 44 4c 45")
aire_n=$(count_hits "$WORK/last_out_aire3")
grep_t=$(best_of_3 grep3 grep -raob -F "AIRENEEDLE" "$CORPUS")
grep_n=$(count_hits "$WORK/last_out_grep3")
echo "case3 find_bytes tree      : aire $(fmt_ms "$aire_t") (hits=$aire_n) | grep -r $(fmt_ms "$grep_t") (hits=$grep_n)"
check_eq case3 "$aire_n" "$grep_n"

# --- case 4: AOB wildcard, no grep equivalent -------------------------------
# "41 49 ?? 45 4e" matches every "AIRENEEDLE" planting (?? == 'R' 0x52), but
# grep -F cannot express a wildcard byte, so there is no grep timing/count to
# compare against. Expected hits are known from the corpus layout:
# big.bin 3 + single/big.bin 3 + smalls 5 + ls_copy 1 + zeros 1 = 13.
aire_t=$(best_of_3 aire4 "$AIRE" ws "$CORPUS" find_bytes "41 49 ?? 45 4e")
aire_n=$(count_hits "$WORK/last_out_aire4")
echo "case4 find_bytes wildcard  : aire ws $(fmt_ms "$aire_t") (hits=$aire_n) | grep — no equivalent (wildcard byte)"
check_eq case4 "$aire_n" 13

# --- case 5: single ELF sigscan vs grep literal -----------------------------
aire_t=$(best_of_3 aire5 "$AIRE" "$CORPUS/ls_copy" sigscan "7f 45 4c 46" --json)
aire_n=$(grep -o '"total":[0-9][0-9]*' "$WORK/last_out_aire5" | head -n 1 | cut -d: -f2)
[ -n "$aire_n" ] || aire_n=0
grep_t=$(best_of_3 grep5 grep -aob $'\x7fELF' "$CORPUS/ls_copy")
grep_n=$(count_hits "$WORK/last_out_grep5")
echo "case5 sigscan ELF magic    : aire $(fmt_ms "$aire_t") (hits=$aire_n) | grep $(fmt_ms "$grep_t") (hits=$grep_n)"
check_eq case5 "$aire_n" "$grep_n"

if [ "$fail" = 0 ]; then echo "bench OK (hit counts agree)"; else echo "bench FAILED" >&2; exit 1; fi
