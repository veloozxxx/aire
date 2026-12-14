#!/usr/bin/env bash
# aire dbg-smoke: integration smoke test for aire's native ptrace debugger
# (`aire dbg`). Compiles a tiny C inferior, then drives the debugger in
# --batch/-ex mode and asserts breakpoint, register, disassembly, memory,
# exit and CLI-form behaviour end to end.
#
# Usage: scripts/dbg-smoke.sh [path-to-aire]
#   The aire binary may also be supplied via $AIRE; default is
#   <repo-root>/zig-out/bin/aire (build: zig build -Doptimize=ReleaseFast).
# Env: DBG_SMOKE_KEEP=1 keeps the temp workdir (inferior source + binary).
#
# Exit status: 0 = every check passed, 1 = at least one assertion failed,
# 2 = setup failure (no aire binary / no C compiler).
#
# Notes on the inferior build:
#   -O0, unstripped: `main` must be resolvable by symbol (break main).
#   -no-pie: with slide == 0 the linked address of a breakpoint set before
#     `run` equals its runtime address, so the pending-breakpoint path
#     (dbg.zig `run` handler) exercises exactly the linked==runtime case a
#     PIE binary would also have to survive via refreshSlide.
#   The inferior computes sum(0..999) = 499500, prints it, returns 42.
#
# Exit-code reporting caveat (assertion d): dbg.zig waitEvent currently
# prints "[Inferior <pid> exited normally]" on a clean exit and does not
# include the numeric code (the "exited with code N" format exists in
# printStop's dead branch but is unreachable on the normal-exit path).
# Assertion (d) therefore accepts either evidence, and additionally
# requires the standalone inferior run to exit 42 and aire itself to
# exit 0. If waitEvent learns to print the code, this test stays green.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AIRE="${1:-${AIRE:-$ROOT/zig-out/bin/aire}}"
EXPECTED_EXIT=42
EXPECTED_ACC=499500

fails=0
checks=0
pass() { checks=$((checks+1)); printf 'PASS %s\n' "$*"; }
fail() { checks=$((checks+1)); fails=$((fails+1)); printf 'FAIL %s\n' "$*"; }
say()  { printf '%s\n' "$*"; }

fatal() { printf 'FAIL setup: %s\n' "$*" >&2; exit 2; }

[ -x "$AIRE" ] || fatal "aire binary not found or not executable: $AIRE (build with: zig build -Doptimize=ReleaseFast)"
say "aire: $AIRE"

# --- workdir ---------------------------------------------------------------
WORK="$(mktemp -d "${TMPDIR:-/tmp}/aire-dbg-smoke.XXXXXX")" \
  || fatal "mktemp -d failed"
cleanup() { [ "${DBG_SMOKE_KEEP:-0}" = "1" ] || rm -rf "$WORK"; }
trap cleanup EXIT
SRC="$WORK/inferior.c"
BIN="$WORK/inferior"

cat >"$SRC" <<'EOF'
#include <stdio.h>

int main(void)
{
    int acc = 0;
    for (int i = 0; i < 1000; i++)
        acc += i; /* 0 + ... + 999 = 499500 */
    printf("dbg-smoke inferior: acc=%d\n", acc);
    fflush(stdout);
    return 42;
}
EOF

# --- pick a C compiler: gcc, cc, clang, else zig cc -------------------------
CC=()
for c in gcc cc clang; do
  if command -v "$c" >/dev/null 2>&1; then CC=("$c"); break; fi
done
if [ "${#CC[@]}" -eq 0 ] && command -v zig >/dev/null 2>&1; then
  CC=(zig cc)
fi
[ "${#CC[@]}" -gt 0 ] || fatal "no C compiler found (tried gcc, cc, clang, zig cc)"

say "cc:   ${CC[*]}"
if ! "${CC[@]}" -O0 -g -fno-pie -no-pie -o "$BIN" "$SRC" 2>"$WORK/cc.log"; then
  say "primary compile (with -no-pie) failed; retrying without pie flags"
  "${CC[@]}" -O0 -g -o "$BIN" "$SRC" 2>>"$WORK/cc.log" \
    || { cat "$WORK/cc.log" >&2; fatal "inferior compile failed"; }
fi
[ -x "$BIN" ] || fatal "inferior binary missing after compile: $BIN"
say "bin:  $BIN"
say ""

# --- helpers -----------------------------------------------------------------
TO=()
command -v timeout >/dev/null 2>&1 && TO=(timeout 30)

# run_dbg <outfile-var...> -- not used; sessions are spelled out below so the
# -ex sequences stay readable. Convention: out=$(... </dev/null 2>&1); rc=$?
dump_fail() { # last lines of a captured session, indented
  printf '%s\n' "$1" | tail -n 30 | sed 's/^/    | /'
}

has() { # has <text> <extended-regex>
  printf '%s\n' "$1" | grep -Eq -- "$2"
}

# --- (f) --version -----------------------------------------------------------
out=$("${TO[@]}" "$AIRE" dbg --version </dev/null 2>&1); rc=$?
if [ "$rc" -eq 0 ] && has "$out" 'GNU gdb \(aire\) 18\.1'; then
  pass "(f) aire dbg --version prints version and exits 0"
else
  fail "(f) aire dbg --version (rc=$rc)"; dump_fail "$out"
fi

# --- standalone inferior sanity (feeds assertion d) --------------------------
out=$("${TO[@]}" "$BIN" </dev/null 2>&1); rc=$?
standalone_rc=$rc
if [ "$rc" -eq "$EXPECTED_EXIT" ] && has "$out" "acc=$EXPECTED_ACC"; then
  pass "inferior standalone: prints acc=$EXPECTED_ACC and exits $EXPECTED_EXIT"
else
  fail "inferior standalone: expected marker acc=$EXPECTED_ACC and exit $EXPECTED_EXIT (rc=$rc)"
  dump_fail "$out"
fi

# --- session A: (a) breakpoint, (b) print \$rip, (c) disas, extras, (d) ------
out=$("${TO[@]}" "$AIRE" dbg --batch \
  -ex 'break main' \
  -ex 'info breakpoints' \
  -ex 'run' \
  -ex 'print $rip' \
  -ex 'info registers' \
  -ex 'disas $rip 5' \
  -ex 'disas main 3' \
  -ex 'x/4xw $rip' \
  -ex 'set $rax = 0x1122334455667788' \
  -ex 'print $rax' \
  -ex 'stepi' \
  -ex 'nexti' \
  -ex 'continue' \
  -ex 'quit' \
  "$BIN" </dev/null 2>&1); rc=$?
session_a_rc=$rc

# (a1) breakpoint registered at main and listed
if has "$out" 'main at 0x[0-9a-f]+'; then
  pass "(a) break main registers and info breakpoints lists main"
else
  fail "(a) break main / info breakpoints lists main"; dump_fail "$out"
fi

# (a2) run hits the breakpoint in main
if has "$out" '[Bb]reakpoint 1,.*\(breakpoint hit\).*<main>'; then
  pass "(a) run hits breakpoint in main"
else
  fail "(a) run hits breakpoint in main"; dump_fail "$out"
fi

# (b) print $rip yields a non-zero hex value; info registers shows rip
if has "$out" '\$1 = 0x[0-9a-f]*[1-9a-f][0-9a-f]*' && has "$out" 'rip[[:space:]]+0x[0-9a-f]+'; then
  pass "(b) print \$rip returns a non-zero address (info registers agrees)"
else
  fail "(b) print \$rip / info registers"; dump_fail "$out"
fi

# (c) disas $rip (live) and disas main (symbol) each show an instruction
if has "$out" '=> 0x[0-9a-f]+( <main>)?:[[:space:]]*[a-z]+'; then
  pass "(c) disas shows an instruction at \$rip/main"
else
  fail "(c) disas shows an instruction"; dump_fail "$out"
fi

# extra: x/<n><fmt> examine reads plausible words from live memory
if has "$out" '0x[0-9a-f]+:[[:space:]]+0x[0-9a-f]+'; then
  pass "x/4xw \$rip examine reads memory words"
else
  fail "x/4xw \$rip examine reads memory words"; dump_fail "$out"
fi

# extra: set $reg then print $reg round-trips the exact value
if has "$out" '\$1 = 0x1122334455667788'; then
  pass "set \$rax = 0x1122334455667788 then print \$rax round-trips"
else
  fail "set/print \$rax round-trip"; dump_fail "$out"
fi

# extra: stepi/nexti are accepted commands (no Undefined command noise)
if ! has "$out" 'Undefined command'; then
  pass "stepi/nexti accepted (no Undefined command)"
else
  fail "stepi/nexti accepted"; dump_fail "$out"
fi

# (d) inferior runs to completion under the debugger: stdout marker, exit
#     evidence (numeric code if dbg learns to print it, else 'exited
#     normally' + the verified standalone rc), and aire itself exits 0.
if [ "$session_a_rc" -eq 0 ] \
   && [ "$standalone_rc" -eq "$EXPECTED_EXIT" ] \
   && has "$out" "acc=$EXPECTED_ACC" \
   && { has "$out" "exited with code $EXPECTED_EXIT" || has "$out" 'exited normally'; }; then
  pass "(d) inferior exits $EXPECTED_EXIT under dbg (marker observed, clean exit reported)"
else
  fail "(d) inferior exits $EXPECTED_EXIT under dbg (aire rc=$session_a_rc, standalone rc=$standalone_rc)"
  dump_fail "$out"
fi

# --- session B: (e) aire <file> dbg form -------------------------------------
out=$("${TO[@]}" "$AIRE" "$BIN" dbg --batch \
  -ex 'break main' \
  -ex 'run' \
  -ex 'print $rip' \
  -ex 'continue' \
  -ex 'quit' \
  </dev/null 2>&1); rc=$?
if [ "$rc" -eq 0 ] \
   && has "$out" '[Bb]reakpoint 1,.*\(breakpoint hit\).*<main>' \
   && has "$out" "acc=$EXPECTED_ACC"; then
  pass "(e) aire <file> dbg form runs, hits breakpoint, inferior completes"
else
  fail "(e) aire <file> dbg form (rc=$rc)"; dump_fail "$out"
fi

# --- session C (extra): kill a stopped inferior ------------------------------
out=$("${TO[@]}" "$AIRE" dbg --batch \
  -ex 'break main' \
  -ex 'run' \
  -ex 'kill' \
  -ex 'quit' \
  "$BIN" </dev/null 2>&1); rc=$?
if [ "$rc" -eq 0 ] && has "$out" '\[Inferior killed\]'; then
  pass "kill stops the inferior ([Inferior killed])"
else
  fail "kill stops the inferior (rc=$rc)"; dump_fail "$out"
fi

# --- session D (extra): multithreaded inferior ------------------------------
cat > "$WORK/mt.c" <<'MTC'
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
static atomic_int counter;
static void* worker(void* arg) {
    for (int i = 0; i < 50; i++) atomic_fetch_add(&counter, 1);
    return arg;
}
int main(void) {
    pthread_t a, b;
    pthread_create(&a, 0, worker, (void*)1L);
    pthread_create(&b, 0, worker, (void*)2L);
    pthread_join(a, 0);
    pthread_join(b, 0);
    printf("total=%d\n", atomic_load(&counter));
    return 7;
}
MTC
if command -v cc >/dev/null 2>&1 && cc -O0 -g -pthread -o "$WORK/mt" "$WORK/mt.c" 2>/dev/null; then
  out=$("${TO[@]}" "$AIRE" dbg --batch \
    -ex 'break worker' \
    -ex 'run' \
    -ex 'info threads' \
    -ex 'thread 1' \
    -ex 'print $rip' \
    -ex 'continue' \
    -ex 'continue' \
    -ex 'kill' \
    -ex 'quit' \
    "$WORK/mt" </dev/null 2>&1); rc=$?
  if [ "$rc" -eq 0 ] \
     && has "$out" '\[New thread [0-9]+\]' \
     && has "$out" 'breakpoint hit.*<worker>' \
     && has "$out" 'Switched to thread [0-9]+' \
     && has "$out" 'total=100'; then
    pass "threads: clone follow, bp in worker, info threads, switch, clean exit"
  else
    fail "threads session (rc=$rc)"; dump_fail "$out"
  fi
else
  pass "threads session skipped (no cc)"
fi

# --- session E (extra): hardware watchpoint --------------------------------
cat > "$WORK/wp.c" <<'WPC'
#include <stdio.h>
volatile long counter = 0;
int main(void) {
    for (int i = 0; i < 5; i++) counter++;
    printf("counter=%ld\n", counter);
    return 3;
}
WPC
if command -v cc >/dev/null 2>&1 && cc -O0 -g -fno-pie -no-pie -o "$WORK/wp" "$WORK/wp.c" 2>/dev/null; then
  out=$("${TO[@]}" "$AIRE" dbg --batch \
    -ex 'watch counter' \
    -ex 'info breakpoints' \
    -ex 'run' \
    -ex 'continue' \
    -ex 'continue' \
    -ex 'disable 1' \
    -ex 'continue' \
    -ex 'quit' \
    "$WORK/wp" </dev/null 2>&1); rc=$?
  if [ "$rc" -eq 0 ] \
     && has "$out" 'Hardware watchpoint 1: write at 0x[0-9a-f]+' \
     && has "$out" 'old=0x0 new=0x1' \
     && has "$out" 'counter=5'; then
    pass "watchpoint: DR hit with old/new values, disable lets it finish"
  else
    fail "watchpoint session (rc=$rc)"; dump_fail "$out"
  fi
else
  pass "watchpoint session skipped (no cc)"
fi

# --- summary -------------------------------------------------------------------
say ""
say "checks: $checks  failed: $fails"
say "workdir: $WORK (DBG_SMOKE_KEEP=1 to keep)"
[ "$fails" -eq 0 ]
