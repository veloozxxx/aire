#!/usr/bin/env bash
# aire self-contained CI: builds the tool, generates its own ELF/PE/Mach-O
# samples, and asserts facts the generators decided. No file outside the repo
# (and no network) is required, so this runs anywhere.
# Usage: scripts/ci.sh [--skip-build]
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

skip_build=0
[ "${1:-}" = "--skip-build" ] && skip_build=1

fails=0
checks=0
pass() { checks=$((checks+1)); printf 'ok   %s\n' "$*"; }
fail() { checks=$((checks+1)); fails=$((fails+1)); printf 'FAIL %s\n' "$*"; }

if [ "$skip_build" -eq 0 ]; then
  printf '== zig build test\n'
  if zig build test --summary all 2>&1 | tail -n 4; then
    printf 'ok   unit tests\n'
  else
    fail "unit tests"
  fi
  printf '== zig build -Doptimize=ReleaseFast\n'
  zig build -Doptimize=ReleaseFast || { fail "release build"; exit 1; }
fi

AIRE=./zig-out/bin/aire
[ -x "$AIRE" ] || { echo "missing $AIRE"; exit 2; }

FIX="${TMPDIR:-/tmp}/aire-ci-fixtures"
rm -rf "$FIX"
python3 scripts/fixtures.py "$FIX" >/dev/null || { fail "fixture generation"; exit 1; }
pass "fixtures generated ($(ls "$FIX" | tr '\n' ' '))"

# check NAME FILE OP EXPR [extra aire args...]
check() {
  local name="$1" file="$2" op="$3" expr="$4"; shift 4
  local out rc
  out=$("$AIRE" "$file" "$op" --json "$@" 2>&1); rc=$?
  if [ $rc -ne 0 ]; then fail "$name (exit $rc: $(printf '%s' "$out" | head -c 100))"; return; fi
  if printf '%s' "$out" | python3 -c "import json,sys;d=json.load(sys.stdin);assert $expr,d" 2>/dev/null; then
    pass "$name"
  else
    fail "$name ($expr)"
  fi
}

ELF="$FIX/sample.elf"; PE="$FIX/sample.exe"; DYL="$FIX/sample.dylib"

# --- ELF -------------------------------------------------------------------
check "elf/info"            "$ELF" info      "d['format']=='elf' and d['arch']=='x86_64' and d['entrypoint']=='0x400200'"
check "elf/sections names"  "$ELF" sections  "[s['name'] for s in d['items']][:3]==['.text','.rodata','.dynstr']"
check "elf/imports by DT_NEEDED" "$ELF" imports \
  "d['items'][0]['dll']=='libc.so.6' and d['items'][0]['symbols'][0]['name']=='putchar'"
check "elf/functions from symtab" "$ELF" functions \
  "d['items'][0]['name']=='aire_entry' and d['items'][0]['addr']=='0x400200'"
check "elf/relocs kind"     "$ELF" relocs    "d['items'][0]['kind']=='relative' and d['items'][0]['addr']=='0x400210'"
check "elf/strings"         "$ELF" strings   "any(i['text']=='aire-synthetic-elf' for i in d['items'])"
check "elf/strings grep"    "$ELF" strings   "d['total']==1 and d['items'][0]['text']=='aire-synthetic-elf'" --grep aire-synthetic
check "elf/decrypt_strings" "$ELF" decrypt_strings \
  "any(i['text']=='aire-xor-secret' and i['key']=='0x5a' and i['cipher']=='xor' for i in d['items'])" --limit 100000
check "elf/bytes"           "$ELF" bytes     "d['bytes'].startswith('554889e5')" --addr 0x400200 --len 16
check "elf/disasm call target" "$ELF" disasm \
  "any(i['target']=='0x400220' and i['mnemonic']=='call' for i in d['instructions'])" --addr 0x400200 --len 16
check "elf/xrefs_to"        "$ELF" xrefs_to  "d['total']==1 and d['items'][0]['from']=='0x400204'" --addr 0x400220
check "elf/xrefs_from"      "$ELF" xrefs_from "d['total']==1 and d['items'][0]['to']=='0x400220'" --addr 0x400200
check "elf/cfg blocks+calls" "$ELF" cfg \
  "d['addr']=='0x400200' and d['block_count']>=1 and any('0x400220' in b['calls'] for b in d['blocks'])" --addr 0x400200
check "elf/callgraph fwd"   "$ELF" callgraph \
  "d['addr']=='0x400200' and not d['reverse'] and d['nodes'][0]['callees']==['0x400220']" --addr 0x400200 --depth 1
check "elf/callgraph rev"   "$ELF" callgraph \
  "d['reverse'] and d['nodes'][0]['addr']=='0x400220' and '0x400200' in d['nodes'][0]['callers']" --addr 0x400220 --depth 1 --reverse
check "elf/find_funcs"      "$ELF" find_funcs \
  "any(f['addr']=='0x400200' and f['name']=='aire_entry' for f in d['items'])"
check "elf/entry"           "$ELF" entry     "d['addr']=='0x400200' and d['instructions'][0]['mnemonic']=='push'"
check "elf/rebase"          "$ELF" info      "d['load_base']=='0x140000000' and d['entrypoint']=='0x140000200'" --base 0x140000000
check "elf/slices empty"    "$ELF" slices    "d['total']==0"
check "elf/sigscan nibble"  "$ELF" sigscan   "d['total']>=1" "55 48 8? e5"
check "elf/sigscan section" "$ELF" sigscan   "d['total']==1" "55 48 89 e5" --section .text --unique
check "elf/sigscan rip"     "$ELF" sigscan   "d['matches'][0]['resolved']=='0x400220'" "e8 17 00 00 00" --rip 1
check "elf/find_text"       "$ELF" find_text "d['total']>=1 and any(m['addr'] is not None for m in d['matches'])" "aire-synthetic-elf"
check "elf/find_bytes hex"  "$ELF" find_bytes "d['total']>=1 and d['matches'][0]['offset']>=0" "616972652d73796e746865746963"

# --- PE --------------------------------------------------------------------
check "pe/info flags"       "$PE" info       "d['format']=='pe' and d['flags']['has_relocs'] and d['flags']['overlay_size']==0"
check "pe/sections raw"     "$PE" sections   "d['items'][1]['file_offset']==1024 and d['items'][1]['raw_size']==512"
check "pe/imports"          "$PE" imports    "d['items'][0]['dll']=='kernel32.dll' and d['items'][0]['symbols'][0]['name']=='ExitProcess'"
check "pe/exports"          "$PE" exports    "d['items'][0]['name']=='aire_synthetic' and d['items'][0]['va']=='0x140001000'"
check "pe/functions named"  "$PE" functions  "d['items'][0]['name']=='aire_synthetic'"
check "pe/relocs abs64"     "$PE" relocs     "d['items'][0]['kind']=='abs64' and d['items'][0]['addr']=='0x140001008'"
check "pe/entry disasm"     "$PE" entry      "d['instructions'][0]['mnemonic']=='mov'"

# --- Mach-O ----------------------------------------------------------------
check "macho/info"          "$DYL" info      "d['format']=='macho' and d['arch']=='x86_64' and d['slices']==1"
check "macho/sections"      "$DYL" sections  "any(s['name']=='__TEXT/__text' for s in d['items'])"
check "macho/imports by dylib" "$DYL" imports \
  "d['items'][0]['dll']=='/usr/lib/libSystem.B.dylib' and d['items'][0]['symbols'][0]['name']=='_putchar'"
check "macho/exports trie"  "$DYL" exports   "d['items'][0]['name']=='_aire_synth' and d['items'][0]['va']=='0x200'"
check "macho/functions"     "$DYL" functions "d['items'][0]['name']=='_aire_synth' and d['items'][0]['addr']=='0x200'"
check "macho/strings"       "$DYL" strings   "any(i['text']=='aire-synthetic-macho' for i in d['items'])"
check "macho/xrefs_from"    "$DYL" xrefs_from "d['items'][0]['to']=='0x210'" --addr 0x200
check "macho/sigscan section" "$DYL" sigscan "d['total']>=1" "55 48 89 e5" --section __text
check "macho/slices"        "$DYL" slices    "d['items'][0]['arch']=='x86_64' and d['items'][0]['size']==4150"
check "macho/slice 0"       "$DYL" info      "d['format']=='macho'" --slice 0
check "elf/decompile native" "$ELF" decompile "d['functions'][0]['backend']=='aire-native' and 'aire_entry()' in d['functions'][0]['code'] and 'sub_400220' in d['functions'][0]['code']" --addr 0x400200
check "pe/decompile native" "$PE" decompile "d['functions'][0]['backend']=='aire-native' and '0x14000100f' in d['functions'][0]['code']" --addr 0x140001000
check "elf/decompile grep" "$ELF" decompile "len(d['matches'])>=1 and '400220' in d['matches'][0]['snippet']" --grep sub_400220

# --- negatives / CLI contract ----------------------------------------------
if "$AIRE" "$ELF" info --slice 0 >/dev/null 2>&1; then
  fail "--slice on a non-Mach-O is rejected"
else
  pass "--slice on a non-Mach-O is rejected"
fi
if "$AIRE" "$ELF" strings --profile triage >/dev/null 2>&1; then
  fail "triage profile rejects listing ops"
else
  pass "triage profile rejects listing ops"
fi
if "$AIRE" "$ELF" info --bogus-flag >/dev/null 2>&1; then
  fail "unknown flag exits non-zero"
else
  pass "unknown flag exits non-zero"
fi

# --- rename sidecar persistence ----------------------------------------------
if "$AIRE" "$ELF" rename --addr 0x400220 --name renamed_helper --json >/dev/null 2>&1; then
  pass "rename op writes sidecar"
else
  fail "rename op"
fi
check "rename persists into functions" "$ELF" functions \
  "any(f['addr']=='0x400220' and f['name']=='renamed_helper' for f in d['items'])"
check "rename annotates disasm" "$ELF" disasm \
  "any(i['target_name']=='renamed_helper' for i in d['instructions'])" --addr 0x400200 --len 16
if "$AIRE" "$ELF" comment --addr 0x400204 --name "call helper here" --json >/dev/null 2>&1; then
  pass "comment op writes sidecar"
else
  fail "comment op"
fi
check "comment shows in disasm" "$ELF" disasm \
  "any(i['comment']=='call helper here' for i in d['instructions'])" --addr 0x400200 --len 16
rm -f "$ELF.aire.json"

# --- MCP --------------------------------------------------------------------
MCP=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"survey","arguments":{"path":"'"$PE"'"}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xrefs_to","arguments":{"path":"'"$ELF"'"}}}' \
  | "$AIRE" mcp 2>/dev/null)
if printf '%s' "$MCP" | python3 -c '
import json,sys
m=[json.loads(l) for l in sys.stdin if l.strip()]
tools=m[1]["result"]["tools"]
assert len(tools)==24, len(tools)
assert m[3]["error"]["code"]==-32601
assert m[4]["error"]["code"]==-32602  # xrefs_to without addr
d=json.loads(m[2]["result"]["content"][0]["text"])
assert d["info"]["format"]=="pe" and d["counts"]["functions"]==1, d
' 2>/dev/null; then
  pass "mcp: 24 tools, schema params, tool call, -32601, -32602"
else
  fail "mcp contract"
fi

printf '\nchecks: %d  failed: %d\n' "$checks" "$fails"
[ "$fails" -eq 0 ]
