#!/usr/bin/env bash
# aire smoke test: real binaries, every front, structural invariants.
# Usage: scripts/smoke.sh [path-to-aire]
# Exits 0 only when every check passes. No external deps beyond python3.
set -uo pipefail

AIRE="${1:-./zig-out/bin/aire}"
PY=python3
fails=0
checks=0

say()  { printf '%s\n' "$*"; }
pass() { checks=$((checks+1)); printf 'ok   %s\n' "$*"; }
fail() { checks=$((checks+1)); fails=$((fails+1)); printf 'FAIL %s\n' "$*"; }

need() { [ -n "$1" ] && [ -f "$1" ] && echo "$1"; }

# --- fixtures ---------------------------------------------------------------
ELF=$(need /bin/ls)
PE=$(need "${AIRE_SMOKE_PE:-}")
DYLIB=$(need "${AIRE_SMOKE_DYLIB:-}")

[ -x "$AIRE" ] || { say "aire binary not found: $AIRE"; exit 2; }
say "aire: $AIRE"
say "elf:  ${ELF:-none}"
say "pe:   ${PE:-none}"
say "macho:${DYLIB:-none}"
say ""

# --- helpers ----------------------------------------------------------------
json_check() { # name, file, op, python-expr (receives d)
  local name="$1" file="$2" op="$3" expr="$4"; shift 4
  local out rc
  out=$("$AIRE" "$file" "$op" "$@" --json 2>&1); rc=$?
  if [ $rc -ne 0 ]; then fail "$name (exit $rc: $(printf '%s' "$out" | head -c 120))"; return; fi
  if printf '%s' "$out" | "$PY" -c "import json,sys;d=json.load(sys.stdin);assert $expr,d" 2>/dev/null; then
    pass "$name"
  else
    fail "$name (invariant: $expr)"
  fi
}

# --- ELF --------------------------------------------------------------------
if [ -n "$ELF" ]; then
  json_check "elf/info" "$ELF" info "d['format']=='elf' and d['entrypoint'].startswith('0x')"
  json_check "elf/imports grouped by DT_NEEDED" "$ELF" imports \
    "d['total']>0 and any('.' in m['dll'] for m in d['items'])"
  json_check "elf/relocs enumerated" "$ELF" relocs "d['total']>0 and d['items'][0]['kind']!=''"
  json_check "elf/functions recovered on stripped" "$ELF" functions \
    "d['total']>0 and d['items'][0]['addr'].startswith('0x')"
  json_check "elf/sigscan nibble wildcard" "$ELF" sigscan "d['total']>0" "31 e?"
  json_check "elf/sigscan section filter" "$ELF" sigscan "d['total']>0" "31 ed" --section .text
  json_check "elf/xrefs_to" "$ELF" xrefs_to "isinstance(d['total'],int)" --addr 0x4020
  json_check "elf/xrefs_from" "$ELF" xrefs_from "isinstance(d['total'],int)" --addr 0x6310
  json_check "elf/find_funcs" "$ELF" find_funcs "d['total']>0 and all(i['name'] for i in d['items'])"
  json_check "elf/bytes" "$ELF" bytes "d['len']==32 and len(d['bytes'])==64" --addr 0x0 --len 32
  json_check "elf/entry" "$ELF" entry "len(d['instructions'])>0"
  json_check "elf/disasm target" "$ELF" disasm \
    "any(i['target'] for i in d['instructions'])" --addr 0x4030 --len 32
  json_check "elf/slices empty" "$ELF" slices "d['total']==0"
  json_check "elf/rebase" "$ELF" info "d['load_base']=='0x400000'" --base 0x400000

  if "$AIRE" "$ELF" strings --profile triage >/dev/null 2>&1; then
    fail "triage rejects listing ops"
  else
    pass "triage rejects listing ops"
  fi
fi

# --- PE ---------------------------------------------------------------------
if [ -n "$PE" ]; then
  json_check "pe/info flags" "$PE" info "d['format']=='pe' and 'has_relocs' in d['flags']"
  json_check "pe/relocs" "$PE" relocs "d['total']>0 and d['items'][0]['kind'] in ('abs64','abs32','other')"
  json_check "pe/functions named" "$PE" functions "d['total']>0 and all(i['name'] for i in d['items'][:50])"
  json_check "pe/imports modules" "$PE" imports "d['total']>0"
  json_check "pe/xrefs_from" "$PE" xrefs_from "d['total']>=1" --addr 0x140001020
fi

# Potassium (C:\pts samples): a DLL whose import directory is XOR-encrypted
# on disk must still parse (descriptors skipped), not die with BadFormat.
POT_EXE=$(need /mnt/win/pts/Potassium.exe)
POT_DLL=$(need /mnt/win/pts/bin/Potassium.dll)
if [ -n "$POT_EXE" ]; then
  json_check "potassium/info" "$POT_EXE" info "d['format']=='pe' and d['functions']>10000"
fi
if [ -n "$POT_DLL" ]; then
  json_check "potassium/dll encrypted imports parse" "$POT_DLL" info "d['format']=='pe' and d['is64'] and d['functions']>1000"
  json_check "potassium/dll decompile native" "$POT_DLL" decompile "d['functions'][0]['backend']=='aire-native'" --addr 0x180001000
fi

# --- Mach-O -----------------------------------------------------------------
if [ -n "$DYLIB" ]; then
  json_check "macho/info" "$DYLIB" info "d['format']=='macho' and d['slices']>=1"
  json_check "macho/exports" "$DYLIB" exports "d['total']>0"
  json_check "macho/imports grouped by dylib" "$DYLIB" imports "d['total']>0"
  json_check "macho/slices" "$DYLIB" slices "d['total']>=1 and d['items'][0]['arch']!='unknown'"
  json_check "macho/slice 0" "$DYLIB" slices "d['total']>=1" --slice 0
  json_check "macho/overlay sane" "$DYLIB" info "d['flags']['overlay_size'] < d['size']"
fi

# --- MCP --------------------------------------------------------------------
TOOLS=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}' \
  | "$AIRE" mcp 2>/dev/null)
if printf '%s' "$TOOLS" | "$PY" -c '
import json,sys
msgs=[json.loads(l) for l in sys.stdin if l.strip()]
tools=msgs[1]["result"]["tools"]
assert len(tools)==22, len(tools)
assert msgs[2]["result"]=={"resources":[]}
assert msgs[3]["error"]["code"]==-32601
names={t["name"] for t in tools}
for t in ("bytes","slices","relocs","entry","xrefs_from","find_funcs"):
    assert t in names, t
for t in tools:
    assert t["inputSchema"]["type"]=="object", t["name"]
' 2>/dev/null; then
  pass "mcp protocol (22 tools, resources, -32601)"
else
  fail "mcp protocol"
fi

# --- summary ----------------------------------------------------------------
say ""
say "checks: $checks  failed: $fails"
[ "$fails" -eq 0 ]
