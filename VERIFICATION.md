# Verification — aire

Everything below was run in this repository on this machine:
Zig 0.17.1, ReleaseFast, libcapstone 5.0.9, rizin 0.7.3 + rz-ghidra.

Reproduce the whole functional surface with one command:

```
zig build test                 # 65/65 unit tests, leak-checked
zig build -Doptimize=ReleaseFast
./scripts/ci.sh                # 52 checks on generated fixtures, exits 0
./scripts/smoke.sh             # 27 more checks against real binaries
```

Fixture paths used by `scripts/smoke.sh` (all present on this machine):

| format | file | size |
|---|---|---|
| ELF | `/bin/ls` | 154 456 |
| PE | `tauri-app.exe` (sample) | 15 667 712 |
| Mach-O | `libmd.dylib` | 40 656 |

## 1. Build and tests

```
$ zig build test --summary all
Build Summary: 3/3 steps succeeded; 65/65 tests passed
```

Test coverage by area: ELF (DT_NEEDED grouping, RELA kinds, eh_frame_hdr
recovery, arch map, section-less file), PE (delay imports, forwarder, reloc
block, TLS, CLR, overlay), Mach-O (export trie, chained imports, fat slices,
`parseSlice`, truncated trie), disasm (branch targets per arch, skipdata,
four-arch open, function-bounded), scan (AArch64 xrefs, sentinel truncation,
nibble wildcards, section filter, prologue discovery, UTF-16 dedupe), core
(envelope byte cap, `total_lower_bound`, rebase, hexdump, arch aliases,
function merge), MCP (handshake, error codes). Allocation tests: 0 leaks.

## 2. Formats, measured

| file | format | arch | sections | imports (modules/syms) | exports | functions | relocs |
|---|---|---|---|---|---|---|---|
| `/bin/ls` | elf | x86_64 | 29 | 2 / 113 | 15 | 317 | 339 |
| `tauri-app.exe` | pe | x86_64 | 6 | 28 / — | 0 | 17 589 | 25 141 |
| `libmd.dylib` | macho | x86_64 | 10 | 2 / — | 51 | 121 | 0 |

`/bin/ls` is stripped (`flags.is_stripped: true`); its 317 functions come from
`.eh_frame_hdr`, not from a symbol table. Its imports are grouped under
`libc.so.6` (107 symbols) and a `<undefined>` bucket (6 symbols with no
`gnu.version` node: weak/`__gmon_start__`-style entries the loader resolves from
any needed library). Its relocations are `relative` (220), `jump_slot` (105),
`glob_dat` (8), `copy` (6).

`tauri-app.exe` reports `has_tls: true`, `has_debug: true`, `has_relocs: true`,
25 141 `abs64` relocations, and every `.pdata` function named `sub_<hex>`.

`libmd.dylib` exports 51 symbols through the export trie and groups its 2
import modules by `LC_LOAD_DYLIB`; `slices` reports one x86_64 slice and
`overlay_size` is 0 (the old section-based measure wrongly reported the
`__LINKEDIT` payload as overlay).

## 3. Operations (all 22)

* `info` — identity + `flags` + `slices`/`relocs` counts.
* `sections` — VA, vsize, file offset, raw size, rights, entropy.
* `imports` — PE/ELF/Mach-O, grouped by real module name.
* `exports` — VA + ordinal; PE forwarders carry `va: "0x0"` and a `DLL.Func`
  name (verified on wine `kernel32.dll`: 103 forwarders).
* `functions` — exports + `.pdata` (PE), symtab or `.eh_frame_hdr` (ELF),
  `LC_SYMTAB` + export trie (Mach-O).
* `strings` — ASCII and UTF-16LE, `--min`, `--section`.
* `disasm` — Capstone, branch `target`, `--skipdata`.
* `sigscan` — `??` and nibble wildcards, `--rip`, `--unique`, `--section`.
* `survey` — info + sections with entropy + counts + top strings.
* `xrefs_to` — direct refs to a VA, paged with `offset`/`limit`.
* `xrefs_from` — direct refs made by a body; span from the function size.
* `find_funcs` — prologue discovery merged with symbol functions, corroborated by direct call targets in exec maps (finds prologue-less leaf functions).
* `relocs` — addr, stable kind tag, symbol, addend.
* `slices` — fat Mach-O slice table.
* `bytes` — hex dump at a VA, 16-byte rows, ASCII column.
* `entry` — disassembly at the entrypoint.
* `decompile` — dossier; body from the native x86/x86_64 lifter (`kind: "native"`, `backend: "aire-native"`) when the arch allows, else rizin+rz-ghidra (`pdg`, `pdf` fallback).
* `cfg` — basic blocks of the function at `--addr` from the Capstone decode: `start/end/insns/term/reachable/indirect/succ/pred/ext_succ/calls` per block; `has_indirect` when a terminator's target is not in the instruction. Byte-capped like every op (`truncated` when blocks were dropped).
* `callgraph` — BFS from `--addr` over direct callees (`callees` per node) or, with `--reverse`, over containing functions of direct callers (`callers` per node). `--depth 0` means unlimited up to `--max-funcs` (default 64).
* `rename` — persist a display name for `--addr` in `<path>.aire.json` (sha256-bound; applied on open, so names survive across calls/sessions). Atomic tmp+rename. Sidecar names feed disasm annotations and decompile headers.
* `comment` — persist a comment for `--addr` in the same sidecar (`comments` section); disasm shows it on that instruction (`comment` field / `// text`).
* `decrypt_strings` — static hunt for single-byte-encrypted strings (xor and additive ciphers): keys scored by vowel/letter-weighted printable fraction over up to 4 windows per map, preselected, verified by vowel-rich run totals, then full-scanned. Cipher-zero bytes break runs (zero padding decrypts to a printable key byte). Multi-byte/rolling keys are out of scope and degrade to no hits.
* `strings --grep TEXT` — substring filter over hit text (applied before pagination). `disasm` annotates every instruction with `target_name` and, for RIP-relative operands, `ref_addr/ref_name/ref_string`.

Example output shapes:

```
$ aire /bin/ls bytes --addr 0x0 --len 32
00000000  7f 45 4c 46 02 01 01 00  00 00 00 00 00 00 00 00  |.ELF............|
00000010  03 00 3e 00 01 00 00 00  10 63 00 00 00 00 00 00  |..>......c......|

$ aire /tmp/libmd.dylib info --json | jq '.flags'
{"is_dll":true,"is_dotnet":false,"is_stripped":false,"has_tls":false,
 "has_relocs":false,"has_signature":true,"has_debug":false,"packed_hint":false,
 "forwarded_exports":0,"delay_imports":0,"overlay_size":0,"checksum":0}
```

## 4. Architectures

Disassembly: x86 (32), x86_64, arm/A32 (LE and BE), Thumb, aarch64,
mips/mips64 (LE and BE), ppc/ppc64 (LE and BE), riscv32/riscv64, s390x,
sparc/sparcv9. Every other `Arch` value returns `UnsupportedArch`.

Parsers set the arch from the container header: PE machine, ELF `e_machine`
plus `EI_DATA`/class, Mach-O cputype/cpusubtype (arm64e folds into aarch64).

Xrefs decode: x86 (`E8/E9/EB/70-7F/0F 80-8F`), AArch64 (`B/BL imm26`,
`B.cond imm19`, `CBZ/CBNZ imm19`, `ADRP+ADD`, `LDR` literal), A32 (`B/BL`
imm24, `pc+8`), Thumb (16-bit `B`/`B.cond`, 32-bit `B.W`/`B.cond.W`/`BL`/`BLX`,
walked as a halfword stream with the 32-bit prefix widening the step to 4).
16-bit x86 mode is deliberately absent.

## 5. Caps and bounds

Every loop over file bytes is bounded:

| site | cap |
|---|---|
| PE descriptors (normal / delay) | 4096 / 4096 |
| PE symbols per module | 5 000 returned, 100 000 walked |
| PE exports | 1 000 000 |
| PE relocations | 2 000 000 |
| PE TLS callbacks | 64 |
| ELF modules / undefined syms | 4096 / 200 000 |
| ELF relocations | 1 000 000 |
| ELF eh_frame functions | 2 000 000 |
| Mach-O trie depth / nodes | 64 / 2 000 000 |
| Mach-O chained imports | 100 000 |
| disasm instructions / range | 100 000 / 1 MiB |
| skipdata consecutive bytes | 4096 |
| sigscan pattern / matches | 4096 B / 100 000 |
| xrefs per scan | 100 000 |
| `bytes` per request | 1 MiB |
| every JSON response | 131 072 bytes |

A corrupt or truncated file produces fewer entries or a format error; it does
not hang, over-read or OOM. `zig build test` runs with the safe allocator, so
leaks and out-of-bounds access fail the suite.

## 6. CLI and MCP contract

* `--profile triage` is a whitelist (`info`, `survey`); any other op exits 2.
* Unknown `--arch` exits 2 with the name echoed; unknown `--flag` exits 1.
* `--slice` on a non-Mach-O file exits 2 with an explicit message.
* CLI `--json` and MCP `tools/call` return byte-identical payloads.
* MCP: `initialize`, `ping`, `tools/list` (22 tools), `tools/call`,
  `resources/list`, `resources/templates/list`, `prompts/list`,
  `notifications/*` no-ops. Errors: `-32700` parse, `-32601` unknown tool or
  method, `-32602` bad params, `-32001` file/parse/backend failure.

## 7. Speed (ReleaseFast, median of 5–7 runs)

| case | median |
|---|---|
| startup + `info` on `/bin/ls` | 2.1 ms |
| `survey` on `/bin/ls` | 2.7 ms |
| `functions` on `/bin/ls` (317) | 2.1 ms |
| `find_funcs` on `/bin/ls` | 3.7 ms |
| `xrefs_to` on `/bin/ls` | 2.0 ms |
| `bytes` 4096 B on `/bin/ls` | 2.0 ms |
| `info` on 15 MB PE | 26.1 ms |
| `survey` on 15 MB PE | 93 ms |
| `strings` on 15 MB PE | 89 ms (branchless scan; text mode renders the computed JSON page instead of rescanning) |
| MCP session repeats (same 15 MB PE, `scripts/mcp_bench.py`) | survey #2 5 ms, strings ~0.1 ms, xrefs_to ~0.1 ms, callgraph reverse depth 2 ~0.2 ms after a one-time ~130 ms xref-index build |
| `functions` on 15 MB PE (17 589) | 26.6 ms |
| `cfg` on one function (/bin/ls, process total) | 2.0 ms |
| `relocs` on 15 MB PE (25 141) | 25.3 ms |
| `info` on 40 KB dylib | 1.9 ms |
| `decompile` one function on `/bin/ls` (native) | 0.003 s |
| `decompile` one function on the 15 MB PE (native) | 0.05 s |
| `decompile` via rizin fallback (previous engine, same calls) | 0.52 s / 1.59 s |

## 8. Known limits

* `xrefs_*` to-direction are byte scans, not a CFG: data inside `r-x` sections can produce
  false positives; alignment is not tracked. `xrefs_from` is exact-decode for
  x86/x86_64/AArch64/ARM/ARM64BE (Capstone boundaries + RIP-relative data refs on
  x86/x86_64) and falls back to the byte scan for Thumb and decode failures.
* Thumb xrefs decode the branch forms only; `IT` blocks and `cbz`/`cbnz`
  (register targets) are not evaluated. x86 16-bit mode has no `Arch` variant.
* `find_funcs` matches known prologues, corroborated by direct call targets
  (prologue-less leaves are found when called directly); indirect-only
  callees are still missed and data can produce hits. It never overwrites a symbol name.
* `--section` filters `strings` and `sigscan`; other ops ignore it.
* Native decompile covers x86/x86_64 integer code only: forward conditional branches with a
  single incoming edge are structured into `if (!(cond)) { ... }` and `if/else` diamonds, but
  there is no rotated-loop recovery (entry jumps to the tail condition; shared/multi-edge heads stay goto), no type inference, no FP/SIMD semantics, partial-register writes collapse to the full register, unrecognised instructions become comments, and functions containing an indirect jump (jump tables) keep every block instead of pruning unreachable ones. Other arches fall back to `rizin`, which needs to be in PATH; without `rz-ghidra` it falls back to
  `pdf`, without rizin the op fails with `-32001`. Time-boxed at 12 s + 2 s per
  function, 90 s ceiling.
* PE delay-load modules are listed separately from normal imports, not merged.
* `.NET` metadata is detected, not parsed.

## 9. Self-contained corpus

`scripts/fixtures.py` writes three minimal but valid samples, and
`scripts/ci.sh` asserts the facts the generator chose — so correctness is
checkable on a machine with no binaries at all:

| file | bytes | what it exercises |
|---|---|---|
| `sample.elf` | 1 664 | PT_LOAD, 11 sections, `.dynamic`/`DT_NEEDED`, `.dynsym` + `.gnu.version_r`, `.symtab`, `.rela.dyn`, `.shstrtab` |
| `sample.exe` | 1 534 | PE32+, export directory, import descriptor + ILT/IAT, DIR64 base reloc |
| `sample.dylib` | 4 150 | `__TEXT`/`__LINKEDIT`, `LC_SYMTAB`, `LC_LOAD_DYLIB`, undefined nlist import |

Measured run (this machine, ReleaseFast):

```
$ ./scripts/ci.sh
ok   unit tests
ok   elf/imports by DT_NEEDED
ok   elf/relocs kind
ok   elf/xrefs_to
ok   pe/exports
ok   macho/imports by dylib
ok   mcp: 22 tools, tool call, -32601, -32602
checks: 42  failed: 0
```

Writing the corpus found two real parser bugs, both fixed: Mach-O undefined
symbols were only recognised when `n_type` was exactly `0` (linkers set
`N_UNDF|N_EXT`, so imports were dropped from `.symtab`), and PE `.pdata`
entries had empty names. `--section` now also accepts a bare Mach-O section
name (`__text` for `__TEXT/__text`).

Real-world check (2026-12-12, Windows partition `C:\pts`): the 28 MB
`Potassium.exe` (71 455 `.pdata` functions) surveys in 0.18 s and its functions
decompile natively in ~0.05-0.1 s each; `bin\Potassium.dll` carries an
XOR-encrypted import directory on disk (key `0xc4c4c4c4` visible in the
poison descriptor fields), which used to abort the whole parse with
`BadFormat`. Unresolvable import/export entries are now skipped per record,
so the DLL parses (11 181 functions, imports reported empty) instead of
being rejected outright.
