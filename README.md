# aire

Static binary analysis: PE / ELF / Mach-O parsing,
disassembly, strings, entropy, sigscan, xrefs, survey, and decompilation.
One binary, two fronts: CLI and MCP over stdio. Zero Zig dependencies
(Capstone is reached through a thin C shim).

## Build

```bash
zig build -Doptimize=ReleaseFast
# binary: zig-out/bin/aire
zig build test                    # 65 unit tests
scripts/ci.sh                     # self-contained: builds fixtures + 54 checks
scripts/dbg-smoke.sh              # debugger integration: breakpoints, regs, disas, examine
scripts/bench.sh                  # aire vs grep on a fixed corpus (hit counts must agree)
scripts/smoke.sh                  # optional: same checks against real samples on disk
```

Requirements: Zig 0.17.1, `libcapstone.so.5` (`-lcapstone`), libc.
`decompile` uses only built-in lifters (`src/native_decompile.zig`, in-process, no subprocess of any kind): x86/x86_64 full subset, an AArch64 subset (prologue/epilogue, calls, branches, loads/stores, arithmetic, conditional select), and an ARM32/A32 subset (push/pop lists, calls, cond-suffixed branches/data ops, loads/stores, arithmetic). Other architectures and undecodable entries report `kind: "unavailable"`. Engine limits are listed under Known limits in `VERIFICATION.md`.

## CLI

```
aire <file> <op> [flags]
aire mcp                          # MCP JSON-RPC server over stdio
aire dbg [--batch] [-ex CMD]... <file> [inferior args]   # native ptrace debugger (GDB-shaped)
aire <file> dbg ...
aire script <scriptfile> [k=v...]                        # batch RE scripts (no python/bash glue)
aire ws <dir> find_bytes|find_text|strings|survey        # parallel search over a whole tree
aire shell [file]                                     # interactive RE session (open/ls/cd/cat + all ops)
```

| op | purpose |
|---|---|
| `info` | format, arch, load base, entrypoint, sha256, counts, `flags`, slice/reloc counts |
| `sections` | sections/segments: VA, sizes, file offset, rights, entropy |
| `imports` | import modules with symbols (name/ordinal/IAT); ELF groups by `DT_NEEDED` |
| `exports` | exported symbols with VA (PE forwarders carry `va: 0`, name `DLL.Func`) |
| `functions` | function symbols with address and size (PE: exports + `.pdata`; ELF: symtab or `.eh_frame_hdr`) |
| `strings` | printable ASCII/UTF-16LE strings with min length, `--section` filter |
| `disasm` | linear disassembly at a VA, branch `target`, `--skipdata` |
| `sigscan` | AOB scan, `??` and nibble wildcards (`4?`), RIP resolve, `--unique`, `--section` |
| `survey` | one-shot triage: info + sections + strings + counts |
| `xrefs_to` | direct call/jmp/rip references to an address (x86, ARM, AArch64) |
| `xrefs_from` | direct references made by the body at an address |
| `find_funcs` | prologue-based function discovery merged with symbol functions |
| `relocs` | relocation sites: addr, kind tag, symbol, addend |
| `slices` | container slices (fat Mach-O): arch, file offset, size, cputype |
| `bytes` | hex dump at a VA (default 64, cap 1 MiB) |
| `entry` | disassembly at the entrypoint |
| `cfg` | control-flow graph of the function at `--addr`: basic blocks with succ/pred edges, external branch targets, per-block direct calls, reachability |
| `callgraph` | BFS call graph from `--addr` over callees (or callers with `--reverse`): nodes with name/depth/edges |
| `rename` | persist a name for `--addr` in `<path>.aire.json` (sha256-bound sidecar, applied on open) |
| `comment` | persist a comment for `--addr` in the same sidecar; shown by disasm on that instruction |
| `decrypt_strings` | static hunt for single-byte-encrypted strings (xor/additive): key scoring per window, vowel-rich run verification |
| `decompile` | function dossier (built-in native lifters: x86/x86_64 + AArch64 + ARM32 subsets): callees, callers, grep |
| `find_bytes` | raw AOB search over the whole file (headers/overlay included): `matches` by file `offset` + `addr`/`section` when mapped; pattern `"48 8B ??"` or continuous hex `"488B"` |
| `find_text` | literal text search over the whole raw file (overlaps included); `--ignore-case` folds ASCII case |

Flags: `--json --offset N --limit N --min N --addr 0x.. --len N
--max-insns N --pattern "48 8B ??" --rip N --unique --profile triage|readonly
--base 0x.. --arch NAME --section NAME --slice N --skipdata`.

`--base` rebases the image (maps, sections, entrypoint, exports, functions,
relocs, IAT) so a dump linked at 0 can be analysed. `--arch` overrides the
disassembly arch only (`amd64`, `x64`, `i386`, `arm64`, `thumb`, ...).
`--profile triage` is a whitelist: only `info` and `survey`, everything else is
rejected; `readonly` is the default and allows every op (all are read-only).

Architectures: x86, x86_64, arm/A32 (LE/BE, Thumb disassembly), aarch64,
mips/mips64 (LE/BE), ppc/ppc64 (LE/BE), riscv32/riscv64, s390x, sparc/sparcv9.

Examples:

```bash
aire /bin/ls info --json
aire /bin/ls imports --json                     # grouped by DT_NEEDED library
aire /bin/ls relocs --limit 20 --json
aire /bin/ls find_funcs --limit 20              # stripped-binary recovery
aire /bin/ls bytes --addr 0x0 --len 32
aire /bin/ls entry --json
aire /bin/ls strings --limit 100 --min 8 --section .rodata
aire /bin/ls disasm --addr 0x15610 --len 64 --skipdata
aire /bin/ls sigscan "31 e? 49 89 d1" --unique --rip 3
aire /bin/ls xrefs_to --addr 0x4020 --limit 20
aire /bin/ls xrefs_from --addr 0x4020
aire game.exe info --base 0x140000000            # rebase a dumped image
aire lib.dylib slices --json                     # fat Mach-O
aire lib.dylib info --slice 1                    # parse the arm64 slice
aire /bin/ls decompile --addr 0x15610
aire /bin/ls decompile --addr 0x15610 --depth 2 --max-funcs 12
aire /bin/ls cfg --addr 0x15610 --json            # basic blocks + edges
aire game.exe decompile --grep "InternetOpen" --max-funcs 24
aire game.exe decompile --addr 0x140001000 --name decrypt_payload
aire game.exe survey --json
```

## JSON contract

* `schema_version: 1` on every object.
* Addresses are hex strings (`"0x15610"`); counts and sizes are numbers.
* Paged ops use the envelope
  `{schema_version, items, total, offset, returned, truncated, next_offset}`.
  When the scan stopped early `total_lower_bound: true` says `total` is a floor.
* `disasm` uses `{schema_version, addr, instructions, returned, truncated}`;
  each instruction has `addr, size, bytes, mnemonic, operands, target`.
* `sigscan` pages under the `matches` key with the same envelope fields.
* `bytes` returns `{addr, len, bytes(hex), ascii, next_addr, truncated}`.
* `info` carries `flags`
  `{is_dll,is_dotnet,is_stripped,has_tls,has_relocs,has_signature,has_debug,
  packed_hint,forwarded_exports,delay_imports,overlay_size,checksum}` and the
  `slices`/`relocs` counts.
* Every response is capped at 131072 bytes; the tail is dropped and
  `truncated: true`.
* CLI `--json` and MCP `tools/call` return byte-identical payloads.

## Interactive shell (`aire shell`)

Persistent RE session on one binary: `open`, `close`, `cd`, `ls`,
`cat`, `let` (expressions evaluated), `set <flags>`,
`for`/`while`/`if` blocks with `> ` continuation prompts,
`run <script.aire>`, `!cmd` escape, any op line, `dbg` hint,
`help`. Prompt shows the loaded file;
input lines are appended to `~/.aire_history`. This plus
`aire script` covers the shell/python glue roles.

See `examples/` for a complete aire-only RE project layout
(triage script, hunt script, dbg command file).

## Workspace search (`aire ws`)

Whole-tree search for big projects — parallel (one worker per core,
capped at 16), sorted output, caps everywhere:

```bash
aire ws ~/proj find_bytes "48 8B ??" --limit 50
aire ws ~/proj find_text "/decrypt" --ignore-case
aire ws ~/proj strings "http" --json
aire ws ~/proj survey            # one line per parseable binary
```

`find_*` treats every regular file as raw bytes (binaries, dumps,
non-loadable files). Flags: `--json --limit N --max-files N
--threads N --ext .so,.dll`.

## Scripts (`aire script`)

Line-based batch scripts replace python/bash glue:

```
# triage.aire
let T = /bin/ls
file $T
info
set --json
survey
find_bytes "48 8B 05" --limit 5
echo done $T
```

`file`, `let`/`$VAR` (integer expressions evaluated when they parse),
`for NAME in LO..HI` / `while <expr>` / `if <expr> ... else ... end`
blocks (1M iteration cap), `set <flags>`, any op line, `cd`, `pwd`,
`echo`, `!shell cmd...` (escape hatch), `exit [code]`. Forms: `aire script
f.aire [k=v...]`, `aire script -c 'line' ...`, `aire script --stdin`.

## Debugger (`aire dbg`)

Native Linux x86_64 ptrace debugger in the GDB shape — no external
debugger needed for instruction-level work:

```bash
aire dbg --batch -ex "break main" -ex run -ex "print \$rip" target
aire target dbg -ex "break *0x401000" -ex run -ex stepi -ex "x/4xw \$rip"
```

Commands: `run continue stepi nexti finish jump break tbreak delete
disable enable info registers|threads|breakpoints|functions|line print x disas set
thread <id>
$reg kill attach detach file xrefs_to cfg callgraph decompile help
quit`. Breakpoints are int3 patches, PIE slides are read from
`/proc/<pid>/maps` after exec, disassembly is live memory through the
same capstone shim. `-ex`, `--batch`, `-q`, `--args`, `--` like GDB.
Threads are followed (clone/fork events): `info threads` lists
them, `thread <id>` switches (breakpoints are process-wide int3
patches; registers/memory follow the current thread).
Hardware watchpoints are supported (`watch`/`rwatch`/`awatch`
on DR0-DR3, max 4 enabled, old/new values printed on hit;
`disable`/`enable`/`delete` shared with breakpoints).
DWARF variables and lines (ELF64, DWARF32 v4/v5): `.debug_info`
variables resolve by name in `print`/`watch`, including
`.debug_loclists` (`DW_LLE_*` entries, so optimized-code locations
work) and `.debug_rnglists` scopes. The `.debug_line` row program
backs `info line [addr]` (current PC when omitted) and shows
`file:line` on stops. Still out of scope: DWARF64, split
DWARF/`.dwp`.

## MCP

`aire mcp` speaks JSON-RPC 2.0 over stdin/stdout, one message per line.

* `initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`
* `tools/list` — 24 tools
* `tools/call` — every op above, same params as the CLI flags
* the last parsed binary is cached in-process (validated by path+size+mtime), so paged walks over a large file do not re-parse it per call
* `resources/list`, `resources/templates/list`, `prompts/list` — empty lists
  (advertised in capabilities; no server-side resources exist)

AI agents: read `examples/MCP-AI.md` first - workflow, tool recipes, hard rules.

Errors: `-32700` parse, `-32600` invalid request, `-32601` unknown method,
`-32602` bad params, `-32001` backend failure (file/parse/tool).

Handshake smoke:

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"survey","arguments":{"path":"/bin/ls"}}}' \
 | ./zig-out/bin/aire mcp
```

## Tests

Two layers, no network and no samples required for the first:

* `zig build test` — 65 unit tests on hand-built bytes (every parser, disasm,
  scan, core, cfg, MCP), leak-checked by the safe allocator.
* `scripts/ci.sh` — generates a minimal ELF, PE and Mach-O with
  `scripts/fixtures.py`, then asserts 46 facts the generator decided (entry,
  import module/symbol, export, reloc kind, function name, string, xref, call
  target, cfg blocks/calls, callgraph fwd/rev, slice, MCP protocol). Self-contained: safe for any CI runner.
* `scripts/smoke.sh` — the same shape of checks against real binaries on this
  machine (`/bin/ls`, a 15 MB PE, a signed dylib) when they are present.

## Notes

* Capstone is called through `src/shim.c`: direct Zig `extern fn cs_open`
  segfaults inside libcapstone on this toolchain, the C call path does not.
* `decompile` returns a function dossier:
  `{schema_version, path, addr, depth, requested_max, truncated_graph, functions}`.
  Each entry: `addr, depth, size, name, backend, kind, callers[], callees[],
  code, code_truncated` (bodies over 96 KB are cut and flagged).
  `kind` is `native` (built-in lifter) or `unavailable` (non-x86 arch or
  undecodable body).
  Forward conditional branches whose target label has exactly one incoming
  edge are structured into `if (!(cond)) { ... }` / `if/else` blocks;
  loops, shared labels and jump tables stay as goto (see `VERIFICATION.md`).
  `--depth N` expands direct callees (BFS), `--max-funcs` caps the answer,
  `--callers` resolves callers for every function (root always has them),
  `--name` renames the root before decompiling, `--grep TEXT` with no `--addr`
  searches decompiled bodies of the largest functions and returns
  `{addr, name, size, snippet}` per match.
* The lifter runs in-process with no subprocess and finishes in milliseconds on ordinary functions.
  completed functions are still returned when the box expires.
* Mach-O: thin 32/64 and fat slices (`slices`, `--slice N`); export trie and
  chained fixups are decoded, so stripped dylibs still list exports/imports.
  MH_OBJECT files get rights inferred from section attributes.
* ELF: imports are grouped by `DT_NEEDED` (with `.gnu.version_r` attribution
  when present), relocations come from `.rela/.rel/.relr`, and stripped
  binaries recover function starts from `.eh_frame_hdr` (`sub_<hex>`).
* PE: delay-load imports, export forwarders, `.NET`/TLS/relocation directories,
  overlay and optional-header checksum are reported; `.pdata` entries are named
  `sub_<hex>` so `functions` never emits blank names.
* `xrefs_*` are heuristic byte scans, not a control-flow graph: x86/x86_64,
  AArch64, A32 and Thumb (`B`, `B.cond`, `B.W`, `B.cond.W`, `BL`, `BLX`) are
  decoded. `xrefs_from` is stricter: for x86/x86_64/AArch64/ARM it follows
  Capstone at real instruction boundaries (and reports RIP-relative data
  refs on x86/x86_64), falling back to the byte scan elsewhere. `cfg`
  builds the block graph from the same decode.
* `find_funcs` matches known prologues only (x86_64, aarch64, x86 call
  targets); it can miss
  leaf functions with no frame setup and can add hits in data.

## Measured (ReleaseFast, this machine)

Median of 5–7 runs, ReleaseFast, fixtures described in `VERIFICATION.md`:

| case | time |
|---|---|
| startup + `info` on /bin/ls | ~2 ms |
| `survey` on /bin/ls (154 KB) | ~2.7 ms |
| `functions` on /bin/ls (317) | ~2 ms |
| `find_funcs` on /bin/ls | ~3.7 ms |
| `info` on 15 MB PE | ~26 ms |
| `survey` on 15 MB PE | ~107 ms |
| `functions` on 15 MB PE (17 589) | ~27 ms |
| `relocs` on 15 MB PE (25 141) | ~25 ms |
| `decompile` one function (/bin/ls) | ~0.5 s |
| `decompile` one function (15 MB PE) | ~1.6 s |
| `decompile` dossier, 8 functions, native lifter | milliseconds per function |
