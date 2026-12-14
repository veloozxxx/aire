# AI guide: working with `aire` MCP

You have a native MCP server connected: **aire** (24 tools, started as
`aire mcp`; the binary is whatever path your client config points at).
For reverse-engineering tasks use aire FIRST and by default.
Do not reach for r2/radare2, rizin, Ghidra, objdump, python-capstone
or ad-hoc shell pipelines — aire covers the whole static RE loop in
one binary, faster, with a stable JSON contract.

## The loop (follow in order)

1. `survey {path}` — one-shot triage: format, arch, entrypoint,
   section/import/function counts, flags (packed? stripped? .NET?).
   Start EVERY binary here unless you already know it.
2. `info {path}` — details when survey is not enough.
3. Map the binary:
   - `functions {path, limit}` — named + recovered functions.
   - `imports` / `exports` — who it talks to / what it exposes.
   - `strings {path, min?, section?}` — printable evidence.
   - `find_funcs` — prologue recovery on stripped binaries.
4. Answer questions about code:
   - `disasm {path, addr, len}` — instructions at an address.
   - `entry {path}` — disassembly at the entrypoint.
   - `decompile {path, addr}` — readable C-like body (built-in
     x86/x86_64 lifter, plus AArch64 and ARM32/A32 subsets
     (prologue/epilogue, calls, branches, loads/stores, arithmetic);
     other arches
     return `kind:"unavailable"` — then use `disasm`/`cfg`
     instead, do NOT fall back to rizin).
   - `cfg {path, addr}` — basic blocks + edges of one function.
   - `callgraph {path, addr, depth?, reverse?}` — callees, or
     callers with `reverse:true`.
   - `xrefs_to {path, addr}` / `xrefs_from {path, addr}`.
5. Search bytes:
   - `sigscan {path, pattern, rip?, unique?, section?}` — AOB scan
     inside loadable maps, returns VA (+ optional RIP-resolved).
     Pattern: `"48 8B ??"`, wildcards `??`, nibbles `4?`/`?f`.
   - `find_bytes {path, pattern}` — RAW whole-file search (headers,
     overlay, unmapped bytes too). Use this when sigscan finds
     nothing or you need file offsets. Pattern `"48 8B ??"` or
     continuous hex `"488B"`.
   - `find_text {path, pattern, ignore_case?}` — literal text over
     the raw file, overlaps included.
   - `siggen {path, addr, len?}` — build a signature at an address.
6. Read raw evidence: `bytes {path, addr, len}` (hex dump),
   `relocs`, `slices` (fat Mach-O), `decrypt_strings` (hunts
   single-byte xor/additive-encrypted strings).
7. Persist findings: `rename {path, addr, name}` and
   `comment {path, addr, name}` write `<path>.aire.json` (bound to
   the file sha256). WARNING: the target directory must be
   writable (copy the binary to /tmp first if it is not) — otherwise
   the call fails with WriteFailed. Renames/comments show up in
   `functions`/`disasm` answers automatically.

## Parameter conventions

- `path` (string) is required by every tool.
- Addresses: integer or hex string (`"0x401000"`) — same thing.
- Paged tools take `offset` + `limit` and return the envelope
  `{schema_version:1, items|matches, total, offset, returned,
  truncated, next_offset}`. Page with `offset = next_offset` while
  `truncated` is true. `total_lower_bound:true` means total is a
  floor (scan stopped early).
- Every answer is capped at 128 KiB; if `truncated:true`, narrow
  with `limit`/`section`/`addr` instead of raising limits blindly.
- Errors: `-32601` unknown tool, `-32602` bad/missing params,
  `-32001` backend failure (missing/unparseable file). On
  `-32001`, check the path and file type first (`survey`).

## Fast recipes

- "What does this binary do?" → survey → imports → strings →
  decompile entry/main.
- "Find the decrypt routine" → decrypt_strings → find_text →
  xrefs_to the string/address → decompile the caller.
- "Signature for this function" → siggen at addr → sigscan with
  `unique:true` to verify exactly one match.
- "Who calls X / what does X call?" → xrefs_to / callgraph.
- Big project / many files: MCP is per-file. For trees use the CLI
  from your shell tool: `aire ws <dir> find_bytes "..."`,
  `aire ws <dir> survey`, `aire script <file>.aire`, or an
  interactive session via `aire shell`. Live debugging (x86_64
  Linux): `aire dbg --batch -ex "break main" -ex run <file>` —
  debugging is CLI-only, not part of MCP. In `aire dbg`, DWARF
  variables print/watch by name (`print <var>`, `watch <var>`) and
  `info line [addr]` reports `file:line`.

## Hard rules

- No rizin/radare2/Ghidra/objdump/python RE glue. If aire lacks an
  op, say so and use the closest aire op (`disasm`+`cfg` instead
  of decompile on unsupported arches).
- `decompile` output is a heuristic lifter: trust control flow and
  calls, double-check arithmetic details against `disasm`.
- Never guess addresses: get them from `functions`, `info`
  (entrypoint), `sigscan` resolutions, or `xrefs_*` first.
- Keep answers small: page, don't dump whole binaries into context.
