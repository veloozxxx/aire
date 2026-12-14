# aire-only RE workflow — examples

A complete reverse-engineering project done with `aire` alone: workspace
search (`ws`) → scripted triage (`script`) → a debugger session (`dbg`) →
agent access (`mcp`). No python, no bash glue, no `jq` — every step below is
one `aire` invocation with its real current CLI.

## Files

| file | what it is |
|---|---|
| `triage.aire` | script: `info`, `survey --json`, `functions`, `imports`, `find_text` API hunt, `find_bytes` stub AOB, `entry` |
| `hunt.aire` | script: `sigscan`, `xrefs_to`/`xrefs_from`, `cfg`, `decompile`, `rename`+`comment` sidecar on one function address |
| `dbg-session.txt` | `aire dbg` command file (`-x`): `break main`, `run`, `info registers`, `x/4xw $rip`, `disas $rip 5`, `stepi`, `kill`, `quit` |

Build/air path used below (from the repo root): `zig build -Doptimize=ReleaseFast`
puts the binary at `zig-out/bin/aire`. If `aire` is on your `PATH`, drop the
`./zig-out/bin/` prefix.

## Placeholders

Values in `<...>` are yours to fill. Everything else is literal.

| placeholder | meaning |
|---|---|
| `<dir>` | directory tree to search with `aire ws` |
| `<target>` | single binary file (PE / ELF / Mach-O) |
| `<addr>` | a linked VA, e.g. `0x15610` |
| `<pattern>` | AOB pattern, e.g. `"48 8B ??"` (`??` and nibble wildcards like `4?`) |
| `<text>` | literal text to search for, e.g. `"VirtualAlloc"` |
| `<name>` | a function name to persist in the sidecar |
| `<pid>` | a live process id (`aire dbg attach <pid>`) |

## Step 1 — `ws`: search the whole tree first

`aire ws <dir> <op> [flags]` fans `find_bytes` / `find_text` / `strings` /
`survey` over every regular file under `<dir>` (parallel, sorted output,
`--limit` / `--max-files` / `--threads` / `--ext .so,.dll` caps). `find_*`
treat every file as raw bytes (binaries, dumps, non-loadable files);
`strings`/`survey` parse PE/ELF/Mach-O and skip the rest.

```bash
./zig-out/bin/aire ws <dir> find_bytes "48 8B ??" --limit 50
./zig-out/bin/aire ws <dir> find_text "/decrypt" --ignore-case
./zig-out/bin/aire ws <dir> strings "http" --json
./zig-out/bin/aire ws <dir> survey            # one line per parseable binary
./zig-out/bin/aire ws <dir> find_text "<text>" --ext .so,.dll --max-files 1000
```

Exit this step with a short list of candidate files. Then triage one at a time.

## Step 2 — `script`: triage and hunt, repeatably

Script language (from `src/script.zig`): `file <path>`, `let NAME = <expr>`,
`set <flags...>`, any op line, `cd`, `pwd`, `echo <text...>`, `!shell cmd...`
(escape hatch), `exit [code]`. `$NAME` / `${NAME}` substitute everywhere;
command-line `key=value` args seed variables. Errors never abort the script:
a failing line prints `error: ...` to stderr and execution continues.
There is no `ws` command inside scripts — tree search stays on the CLI above
(or use `!shell`).

```bash
# the two project scripts
./zig-out/bin/aire script examples/triage.aire TARGET=<target>
./zig-out/bin/aire script examples/hunt.aire TARGET=<target> FUNC=<addr>

# /bin/ls spelled out
./zig-out/bin/aire script examples/triage.aire TARGET=/bin/ls
./zig-out/bin/aire script examples/hunt.aire TARGET=/bin/ls FUNC=0x4020

# same triage as -c lines (no file): each 'line' is one script line
./zig-out/bin/aire script -c 'file /bin/ls' -c 'info' -c 'survey --json'

# stdin form
printf 'file /bin/ls\ninfo\n' | ./zig-out/bin/aire script --stdin
```

`triage.aire` runs: `info` (format/arch/entrypoint/sha256/flags) →
`survey --json` (one-shot: info + sections + strings + counts) →
`functions --limit 20` → `imports --limit 50` → `find_text` for
`VirtualAlloc`, `CreateRemoteThread`, `WriteProcessMemory`,
`NtQueryInformationProcess` → `find_bytes "31 c0 c3"` (the `xor eax,eax; ret`
stub) → `entry`.

`hunt.aire` runs on one address (`FUNC=`, from `functions` output):
`sigscan "31 c0 c3"` → `xrefs_to --addr $FUNC` / `xrefs_from --addr $FUNC` →
`cfg --addr $FUNC` → `decompile --addr $FUNC --depth 1 --max-funcs 4` →
`rename --addr $FUNC --name <name>` and `comment --addr $FUNC --name "<text>"`.
`rename`/`comment` persist to `<target>.aire.json` next to the binary
(sha256-bound; a stale sidecar for a changed file is ignored) and are
re-applied on every later open. The directory next to the binary must be
writable, so `hunt.aire` stages a byte-identical copy at
`/tmp/aire-hunt-target` (`!shell cp`, same sha256 and VAs) and annotates
the copy — never a read-only install dir like `/bin`.

### Single-file ops used across the workflow

```bash
./zig-out/bin/aire <target> info --json
./zig-out/bin/aire <target> survey --json
./zig-out/bin/aire <target> sections
./zig-out/bin/aire <target> imports --json
./zig-out/bin/aire <target> exports --json
./zig-out/bin/aire <target> functions --limit 20
./zig-out/bin/aire <target> find_funcs --limit 20     # stripped-binary recovery
./zig-out/bin/aire <target> strings --limit 100 --min 8 --section .rodata
./zig-out/bin/aire <target> find_text "<text>" --limit 5
./zig-out/bin/aire <target> find_bytes "<pattern>" --limit 5
./zig-out/bin/aire <target> sigscan "31 e? 49 89 d1" --unique --rip 3
./zig-out/bin/aire <target> xrefs_to --addr <addr> --limit 20
./zig-out/bin/aire <target> xrefs_from --addr <addr>
./zig-out/bin/aire <target> cfg --addr <addr>
./zig-out/bin/aire <target> callgraph --addr <addr> --depth 2
./zig-out/bin/aire <target> decompile --addr <addr>
./zig-out/bin/aire <target> decompile --addr <addr> --depth 2 --max-funcs 12
./zig-out/bin/aire <target> disasm --addr <addr> --len 64 --skipdata
./zig-out/bin/aire <target> bytes --addr <addr> --len 32
./zig-out/bin/aire <target> entry --json
./zig-out/bin/aire <target> rename --addr <addr> --name <name>
./zig-out/bin/aire <target> comment --addr <addr> --name "<text>"
```

Flags (CLI and scripts alike): `--json --offset N --limit N --min N
--addr 0x.. --len N --max-insns N --pattern "..." --rip N --unique
--ignore-case --base 0x.. --arch NAME --section NAME --slice N --skipdata
--profile readonly|triage`. `--profile triage` is a whitelist: only `info`
and `survey` run, everything else is rejected. `--base` rebases a dump
linked at 0; `--slice N` picks a fat Mach-O slice. JSON addresses are hex
strings, paged ops use the `{items,total,offset,returned,truncated,
next_offset}` envelope, and every response is capped at 128 KiB.

## Step 3 — `dbg`: confirm at runtime

`aire dbg` is a native Linux x86_64 ptrace debugger in the GDB shape
(int3 breakpoints, PIE slide from `/proc/<pid>/maps`, live-memory
disassembly). Commands: `run continue stepi nexti finish jump break tbreak
delete disable enable info registers|breakpoints|functions print x disas
set $reg kill attach detach file xrefs_to cfg callgraph decompile help quit`.

```bash
./zig-out/bin/aire dbg -x examples/dbg-session.txt <target>
./zig-out/bin/aire dbg --batch -x examples/dbg-session.txt <target>
./zig-out/bin/aire <target> dbg -x examples/dbg-session.txt
./zig-out/bin/aire dbg --batch -ex "break main" -ex run -ex "print \$rip" <target>
./zig-out/bin/aire dbg --batch -ex "break *<addr>" -ex run -ex stepi -ex "x/4xw \$rip" <target>
```

`dbg-session.txt` assumes a `main` symbol (unstripped target, `-O0` is fine);
on a stripped binary use `break *<addr>` with a linked VA from the
`triage`/`hunt` output instead. Single-quote the `-ex` strings so the shell
does not eat `$rip`. Inferior args go after `--`/`--args`:
`aire dbg --batch -ex run -- <target> <inferior-arg>...`. Out of scope for
aire dbg: threads, watchpoints, DWARF variables — use `/usr/sbin/gdb` for those.

## Step 4 — `mcp`: hand the same ops to an agent

`aire mcp` speaks JSON-RPC 2.0 over stdio, one message per line: `initialize`,
`notifications/initialized`, `ping`, `tools/list` (24 tools),
`tools/call` (every op above, same params as the CLI flags; the last parsed
binary is cached in-process). `tools/call` and CLI `--json` return
byte-identical payloads. Errors: `-32700` parse, `-32600` invalid request,
`-32601` unknown method, `-32602` bad params, `-32001` backend failure.

Handshake smoke (verbatim from the project README):

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"survey","arguments":{"path":"/bin/ls"}}}' \
 | ./zig-out/bin/aire mcp
```

## End-to-end on /bin/ls

```bash
./zig-out/bin/aire ws /usr/bin find_text "malloc" --limit 5
./zig-out/bin/aire script examples/triage.aire TARGET=/bin/ls
./zig-out/bin/aire script examples/hunt.aire TARGET=/bin/ls FUNC=0x4020
./zig-out/bin/aire /tmp/ex_inf dbg -x examples/dbg-session.txt   # needs a main-bearing target, see below
```

No `/bin/ls` `main`? `/bin/ls` is stripped, so `break main` will not resolve
there. Build a tiny inferior just to exercise `dbg-session.txt` (this `cc`
step only manufactures a target; the RE steps stay aire-only):

```bash
printf 'int main(void){return 42;}\n' > /tmp/ex_inf.c
cc -O0 -o /tmp/ex_inf /tmp/ex_inf.c
timeout 30 ./zig-out/bin/aire dbg -x examples/dbg-session.txt /tmp/ex_inf
```

## Smoke-verifying these examples

```bash
zig build -Doptimize=ReleaseFast
timeout 30 ./zig-out/bin/aire script examples/triage.aire TARGET=/bin/ls
timeout 30 ./zig-out/bin/aire script examples/hunt.aire TARGET=/bin/ls FUNC=0x4020
timeout 30 ./zig-out/bin/aire dbg -x examples/dbg-session.txt /tmp/ex_inf
```

(hunt stages its working copy at `/tmp/aire-hunt-target`, so its
`rename`/`comment` lines print a JSON receipt naming
`/tmp/aire-hunt-target.aire.json` even when `TARGET=/bin/ls`.)
