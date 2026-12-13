# aire — build contract (frozen interfaces)

Read this before touching code. It exists so five agents can work on disjoint
files without stepping on each other.

## What aire is

Static-analysis front-end for reverse engineering: PE / ELF / Mach-O parsing,
disassembly, strings, entropy, AOB sigscan, xrefs, survey, decompile. One binary,
two fronts: CLI and MCP over stdio. Zig 0.17.1, `libcapstone.so.5` through
`src/shim.c`, libc. **No new dependencies. No new build steps.**

## Hard rules

1. **Own only your files.** The list is in your brief. Anything else is read-only.
   Need a change outside your list? Report it, do not make it.
2. `src/model.zig` and `src/fmt.zig` are frozen. Do not edit them.
3. Every read from untrusted input goes through `model.rd16/rd32/rd64/cstrAt`
   or an explicit `off + n <= data.len` check. Every loop over file contents has
   a hard iteration cap. A truncated or corrupted file must return an error,
   never hang, never OOM, never read out of bounds.
4. Tests use `std.testing.allocator` (it fails the run on leaks) and live in your
   own file. `zig build test` must be green before you report.
5. Match the surrounding style: `//!` file header, `///` on public functions,
   comments explain *why*, helpers stay small, no dead code, no unused variables.
6. No `unreachable` on input-derived paths; no `@panic`; no `catch unreachable`
   except on `bufPrint` into a buffer you sized yourself.
7. ASCII in code and comments. No emoji.
8. If a feature cannot be proven correct from the bytes available, leave the
   field at its default and say so in the report — do not guess silently.

## Build

```
zig build test            # unit tests, leak-checked
zig build -Doptimize=ReleaseFast
./zig-out/bin/aire /bin/ls info --json
```

## Frozen model (`src/model.zig`)

```zig
pub const Format = enum { pe, elf, macho };

pub const Arch = enum {
    x86, x86_64, arm, armbe, armthumb, aarch64,
    mips, mips64, mipsel, mipsel64,
    ppc, ppc64, ppcle, ppcle64,
    riscv32, riscv64, s390x, sparc, sparcv9, unknown,
    pub fn bits(self) u8;                  // 32 / 64 / 0
    pub fn byteOrder(self) Endian;         // little unless the name says BE
    pub fn name(self) []const u8;
};

pub const Section = struct { name, va, vsize, file_offset, raw_size, rights: u8, entropy: ?f32 };
pub const Map     = struct { va, mem_size, file_off, file_size, rights: u8 }; // bit0 r, bit1 w, bit2 x
pub const ImportSym    = struct { name: ?[]const u8, ordinal: ?u16 = null, iat_va: u64 = 0 };
pub const ImportModule = struct { dll: []const u8, symbols: []ImportSym };
pub const ExportSym    = struct { name: ?[]const u8, ordinal: u32, va: u64 };
pub const FuncSym      = struct { name: []const u8, addr: u64, size: u64 };
pub const Slice        = struct { arch: Arch, is64: bool, file_off: u64, size: u64,
                                  cputype: u32 = 0, cpusubtype: u32 = 0 };
pub const Reloc        = struct { addr: u64, kind: []const u8, symbol: ?[]const u8 = null,
                                  addend: i64 = 0 };
pub const Flags = struct {
    is_dll, is_dotnet, is_stripped, has_tls, has_relocs: bool,
    has_signature, has_debug, packed_hint: bool,
    forwarded_exports: u32, delay_imports: u32,
    overlay_size: u64, checksum: u32,
};

pub const Binary = struct {
    path, data, format, arch, is64, load_base, entrypoint, sha256,
    maps, sections, imports, exports, functions,
    slices: []const Slice = &.{},     // container slices (fat Mach-O), else empty
    relocs: []const Reloc = &.{},     // relocation sites, else empty
    flags: Flags = .{},
    // methods: offsetToVa, vaToOffset, bytesAt
};
```

`Reloc.kind` is a short stable tag, never a vendor name:
`"abs64" "abs32" "pcrel32" "glob_dat" "jump_slot" "relative" "tls" "copy"
"irelative" "other"`.

`ExportSym.va == 0` with a name containing a dot means a **forwarder**
(`"KERNEL32.Sleep"`): there is no address.

## Conventions for new output

* JSON stays `schema_version: 1`. New fields are additive.
* Addresses are hex strings `"0x..."`. Counts are numbers.
* Paginated ops keep the envelope `{items,total,offset,returned,truncated,next_offset}`
  and the 131072-byte cap. `total` is the true count when known; when the scan
  stopped early set `truncated: true` and add `"total_lower_bound": true`.
* Everything reachable from the CLI must also be reachable from MCP with the
  same parameter names.

## Definition of done for any workstream

* `zig build test` green, no new warnings, no leaks reported.
* At least one new unit test per non-trivial code path you add, built from
  synthetic bytes (no fixtures from outside the repo).
* Ten-line report: what changed, what it now answers correctly, which caps you
  added, and what you deliberately left out.
