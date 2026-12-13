//! Core operations shared by CLI and MCP fronts. Every op renders
//! deterministic JSON (schema_version 1) through a page envelope with a
//! hard byte cap; MCP and CLI `--json` are byte-identical for same input.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const disasm_mod = @import("disasm.zig");
const scan = @import("scan.zig");
const native_dec = @import("native_decompile.zig");
const cfg_mod = @import("cfg.zig");

pub const OpError = error{
    UnsupportedArch,
    WriteFailed,
    BadAddress,
    BadSignature,
    InvalidArgument,
    BackendUnavailable,
    NotUnique,
    CapstoneFailed,
    OutOfMemory,
};

pub const Op = enum {
    info,
    sections,
    imports,
    exports,
    functions,
    strings,
    disasm,
    sigscan,
    siggen,
    survey,
    xrefs_to,
    xrefs_from,
    find_funcs,
    decompile,
    bytes,
    slices,
    relocs,
    entry,
    cfg,
    callgraph,
    rename,
    comment,
    decrypt_strings,

    pub fn fromName(name: []const u8) ?Op {
        return std.meta.stringToEnum(Op, name);
    }
};

pub const Profile = enum {
    /// Read-only access, every op allowed. Default for CLI and MCP.
    readonly,
    /// Triage: one survey report with counters, no full listings.
    triage,

    pub fn fromName(name: []const u8) ?Profile {
        return std.meta.stringToEnum(Profile, name);
    }
};

pub const Params = struct {
    profile: Profile = .readonly,
    offset: u64 = 0,
    /// decompile: expand callees up to this depth (0 = only the root).
    depth: u32 = 0,
    /// decompile: hard ceiling on functions in one answer (0 = auto).
    max_funcs: u32 = 0,
    /// decompile: rename the root function before `pdg` (identifier-safe).
    name: ?[]const u8 = null,
    /// decompile: substring search over decompiled bodies.
    grep: ?[]const u8 = null,
    /// decompile: include callers for every function, not only the root.
    callers: bool = false,
    /// callgraph: walk callers instead of callees.
    reverse: bool = false,
    limit: u64 = 100,
    min_len: u64 = 5,
    addr: u64 = 0,
    len: u64 = 64,
    max_insns: u64 = 256,
    pattern: ?[]const u8 = null,
    rip: ?u64 = null,
    unique: bool = false,
    /// Rebase the whole image so a dump linked at 0 becomes analysable.
    base: ?u64 = null,
    /// Disassembly-only arch override; the parser's arch stays authoritative.
    arch: ?model.Arch = null,
    /// strings/sigscan/xrefs: keep only hits inside this section (case-insensitive name).
    section: ?[]const u8 = null,
    /// Mach-O fat: parse this slice index instead of the automatic pick.
    slice: ?u32 = null,
    /// disasm: emit undecodable bytes as `.byte 0xNN` and keep going.
    skipdata: bool = false,
};

/// Byte cap for `bytes`: one hex dump request cannot exceed this.
pub const MAX_BYTES: usize = 1 << 20;

/// Resolve `--arch`/`arch` to a model tag. Accepts the enum names, any case,
/// plus the common aliases llvm/binutils use.
pub fn parseArch(name: []const u8) ?model.Arch {
    const aliases = .{
        .{ "amd64", model.Arch.x86_64 },
        .{ "x64", model.Arch.x86_64 },
        .{ "x86-64", model.Arch.x86_64 },
        .{ "i386", model.Arch.x86 },
        .{ "i686", model.Arch.x86 },
        .{ "arm64", model.Arch.aarch64 },
        .{ "aarch64e", model.Arch.aarch64 },
        .{ "thumb", model.Arch.armthumb },
        .{ "armv7", model.Arch.arm },
    };
    inline for (aliases) |a| {
        if (std.ascii.eqlIgnoreCase(a[0], name)) return a[1];
    }
    inline for (@typeInfo(model.Arch).@"enum".field_names) |fname| {
        if (std.ascii.eqlIgnoreCase(fname, name)) return @field(model.Arch, fname);
    }
    return null;
}

/// Shallow copy of `bin` with every image-relative address shifted by
/// `base - load_base`. Arrays are reallocated on `alloc`; strings, bytes and
/// the rest of the model stay shared with the input.
pub fn rebase(alloc: Allocator, bin: *const Binary, base: u64) !Binary {
    var out = bin.*;
    const delta = base -% bin.load_base;
    out.load_base = base;
    // The entrypoint moves with the image; a zero entrypoint stays zero so
    // `entry` still reports "no entry" instead of disassembling the image base.
    if (bin.entrypoint != 0) out.entrypoint = bin.entrypoint +% delta;

    const maps = try alloc.alloc(model.Map, bin.maps.len);
    for (bin.maps, 0..) |m, i| {
        var mm = m;
        mm.va = m.va +% delta;
        maps[i] = mm;
    }
    out.maps = maps;
    const sections = try alloc.alloc(model.Section, bin.sections.len);
    for (bin.sections, 0..) |s, i| {
        var ss = s;
        ss.va = s.va +% delta;
        sections[i] = ss;
    }
    out.sections = sections;
    const exports = try alloc.alloc(model.ExportSym, bin.exports.len);
    for (bin.exports, 0..) |e, i| {
        var ee = e;
        // A forwarder (`KERNEL32.Sleep`) has no address to move.
        if (e.va != 0) ee.va = e.va +% delta;
        exports[i] = ee;
    }
    out.exports = exports;
    const functions = try alloc.alloc(model.FuncSym, bin.functions.len);
    for (bin.functions, 0..) |f, i| {
        var ff = f;
        ff.addr = f.addr +% delta;
        functions[i] = ff;
    }
    out.functions = functions;
    const relocs = try alloc.alloc(model.Reloc, bin.relocs.len);
    for (bin.relocs, 0..) |r, i| {
        var rr = r;
        rr.addr = r.addr +% delta;
        relocs[i] = rr;
    }
    out.relocs = relocs;
    const imports = try alloc.alloc(model.ImportModule, bin.imports.len);
    for (bin.imports, 0..) |m, i| {
        const syms = try alloc.alloc(model.ImportSym, m.symbols.len);
        for (m.symbols, 0..) |sym, k| {
            var ss = sym;
            if (sym.iat_va != 0) ss.iat_va = sym.iat_va +% delta;
            syms[k] = ss;
        }
        imports[i] = .{ .dll = m.dll, .symbols = syms };
    }
    out.imports = imports;
    return out;
}

pub const BYTE_CAP: usize = 131072;

/// Session-scoped reuse for agent loops over one binary (MCP): a full
/// xref index and the string table, built once, then every `xrefs_to` /
/// caller lookup / strings page is a hashmap hit instead of a fresh scan
/// of every executable map. Allocations use the cache's own allocator
/// (the MCP BinCache arena), never the per-call allocator, and `reset`
/// drops the fields when that arena is recycled for a new binary.
/// The cache is only valid for the exact `Binary` it was built from:
/// callers must not pass it across rebase/slice variants (mcp enforces).
pub const OpCache = struct {
    alloc: Allocator,
    xref_index: ?scan.XrefIndex = null,
    strings: ?[]scan.StringHit = null,
    strings_min: usize = 0,
    comments: ?std.AutoHashMap(u64, []const u8) = null,

    pub fn reset(self: *OpCache) void {
        self.xref_index = null;
        self.strings = null;
        self.strings_min = 0;
        self.comments = null;
    }

    pub fn index(self: *OpCache, bin: *const Binary) !*const scan.XrefIndex {
        if (self.xref_index == null) {
            self.xref_index = try scan.buildXrefIndex(self.alloc, bin);
        }
        return &self.xref_index.?;
    }

    pub fn stringsFor(self: *OpCache, bin: *const Binary, min_len: usize) ![]scan.StringHit {
        if (self.strings == null or self.strings_min != min_len) {
            self.strings = try scan.findStrings(self.alloc, bin, min_len);
            self.strings_min = min_len;
        }
        return self.strings.?;
    }

    pub fn commentsFor(self: *OpCache, io: std.Io, bin: *const Binary) !*const std.AutoHashMap(u64, []const u8) {
        if (self.comments == null) {
            self.comments = try loadSidecarComments(self.alloc, io, bin);
        }
        return &self.comments.?;
    }
};

const W = std.Io.Writer.Allocating;

/// IDA-style persistent names/comments live in a sidecar next to the
/// binary: `<path>.aire.json` = `{sha256, names:{addr:name}}`. The sha256
/// binding makes a stale sidecar (binary replaced under it) inert instead
/// of misattributing names. Load failures degrade to "no sidecar".
fn sidecarPath(alloc: Allocator, bin: *const Binary) ![:0]u8 {
    return alloc.printSentinel("{s}.aire.json", .{bin.path}, 0);
}

fn loadSidecarNames(alloc: Allocator, io: std.Io, bin: *const Binary) !std.AutoHashMap(u64, []const u8) {
    return loadSidecarSection(alloc, io, bin, "names");
}

fn loadSidecarComments(alloc: Allocator, io: std.Io, bin: *const Binary) !std.AutoHashMap(u64, []const u8) {
    return loadSidecarSection(alloc, io, bin, "comments");
}

/// One sha256-bound section ("names" or "comments") of the sidecar as an
/// addr -> text map with owned strings. Missing/malformed/stale -> empty.
fn loadSidecarSection(alloc: Allocator, io: std.Io, bin: *const Binary, key: []const u8) !std.AutoHashMap(u64, []const u8) {
    var map = std.AutoHashMap(u64, []const u8).init(alloc);
    errdefer map.deinit();
    const path = sidecarPath(alloc, bin) catch return map;
    defer alloc.free(path);
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1 << 20)) catch return map;
    defer alloc.free(bytes);
    const parsed = std.json.parseFromSlice(std.json.Value, alloc, bytes, .{}) catch return map;
    defer parsed.deinit();
    const root = parsed.value.object;
    const want_hex = model.sha256Hex(bin.sha256);
    const got = root.get("sha256") orelse return map;
    if (got != .string or !std.mem.eql(u8, got.string, &want_hex)) return map;
    const section = root.get(key) orelse return map;
    if (section != .object) return map;
    var nit = section.object.iterator();
    while (nit.next()) |kv| {
        const addr = std.fmt.parseInt(u64, kv.key_ptr.*, 0) catch continue;
        if (kv.value_ptr.* != .string) continue;
        const duped = alloc.dupe(u8, kv.value_ptr.*.string) catch continue;
        errdefer alloc.free(duped);
        try map.put(addr, duped);
    }
    return map;
}

fn freeSidecarNames(alloc: Allocator, map: *std.AutoHashMap(u64, []const u8)) void {
    var it = map.valueIterator();
    while (it.next()) |v| alloc.free(v.*);
    map.deinit();
}

/// Apply sidecar renames onto `bin.functions` (in place; new entries for
/// renamed addresses the parser did not know). Best-effort by contract:
/// callers swallow errors — a broken sidecar must never block analysis.
pub fn applySidecar(alloc: Allocator, io: std.Io, bin: *Binary) !void {
    var names = try loadSidecarNames(alloc, io, bin);
    defer freeSidecarNames(alloc, &names);
    if (names.count() == 0) return;
    // bin.functions is a const slice; renames land in a fresh copy.
    var added: usize = 0;
    var nit = names.iterator();
    while (nit.next()) |kv| {
        var known = false;
        for (bin.functions) |f| {
            if (f.addr == kv.key_ptr.*) {
                known = true;
                break;
            }
        }
        if (!known) added += 1;
    }
    const grown = try alloc.alloc(model.FuncSym, bin.functions.len + added);
    @memcpy(grown[0..bin.functions.len], bin.functions);
    for (grown[0..bin.functions.len]) |*f| {
        if (names.get(f.addr)) |n| f.name = try alloc.dupe(u8, n);
    }
    var wpos = bin.functions.len;
    var it2 = names.iterator();
    while (it2.next()) |kv| {
        var known = false;
        for (bin.functions) |f| {
            if (f.addr == kv.key_ptr.*) {
                known = true;
                break;
            }
        }
        if (known) continue;
        grown[wpos] = .{ .name = try alloc.dupe(u8, kv.value_ptr.*), .addr = kv.key_ptr.*, .size = 0 };
        wpos += 1;
    }
    std.sort.block(model.FuncSym, grown, {}, struct {
        fn lt(_: void, a: model.FuncSym, b: model.FuncSym) bool {
            if (a.addr != b.addr) return a.addr < b.addr;
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lt);
    bin.functions = grown;
}

fn writeSidecarSection(w: *W, alloc: Allocator, key: []const u8, map: *const std.AutoHashMap(u64, []const u8)) !void {
    var keys: std.ArrayList(u64) = .empty;
    defer keys.deinit(alloc);
    var kit = map.keyIterator();
    while (kit.next()) |k| try keys.append(alloc, k.*);
    std.sort.block(u64, keys.items, {}, std.sort.asc(u64));
    try w.writer.print(",\"{s}\":{{", .{key});
    for (keys.items, 0..) |a, i| {
        if (i > 0) try w.writer.writeAll(",");
        try w.writer.print("\"0x{x}\":", .{a});
        try jstr(w, map.get(a).?);
    }
    try w.writer.writeAll("}");
}

fn writeSidecarFile(io: std.Io, alloc: Allocator, bin: *const Binary, names: *const std.AutoHashMap(u64, []const u8), comments: *const std.AutoHashMap(u64, []const u8)) OpError!void {
    const hex = model.sha256Hex(bin.sha256);
    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"sha256\":");
    try jstr(&w, &hex);
    try writeSidecarSection(&w, alloc, "names", names);
    try writeSidecarSection(&w, alloc, "comments", comments);
    try w.writer.writeAll("}\n");
    const payload = try w.toOwnedSlice();
    defer alloc.free(payload);

    const path = sidecarPath(alloc, bin) catch return error.OutOfMemory;
    defer alloc.free(path);
    const tmp = try alloc.printSentinel("{s}.tmp", .{path}, 0);
    defer alloc.free(tmp);
    var f = std.Io.Dir.cwd().createFile(io, tmp, .{}) catch return error.WriteFailed;
    defer f.close(io);
    std.Io.File.writeStreamingAll(f, io, payload) catch return error.WriteFailed;
    if (std.c.rename(tmp.ptr, path.ptr) != 0) return error.WriteFailed;
}

const SidecarKind = enum { names, comments };

fn sidecarWriteOp(io: std.Io, alloc: Allocator, bin: *const Binary, p: Params, kind: SidecarKind) OpError![]const u8 {
    const text = p.name orelse return error.InvalidArgument;
    if (text.len == 0 or text.len > 1024) return error.InvalidArgument;
    var names = loadSidecarNames(alloc, io, bin) catch return error.OutOfMemory;
    defer freeSidecarNames(alloc, &names);
    var comments = loadSidecarComments(alloc, io, bin) catch return error.OutOfMemory;
    defer freeSidecarNames(alloc, &comments);
    const owned = try alloc.dupe(u8, text);
    switch (kind) {
        .names => try names.put(p.addr, owned),
        .comments => try comments.put(p.addr, owned),
    }
    errdefer alloc.free(owned);

    try writeSidecarFile(io, alloc, bin, &names, &comments);

    const path = sidecarPath(alloc, bin) catch return error.OutOfMemory;
    defer alloc.free(path);
    var rw = W.init(alloc);
    errdefer rw.deinit();
    try rw.writer.writeAll("{\"schema_version\":1,\"addr\":");
    try jaddr(&rw, p.addr);
    try rw.writer.print(",\"{s}\":", .{@tagName(kind)});
    try jstr(&rw, text);
    try rw.writer.writeAll(",\"sidecar\":");
    try jstr(&rw, path);
    try rw.writer.writeAll("}");
    return rw.toOwnedSlice();
}

fn renameOp(io: std.Io, alloc: Allocator, bin: *const Binary, p: Params) OpError![]const u8 {
    return sidecarWriteOp(io, alloc, bin, p, .names);
}

fn commentOp(io: std.Io, alloc: Allocator, bin: *const Binary, p: Params) OpError![]const u8 {
    return sidecarWriteOp(io, alloc, bin, p, .comments);
}

fn jstr(w: *W, s: []const u8) !void {
    try std.json.Stringify.encodeJsonString(s, .{}, &w.writer);
}
fn jaddr(w: *W, a: u64) !void {
    try w.writer.print("\"0x{x}\"", .{a});
}
fn joptStr(w: *W, s: ?[]const u8) !void {
    if (s) |v| try jstr(w, v) else try w.writer.writeAll("null");
}

fn printable(b: u8) bool {
    return b >= 0x20 and b <= 0x7e;
}

fn hexAlloc(alloc: Allocator, bytes: []const u8) ![]const u8 {
    const out = try alloc.alloc(u8, bytes.len * 2);
    _ = std.fmt.bufPrint(out, "{x}", .{bytes}) catch unreachable;
    return out;
}

fn asciiAlloc(alloc: Allocator, bytes: []const u8) ![]const u8 {
    const out = try alloc.alloc(u8, bytes.len);
    for (bytes, 0..) |b, i| out[i] = if (printable(b)) b else '.';
    return out;
}

/// Classic 16-byte hexdump rows: offset, two hex groups, ascii pipe block.
fn hexdumpText(alloc: Allocator, addr: u64, bytes: []const u8) ![]const u8 {
    var w = W.init(alloc);
    errdefer w.deinit();
    var i: usize = 0;
    while (i < bytes.len) : (i += 16) {
        const row = bytes[i..@min(i + 16, bytes.len)];
        try w.writer.print("{x:0>8}  ", .{addr +% i});
        for (0..16) |k| {
            if (k == 8) try w.writer.writeByte(' ');
            if (k < row.len) try w.writer.print("{x:0>2} ", .{row[k]}) else try w.writer.writeAll("   ");
        }
        try w.writer.writeAll(" |");
        for (row) |b| try w.writer.writeByte(if (printable(b)) b else '.');
        try w.writer.writeAll("|\n");
    }
    return w.toOwnedSlice();
}

/// Section named by `--section` as a half-open VA range, or null when the
/// name does not occur. Case-insensitive: section names are display strings.
fn sectionSpan(bin: *const Binary, name: []const u8) ?struct { lo: u64, hi: u64 } {
    for (bin.sections) |s| {
        if (!scan.sectionNameMatches(s.name, name)) continue;
        const span = @max(s.vsize, s.raw_size);
        return .{ .lo = s.va, .hi = s.va +% span };
    }
    return null;
}

/// Compacting filter for string hits; an unknown section selects nothing so
/// the caller gets an empty result, not every string.
fn filterStrings(bin: *const Binary, p: Params, hits: []scan.StringHit) []scan.StringHit {
    const name = p.section orelse return hits;
    const span = sectionSpan(bin, name) orelse return hits[0..0];
    var n: usize = 0;
    for (hits) |h| {
        if (h.addr >= span.lo and h.addr < span.hi) {
            hits[n] = h;
            n += 1;
        }
    }
    return hits[0..n];
}

/// The disassembler is the only consumer of `--arch`; every other op keeps
/// the arch the parser proved from the header.
fn disasmView(bin: *const Binary, p: Params) Binary {
    var b = bin.*;
    if (p.arch) |a| b.arch = a;
    return b;
}

/// Display name for an address: function symbol, then export, then the
/// import whose IAT/GOT slot sits there. Borrowed from `bin`.
fn resolvedName(bin: *const Binary, addr: u64) ?[]const u8 {
    for (bin.functions) |f| {
        if (f.addr == addr and f.name.len > 0) return f.name;
    }
    for (bin.exports) |e| {
        if (e.va == addr and e.name != null and e.name.?.len > 0) return e.name.?;
    }
    for (bin.imports) |mod| {
        for (mod.symbols) |s| {
            if (s.iat_va == addr and s.name != null and s.name.?.len > 0) return s.name.?;
        }
    }
    // ELF undefined imports have no IAT VA in the model; their GOT slot
    // is named by the JUMP_SLOT relocation sitting on it.
    for (bin.relocs) |r| {
        if (r.addr == addr and r.symbol != null and r.symbol.?.len > 0) return r.symbol.?;
    }
    return null;
}

/// Printable ASCII run starting exactly at `addr` (IDA's string
/// annotation), capped at 64 bytes. Borrowed from `bin.data`.
fn stringPreview(bin: *const Binary, addr: u64) ?[]const u8 {
    const bytes = bin.bytesAt(addr, 64) orelse return null;
    var n: usize = 0;
    while (n < bytes.len and bytes[n] >= 0x20 and bytes[n] <= 0x7e) n += 1;
    if (n < 4) return null;
    return bytes[0..n];
}

fn disasmJson(io: std.Io, alloc: Allocator, bin: *const Binary, addr: u64, p: Params, cache: ?*OpCache) OpError![]const u8 {
    const view = disasmView(bin, p);
    if (view.arch == .unknown) return error.UnsupportedArch;
    const want_len: usize = @intCast(@min(p.len, 1 << 20));
    const insns = disasm_mod.disasmRangeSkip(alloc, &view, addr, want_len, @intCast(@min(p.max_insns, 100_000)), p.skipdata) catch |e| switch (e) {
        error.UnsupportedArch => return error.UnsupportedArch,
        error.BadAddress => return error.BadAddress,
        error.CapstoneFailed => return error.CapstoneFailed,
        error.OutOfMemory => return error.OutOfMemory,
    };
    var covered: usize = 0;
    for (insns) |ins| covered += ins.size;
    var transient_comments: ?std.AutoHashMap(u64, []const u8) = null;
    defer if (transient_comments) |*m| freeSidecarNames(alloc, m);
    const comments_map: ?*const std.AutoHashMap(u64, []const u8) = blk: {
        if (cache) |c| break :blk c.commentsFor(io, bin) catch null;
        transient_comments = loadSidecarComments(alloc, io, bin) catch null;
        if (transient_comments) |*m| break :blk m;
        break :blk null;
    };
    var frags: std.ArrayList([]const u8) = .empty;
    defer {
        for (frags.items) |f| alloc.free(f);
        frags.deinit(alloc);
    }
    for (insns) |ins| {
        var fw = W.init(alloc);
        errdefer fw.deinit();
        try fw.writer.writeAll("{\"addr\":");
        try jaddr(&fw, ins.addr);
        try fw.writer.print(",\"size\":{d},\"bytes\":", .{ins.size});
        try jstr(&fw, ins.bytes_hex);
        try fw.writer.writeAll(",\"mnemonic\":");
        try jstr(&fw, ins.mnemonic);
        try fw.writer.writeAll(",\"operands\":");
        try jstr(&fw, ins.operands);
        try fw.writer.writeAll(",\"target\":");
        if (ins.target) |t| try jaddr(&fw, t) else try fw.writer.writeAll("null");
        // Annotation: resolved names + RIP-relative data refs, so an
        // agent never has to recompute lea/mov targets by hand.
        try fw.writer.writeAll(",\"target_name\":");
        if (ins.target) |t| {
            if (resolvedName(bin, t)) |n| try jstr(&fw, n) else try fw.writer.writeAll("null");
        } else try fw.writer.writeAll("null");
        const ref: ?u64 = if (ins.target == null and (view.arch == .x86 or view.arch == .x86_64)) scan.ripRefTarget(&ins) else null;
        try fw.writer.writeAll(",\"ref_addr\":");
        if (ref) |r| try jaddr(&fw, r) else try fw.writer.writeAll("null");
        try fw.writer.writeAll(",\"ref_name\":");
        if (ref) |r| {
            if (resolvedName(bin, r)) |n| try jstr(&fw, n) else try fw.writer.writeAll("null");
        } else try fw.writer.writeAll("null");
        try fw.writer.writeAll(",\"ref_string\":");
        if (ref) |r| {
            if (stringPreview(bin, r)) |s| try jstr(&fw, s) else try fw.writer.writeAll("null");
        } else try fw.writer.writeAll("null");
        try fw.writer.writeAll(",\"comment\":");
        if (comments_map) |cm| {
            if (cm.get(ins.addr)) |txt| try jstr(&fw, txt) else try fw.writer.writeAll("null");
        } else try fw.writer.writeAll("null");
        try fw.writer.writeAll("}");
        try frags.append(alloc, try fw.toOwnedSlice());
    }
    return renderDisasm(alloc, addr, frags.items, covered < want_len);
}

/// CFG of the function at `p.addr` (span rules shared with `xrefs_from`).
/// Blocks past the byte cap are dropped and flagged, never half-rendered.
fn cfgJson(alloc: Allocator, bin: *const Binary, p: Params) OpError![]const u8 {
    const view = disasmView(bin, p);
    if (view.arch == .unknown) return error.UnsupportedArch;
    const span = refSpan(bin, p);
    const g = cfg_mod.buildForFunction(alloc, &view, p.addr, span, 100_000) catch |e| switch (e) {
        error.UnsupportedArch => return error.UnsupportedArch,
        error.BadAddress => return error.BadAddress,
        error.CapstoneFailed => return error.CapstoneFailed,
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer cfg_mod.freeGraph(alloc, &g);

    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"schema_version\":1,\"addr\":");
    try jaddr(&w, p.addr);
    try w.writer.writeAll(",\"block_count\":");
    try w.writer.print("{d}", .{g.blocks.len});
    try w.writer.print(",\"has_indirect\":{s},\"blocks\":[", .{yn(g.has_indirect)});
    var truncated = false;
    for (g.blocks, 0..) |b, i| {
        var fw = W.init(alloc);
        errdefer fw.deinit();
        try fw.writer.writeAll("{\"start\":");
        try jaddr(&fw, b.start);
        try fw.writer.writeAll(",\"end\":");
        try jaddr(&fw, b.end);
        try fw.writer.print(",\"insns\":{d},\"term\":", .{b.insns});
        try jstr(&fw, b.term);
        try fw.writer.print(",\"reachable\":{s},\"indirect\":{s},\"succ\":[", .{ yn(b.reachable), yn(b.indirect) });
        for (b.succ, 0..) |s, k| {
            if (k > 0) try fw.writer.writeAll(",");
            try jaddr(&fw, s);
        }
        try fw.writer.writeAll("],\"pred\":[");
        for (b.pred, 0..) |s, k| {
            if (k > 0) try fw.writer.writeAll(",");
            try jaddr(&fw, s);
        }
        try fw.writer.writeAll("],\"ext_succ\":[");
        for (b.ext_succ, 0..) |s, k| {
            if (k > 0) try fw.writer.writeAll(",");
            try jaddr(&fw, s);
        }
        try fw.writer.writeAll("],\"calls\":[");
        for (b.calls, 0..) |s, k| {
            if (k > 0) try fw.writer.writeAll(",");
            try jaddr(&fw, s);
        }
        try fw.writer.writeAll("]}");
        const frag = try fw.toOwnedSlice();
        defer alloc.free(frag);
        // Reserve room for the closing "],\"truncated\":false}" tail.
        if (w.written().len + frag.len + 32 > BYTE_CAP) {
            truncated = true;
            break;
        }
        if (i > 0) try w.writer.writeAll(",");
        try w.writer.writeAll(frag);
    }
    try w.writer.print("],\"truncated\":{s}}}", .{yn(truncated)});
    return w.toOwnedSlice();
}

/// Call graph around `p.addr`: BFS to `depth` (0 = unlimited up to the
/// node cap) over callees, or over callers with `--reverse`. Forward
/// edges are decoded per node; reverse edges come from one batched
/// caller-site scan (or the session index) for all nodes at once.
fn callgraphJson(alloc: Allocator, bin: *const Binary, p: Params, cache: ?*OpCache) OpError![]const u8 {
    const eff_depth: u32 = if (p.depth == 0) 64 else p.depth;
    const eff_max: usize = if (p.max_funcs == 0) 64 else @min(@as(usize, p.max_funcs), 1000);
    const g = if (p.reverse)
        collectCallersGraph(alloc, bin, p.addr, eff_depth, eff_max, cache) catch return error.OutOfMemory
    else
        collectGraph(alloc, bin, p.addr, eff_depth, eff_max) catch return error.OutOfMemory;
    defer {
        alloc.free(g.addrs);
        alloc.free(g.depths);
    }

    var rev_sites: ?std.AutoHashMap(u64, []u64) = null;
    if (p.reverse) {
        rev_sites = callerSitesMap(alloc, bin, g.addrs, 4096, cache) catch return error.OutOfMemory;
    }
    defer if (rev_sites) |*m| freeSitesMap(alloc, m);

    var frags: std.ArrayList([]const u8) = .empty;
    defer {
        for (frags.items) |f| alloc.free(f);
        frags.deinit(alloc);
    }
    for (g.addrs, 0..) |a, idx| {
        var owned: ?[]u64 = null;
        const edges: []const u64 = blk: {
            if (p.reverse) {
                const sites = rev_sites.?.get(a) orelse &.{};
                const r = containingFuncsOfSites(alloc, bin, sites, 64) catch return error.OutOfMemory;
                owned = r;
                break :blk r;
            }
            const r = calleeAddrs(alloc, bin, a, 64) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
            };
            owned = r;
            break :blk r;
        };
        defer if (owned) |o| alloc.free(o);

        var fw = W.init(alloc);
        errdefer fw.deinit();
        try fw.writer.writeAll("{\"addr\":");
        try jaddr(&fw, a);
        try fw.writer.writeAll(",\"name\":");
        const nm = funcName(bin, a);
        if (nm.len > 0) try jstr(&fw, nm) else try fw.writer.writeAll("null");
        try fw.writer.print(",\"depth\":{d},\"{s}\":[", .{ g.depths[idx], if (p.reverse) "callers" else "callees" });
        for (edges, 0..) |e, k| {
            if (k > 0) try fw.writer.writeAll(",");
            try jaddr(&fw, e);
        }
        try fw.writer.writeAll("]}");
        try frags.append(alloc, try fw.toOwnedSlice());
    }

    // Drop trailing nodes until the whole object fits the cap, so the
    // header's truncated flag is computed before anything is written.
    var truncated = g.truncated;
    var total: usize = 256; // header + tail allowance
    for (frags.items) |f| total += f.len + 1;
    while (total > BYTE_CAP and frags.items.len > 0) {
        const last = frags.pop() orelse break;
        total -= last.len + 1;
        alloc.free(last);
        truncated = true;
    }

    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"schema_version\":1,\"addr\":");
    try jaddr(&w, p.addr);
    try w.writer.print(",\"reverse\":{s},\"depth\":{d},\"truncated\":{s},\"nodes\":[", .{
        yn(p.reverse), p.depth, yn(truncated),
    });
    for (frags.items, 0..) |f, idx| {
        if (idx > 0) try w.writer.writeAll(",");
        try w.writer.writeAll(f);
    }
    try w.writer.writeAll("]}");
    return w.toOwnedSlice();
}

fn disasmText(w: *W, io: std.Io, alloc: Allocator, bin: *const Binary, addr: u64, p: Params, cache: ?*OpCache) OpError!void {
    const view = disasmView(bin, p);
    if (view.arch == .unknown) return error.UnsupportedArch;
    const insns = disasm_mod.disasmRangeSkip(alloc, &view, addr, @intCast(@min(p.len, 1 << 20)), @intCast(@min(p.max_insns, 100_000)), p.skipdata) catch |e| switch (e) {
        error.UnsupportedArch => return error.UnsupportedArch,
        error.BadAddress => return error.BadAddress,
        error.CapstoneFailed => return error.CapstoneFailed,
        error.OutOfMemory => return error.OutOfMemory,
    };
    var transient_comments: ?std.AutoHashMap(u64, []const u8) = null;
    defer if (transient_comments) |*m| freeSidecarNames(alloc, m);
    const comments_map: ?*const std.AutoHashMap(u64, []const u8) = blk: {
        if (cache) |c| break :blk c.commentsFor(io, bin) catch null;
        transient_comments = loadSidecarComments(alloc, io, bin) catch null;
        if (transient_comments) |*m| break :blk m;
        break :blk null;
    };
    for (insns) |ins| {
        try w.writer.print("0x{x}: {s} {s} {s}", .{ ins.addr, ins.bytes_hex, ins.mnemonic, ins.operands });
        if (ins.target) |t| {
            try w.writer.print("  -> 0x{x}", .{t});
            if (resolvedName(bin, t)) |n| try w.writer.print(" ; {s}", .{n});
        } else if (view.arch == .x86 or view.arch == .x86_64) {
            if (scan.ripRefTarget(&ins)) |r| {
                if (resolvedName(bin, r)) |n| {
                    try w.writer.print(" ; ref {s}", .{n});
                } else if (stringPreview(bin, r)) |s| {
                    try w.writer.print(" ; ref \"{s}\"", .{s});
                }
            }
        }
        if (comments_map) |cm| {
            if (cm.get(ins.addr)) |txt| try w.writer.print(" // {s}", .{txt});
        }
        try w.writer.writeAll("\n");
    }
}

/// Assemble a page envelope from pre-rendered item JSON fragments,
/// enforcing BYTE_CAP by dropping trailing items (truncated=true).
fn renderPage(alloc: Allocator, items: []const []const u8, total: u64, offset: u64, cap: usize, lower_bound: bool) ![]const u8 {
    return renderPageKey(alloc, "items", items, total, offset, cap, lower_bound);
}

/// Same envelope under a different item key (`matches` for sigscan), so the
/// byte cap and pagination rules stay identical everywhere.
///
/// `lower_bound` means the caller stopped scanning early: `total` is only a
/// floor, so the answer must say `truncated: true` even when every returned
/// item is listed, and `next_offset` points at the first uncollected match.
fn renderPageKey(alloc: Allocator, comptime key: []const u8, items: []const []const u8, total: u64, offset: u64, cap: usize, lower_bound: bool) ![]const u8 {
    var count = items.len;
    var truncated = lower_bound;
    while (true) {
        var w = W.init(alloc);
        errdefer w.deinit();
        try w.writer.print("{{\"schema_version\":1,\"{s}\":[", .{key});
        for (items[0..count], 0..) |it, i| {
            if (i > 0) try w.writer.writeAll(",");
            try w.writer.writeAll(it);
        }
        const returned: u64 = @intCast(count);
        const has_more = offset + returned < total;
        if (has_more) truncated = true;
        try w.writer.print("],\"total\":{d},\"offset\":{d},\"returned\":{d},\"truncated\":{s}", .{
            total, offset, returned, if (truncated) "true" else "false",
        });
        if (lower_bound) try w.writer.writeAll(",\"total_lower_bound\":true");
        try w.writer.writeAll(",\"next_offset\":");
        if (lower_bound) {
            try w.writer.print("{d}", .{offset + returned});
        } else if (has_more) {
            try w.writer.print("{d}", .{offset + returned});
        } else {
            try w.writer.writeAll("null");
        }
        try w.writer.writeAll("}");
        const slice = try w.toOwnedSlice();
        if (slice.len <= cap or count == 0) return slice;
        alloc.free(slice);
        count -= 1;
        truncated = true;
    }
}

/// Disassembly keeps its own envelope (`instructions`), but obeys the same
/// BYTE_CAP: trailing instructions are dropped until the response fits.
fn renderDisasm(alloc: Allocator, addr: u64, items: []const []const u8, covered_short: bool) ![]const u8 {
    var count = items.len;
    var dropped = false;
    while (true) {
        var w = W.init(alloc);
        errdefer w.deinit();
        try w.writer.writeAll("{\"schema_version\":1,\"addr\":");
        try jaddr(&w, addr);
        try w.writer.writeAll(",\"instructions\":[");
        for (items[0..count], 0..) |it, i| {
            if (i > 0) try w.writer.writeAll(",");
            try w.writer.writeAll(it);
        }
        try w.writer.print("],\"returned\":{d},\"truncated\":{s}}}", .{
            count,
            if (covered_short or dropped) "true" else "false",
        });
        const slice = try w.toOwnedSlice();
        if (slice.len <= BYTE_CAP or count == 0) return slice;
        alloc.free(slice);
        count -= 1;
        dropped = true;
    }
}

fn pageSlice(comptime T: type, all: []const T, offset: u64, limit: u64) []const T {
    const total = all.len;
    if (offset >= total) return &.{};
    const start: usize = @intCast(offset);
    const take: usize = @intCast(@min(limit, @as(u64, @intCast(total - start))));
    return all[start .. start + take];
}

fn infoObject(w: *W, bin: *const Binary) !void {
    const hex = model.sha256Hex(bin.sha256);
    const f = bin.flags;
    try w.writer.writeAll("{\"schema_version\":1,\"path\":");
    try jstr(w, bin.path);
    try w.writer.writeAll(",\"format\":");
    try jstr(w, @tagName(bin.format));
    try w.writer.writeAll(",\"arch\":");
    try jstr(w, @tagName(bin.arch));
    try w.writer.print(",\"is64\":{s},\"load_base\":", .{if (bin.is64) "true" else "false"});
    try jaddr(w, bin.load_base);
    try w.writer.writeAll(",\"entrypoint\":");
    try jaddr(w, bin.entrypoint);
    try w.writer.writeAll(",\"sha256\":");
    try jstr(w, &hex);
    try w.writer.print(",\"size\":{d},\"sections\":{d},\"import_modules\":{d},\"exports\":{d},\"functions\":{d},\"slices\":{d},\"relocs\":{d},\"flags\":{{", .{
        bin.data.len, bin.sections.len, bin.imports.len, bin.exports.len, bin.functions.len, bin.slices.len, bin.relocs.len,
    });
    try w.writer.print("\"is_dll\":{s},\"is_dotnet\":{s},\"is_stripped\":{s},\"has_tls\":{s},\"has_relocs\":{s},\"has_signature\":{s},\"has_debug\":{s},\"packed_hint\":{s}", .{
        yn(f.is_dll), yn(f.is_dotnet), yn(f.is_stripped), yn(f.has_tls),
        yn(f.has_relocs), yn(f.has_signature), yn(f.has_debug), yn(f.packed_hint),
    });
    try w.writer.print(",\"forwarded_exports\":{d},\"delay_imports\":{d},\"overlay_size\":{d},\"checksum\":{d}", .{
        f.forwarded_exports, f.delay_imports, f.overlay_size, f.checksum,
    });
    try w.writer.writeAll("}}");
}

fn yn(v: bool) []const u8 {
    return if (v) "true" else "false";
}

fn sectionItem(alloc: Allocator, bin: *const Binary, s: model.Section, want_entropy: bool) ![]const u8 {
    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"name\":");
    try jstr(&w, s.name);
    try w.writer.writeAll(",\"va\":");
    try jaddr(&w, s.va);
    try w.writer.print(",\"vsize\":{d},\"file_offset\":{d},\"raw_size\":{d},\"rights\":\"{s}{s}{s}\"", .{
        s.vsize, s.file_offset, s.raw_size,
        if (s.rights & 1 != 0) "r" else "-",
        if (s.rights & 2 != 0) "w" else "-",
        if (s.rights & 4 != 0) "x" else "-",
    });
    if (want_entropy) {
        const start: usize = @intCast(@min(s.file_offset, bin.data.len));
        const end: usize = @min(start + @as(usize, @intCast(s.raw_size)), bin.data.len);
        const e = model.entropy(bin.data[start..end]);
        try w.writer.print(",\"entropy\":{d:.4}", .{e});
    }
    try w.writer.writeAll("}");
    return w.toOwnedSlice();
}

/// One `{from,to,kind}` item shared by both xref ops.
fn xrefItem(alloc: Allocator, from: u64, to: u64, kind: scan.Xref.Kind) ![]const u8 {
    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"from\":");
    try jaddr(&w, from);
    try w.writer.writeAll(",\"to\":");
    try jaddr(&w, to);
    try w.writer.writeAll(",\"kind\":");
    try jstr(&w, @tagName(kind));
    try w.writer.writeAll("}");
    return w.toOwnedSlice();
}

fn functionsJson(alloc: Allocator, all: []const model.FuncSym, offset: u64, limit: u64) ![]const u8 {
    const slice = pageSlice(model.FuncSym, all, offset, limit);
    var items: std.ArrayList([]const u8) = .empty;
    defer items.deinit(alloc);
    for (slice) |f| {
        var w = W.init(alloc);
        errdefer w.deinit();
        try w.writer.writeAll("{\"name\":");
        try jstr(&w, f.name);
        try w.writer.writeAll(",\"addr\":");
        try jaddr(&w, f.addr);
        try w.writer.print(",\"size\":{d}}}", .{f.size});
        try items.append(alloc, try w.toOwnedSlice());
    }
    return renderPage(alloc, items.items, all.len, offset, BYTE_CAP, false);
}

/// Body span for `xrefs_from`: a known function's size when `addr` is a
/// function start, else the requested `--len` (bumped to 4 KiB so a bare
/// address still covers a normal body instead of stopping at 64 bytes).
fn refSpan(bin: *const Binary, p: Params) u64 {
    for (bin.functions) |f| {
        if (f.addr == p.addr and f.size > 0) return f.size;
    }
    return if (p.len > 64) p.len else 4096;
}

/// Merge discovered functions into the symbol-derived list: one entry per
/// address, the named symbol wins over the synthetic `sub_` name.
fn mergeFunctions(alloc: Allocator, bin: *const Binary, extra: []const model.FuncSym) ![]model.FuncSym {
    var out: std.ArrayList(model.FuncSym) = .empty;
    errdefer out.deinit(alloc);
    var i: usize = 0;
    var j: usize = 0;
    while (i < bin.functions.len or j < extra.len) {
        const take_bin = j >= extra.len or (i < bin.functions.len and bin.functions[i].addr <= extra[j].addr);
        const cand = if (take_bin) bin.functions[i] else extra[j];
        if (take_bin) i += 1 else j += 1;
        if (out.items.len > 0 and out.items[out.items.len - 1].addr == cand.addr) {
            const prev = &out.items[out.items.len - 1];
            const prev_named = prev.name.len > 0 and !std.mem.startsWith(u8, prev.name, "sub_");
            const cand_named = cand.name.len > 0 and !std.mem.startsWith(u8, cand.name, "sub_");
            // A real symbol beats a synthetic `sub_` name; an empty name loses
            // to anything. A known body size is never thrown away.
            if ((!prev_named and cand_named) or (prev.name.len == 0 and cand.name.len > 0)) {
                const keep_size = prev.size;
                prev.* = cand;
                if (prev.size == 0) prev.size = keep_size;
            } else if (prev.size == 0) {
                prev.size = cand.size;
            }
            continue;
        }
        try out.append(alloc, cand);
    }
    return out.toOwnedSlice(alloc);
}

pub fn runOp(io: std.Io, alloc: Allocator, bin: *const Binary, op: Op, p: Params, cache: ?*OpCache) OpError![]const u8 {
    const cap_limit = @min(p.limit, 1000);
    switch (op) {
        .info => {
            var w = W.init(alloc);
            errdefer w.deinit();
            try infoObject(&w, bin);
            return w.toOwnedSlice();
        },
        .sections => {
            const slice = pageSlice(model.Section, bin.sections, p.offset, cap_limit);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |s| try items.append(alloc, try sectionItem(alloc, bin, s, false));
            return renderPage(alloc, items.items, bin.sections.len, p.offset, BYTE_CAP, false);
        },
        .imports => {
            const slice = pageSlice(model.ImportModule, bin.imports, p.offset, cap_limit);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |m| {
                var w = W.init(alloc);
                errdefer w.deinit();
                try w.writer.writeAll("{\"dll\":");
                try jstr(&w, m.dll);
                try w.writer.writeAll(",\"symbols\":[");
                const sym_cap: usize = @min(m.symbols.len, 5000);
                for (m.symbols[0..sym_cap], 0..) |sym, i| {
                    if (i > 0) try w.writer.writeAll(",");
                    try w.writer.writeAll("{\"name\":");
                    try joptStr(&w, sym.name);
                    try w.writer.writeAll(",\"ordinal\":");
                    if (sym.ordinal) |o| try w.writer.print("{d}", .{o}) else try w.writer.writeAll("null");
                    try w.writer.writeAll(",\"iat\":");
                    try jaddr(&w, sym.iat_va);
                    try w.writer.writeAll("}");
                }
                try w.writer.writeAll("]");
                if (m.symbols.len > sym_cap) try w.writer.writeAll(",\"symbols_truncated\":true");
                try w.writer.writeAll("}");
                try items.append(alloc, try w.toOwnedSlice());
            }
            return renderPage(alloc, items.items, bin.imports.len, p.offset, BYTE_CAP, false);
        },
        .exports => {
            const slice = pageSlice(model.ExportSym, bin.exports, p.offset, cap_limit);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |e| {
                var w = W.init(alloc);
                errdefer w.deinit();
                try w.writer.writeAll("{\"name\":");
                try joptStr(&w, e.name);
                try w.writer.print(",\"ordinal\":{d},\"va\":", .{e.ordinal});
                try jaddr(&w, e.va);
                try w.writer.writeAll("}");
                try items.append(alloc, try w.toOwnedSlice());
            }
            return renderPage(alloc, items.items, bin.exports.len, p.offset, BYTE_CAP, false);
        },
        .functions => return functionsJson(alloc, bin.functions, p.offset, cap_limit),
        .strings => {
            const emin: usize = @intCast(@min(p.min_len, 1000));
            var found = if (cache) |c| c.stringsFor(bin, emin) catch return error.OutOfMemory else scan.findStrings(alloc, bin, emin) catch return error.OutOfMemory;
            // Section/grep filtering compacts the hit array in place;
            // never compact cache-owned storage another call expects intact.
            if (cache != null and (p.section != null or p.grep != null)) {
                found = try alloc.dupe(scan.StringHit, found);
            }
            var all = filterStrings(bin, p, found);
            if (p.grep) |pat| {
                var w2: usize = 0;
                for (all[0..]) |h| {
                    if (std.mem.indexOf(u8, h.text, pat) != null) {
                        all[w2] = h;
                        w2 += 1;
                    }
                }
                all = all[0..w2];
            }
            const lim = @min(cap_limit, 1000);
            const slice = pageSlice(scan.StringHit, all, p.offset, lim);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |h| {
                var w = W.init(alloc);
                errdefer w.deinit();
                try w.writer.writeAll("{\"addr\":");
                try jaddr(&w, h.addr);
                try w.writer.writeAll(",\"kind\":");
                try jstr(&w, @tagName(h.kind));
                try w.writer.writeAll(",\"text\":");
                const t = h.text[0..@min(h.text.len, 512)];
                try jstr(&w, t);
                try w.writer.writeAll("}");
                try items.append(alloc, try w.toOwnedSlice());
            }
            return renderPage(alloc, items.items, all.len, p.offset, BYTE_CAP, false);
        },
        .disasm => return disasmJson(io, alloc, bin, p.addr, p, cache),
        .entry => {
            if (bin.entrypoint == 0) return error.BadAddress;
            return disasmJson(io, alloc, bin, bin.entrypoint, p, cache);
        },
        .cfg => return cfgJson(alloc, bin, p),
        .callgraph => return callgraphJson(alloc, bin, p, cache),
        .rename => return renameOp(io, alloc, bin, p),
        .comment => return commentOp(io, alloc, bin, p),
        .decrypt_strings => {
            const want: usize = @intCast(@min(@max(p.limit, 1), 100_000));
            const off: usize = @intCast(@min(p.offset, 100_000));
            // Section restriction is applied inside the scan (range
            // filter) so the hit cap counts only in-section hits:
            // encrypted blobs live in data sections, code decrypts to
            // letter soup under some key or other.
            const span0 = if (p.section) |sec_name| sectionSpan(bin, sec_name) else null;
            if (p.section != null and span0 == null) {
                return renderPage(alloc, &.{}, 0, off, BYTE_CAP, false);
            }
            const range: ?scan.VaRange = if (span0) |r| .{ .lo = r.lo, .hi = r.hi } else null;
            const hits = scan.xorStringScan(alloc, bin, @intCast(@min(p.min_len, 1000)), @min(off + want + 100_000, 200_000), range) catch return error.OutOfMemory;
            defer {
                for (hits) |h| alloc.free(h.text);
                alloc.free(hits);
            }
            const fhits: []scan.XorHit = hits;
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            const start = @min(off, fhits.len);
            const stop = @min(off + want, fhits.len);
            for (fhits[start..stop]) |h| {
                var fw = W.init(alloc);
                errdefer fw.deinit();
                try fw.writer.writeAll("{\"addr\":");
                try jaddr(&fw, h.addr);
                try fw.writer.print(",\"key\":\"0x{x}\",\"cipher\":", .{h.key});
                try jstr(&fw, @tagName(h.cipher));
                try fw.writer.writeAll(",\"text\":");
                try jstr(&fw, h.text);
                try fw.writer.writeAll("}");
                try items.append(alloc, try fw.toOwnedSlice());
            }
            return renderPage(alloc, items.items, @intCast(fhits.len), off, BYTE_CAP, false);
        },
        .bytes => {
            const want: usize = @intCast(@min(p.len, MAX_BYTES));
            const got = bin.bytesAt(p.addr, want) orelse return error.BadAddress;
            if (got.len == 0) return error.BadAddress;
            // More bytes remain only when the request was filled and the next
            // address still resolves inside the same map.
            const more = if (got.len < want) false else blk: {
                const next = bin.bytesAt(p.addr +% got.len, 1) orelse break :blk false;
                break :blk next.len > 0;
            };
            const hex = try hexAlloc(alloc, got);
            const ascii = try asciiAlloc(alloc, got);
            var w = W.init(alloc);
            errdefer w.deinit();
            try w.writer.writeAll("{\"schema_version\":1,\"addr\":");
            try jaddr(&w, p.addr);
            try w.writer.print(",\"len\":{d},\"bytes\":", .{got.len});
            try jstr(&w, hex);
            try w.writer.writeAll(",\"ascii\":");
            try jstr(&w, ascii);
            try w.writer.writeAll(",\"next_addr\":");
            if (more) try jaddr(&w, p.addr +% got.len) else try w.writer.writeAll("null");
            try w.writer.print(",\"truncated\":{s}}}", .{yn(got.len < want)});
            return w.toOwnedSlice();
        },
        .slices => {
            const slice = pageSlice(model.Slice, bin.slices, p.offset, cap_limit);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |s| {
                var w = W.init(alloc);
                errdefer w.deinit();
                try w.writer.writeAll("{\"arch\":");
                try jstr(&w, @tagName(s.arch));
                try w.writer.print(",\"is64\":{s},\"file_off\":{d},\"size\":{d},\"cputype\":{d},\"cpusubtype\":{d}}}", .{
                    yn(s.is64), s.file_off, s.size, s.cputype, s.cpusubtype,
                });
                try items.append(alloc, try w.toOwnedSlice());
            }
            return renderPage(alloc, items.items, bin.slices.len, p.offset, BYTE_CAP, false);
        },
        .relocs => {
            const slice = pageSlice(model.Reloc, bin.relocs, p.offset, cap_limit);
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            for (slice) |r| {
                var w = W.init(alloc);
                errdefer w.deinit();
                try w.writer.writeAll("{\"addr\":");
                try jaddr(&w, r.addr);
                try w.writer.writeAll(",\"kind\":");
                try jstr(&w, r.kind);
                try w.writer.writeAll(",\"symbol\":");
                try joptStr(&w, r.symbol);
                try w.writer.print(",\"addend\":{d}}}", .{r.addend});
                try items.append(alloc, try w.toOwnedSlice());
            }
            return renderPage(alloc, items.items, bin.relocs.len, p.offset, BYTE_CAP, false);
        },
        .sigscan => {
            const pat_text = p.pattern orelse return error.BadSignature;
            const pat = scan.parsePatternMasked(alloc, pat_text) catch |e| switch (e) {
                error.BadSignature => return error.BadSignature,
                error.OutOfMemory => return error.OutOfMemory,
            };
            const rip_off: ?usize = if (p.rip) |r| @intCast(r) else null;
            if (rip_off) |ro| {
                if (ro + 4 > pat.len) return error.BadSignature;
            }
            var sec_one: [1][]const u8 = undefined;
            var filter = scan.SigFilter{};
            if (p.section) |s| {
                sec_one[0] = s;
                filter.sections = sec_one[0..];
            }
            const matches = scan.sigscanFiltered(alloc, bin, pat, rip_off, filter) catch return error.OutOfMemory;
            if (p.unique and matches.len != 1) return error.NotUnique;
            const slice = pageSlice(scan.SigMatch, matches, p.offset, cap_limit);
            var frags: std.ArrayList([]const u8) = .empty;
            defer {
                for (frags.items) |f| alloc.free(f);
                frags.deinit(alloc);
            }
            for (slice) |m| {
                var fw = W.init(alloc);
                errdefer fw.deinit();
                try fw.writer.writeAll("{\"addr\":");
                try jaddr(&fw, m.addr);
                try fw.writer.writeAll(",\"resolved\":");
                if (m.resolved) |r| try jaddr(&fw, r) else try fw.writer.writeAll("null");
                try fw.writer.writeAll("}");
                try frags.append(alloc, try fw.toOwnedSlice());
            }
            return renderPageKey(alloc, "matches", frags.items, matches.len, p.offset, BYTE_CAP, false);
        },
        .siggen => {
            if (p.addr == 0) return error.BadAddress;
            var span_len: u64 = if (p.len == 0) 32 else p.len;
            if (span_len > 4096) return error.InvalidArgument;
            var before: u64 = @min(p.offset, 4096);
            var sec_one: [1][]const u8 = undefined;
            var filter = scan.SigFilter{};
            if (p.section) |s| {
                sec_one[0] = s;
                filter.sections = sec_one[0..];
            }
            var pat = scan.generatePattern(alloc, bin, p.addr, before, span_len) catch |e| switch (e) {
                error.BadAddress => return error.BadAddress,
                error.OutOfMemory => return error.OutOfMemory,
            };
            errdefer alloc.free(pat);
            var matches = scan.sigscanFiltered(alloc, bin, pat, null, filter) catch return error.OutOfMemory;
            if (p.unique) {
                var tries: usize = 0;
                while (matches.len != 1 and tries < 512) : (tries += 1) {
                    alloc.free(matches);
                    alloc.free(pat);
                    if (tries % 2 == 0) {
                        if (span_len >= 4096) return error.NotUnique;
                        span_len += 1;
                    } else {
                        before += 1;
                        span_len += 1;
                        if (span_len > 4096) return error.NotUnique;
                    }
                    pat = scan.generatePattern(alloc, bin, p.addr, before, span_len) catch return error.NotUnique;
                    matches = scan.sigscanFiltered(alloc, bin, pat, null, filter) catch return error.OutOfMemory;
                }
                if (matches.len != 1) return error.NotUnique;
            }
            defer {
                alloc.free(pat);
                alloc.free(matches);
            }
            const text = scan.formatPattern(alloc, pat) catch return error.OutOfMemory;
            defer alloc.free(text);
            var w = W.init(alloc);
            errdefer w.deinit();
            try w.writer.print("{{\"schema_version\":1,\"pattern\":\"{s}\",\"addr\":", .{text});
            try jaddr(&w, p.addr -| before);
            try w.writer.writeAll(",\"target\":");
            try jaddr(&w, p.addr);
            try w.writer.print(",\"len\":{d},\"before\":{d},\"matches\":{d},\"unique\":{s}}}", .{ span_len, before, matches.len, if (matches.len == 1) "true" else "false" });
            return w.toOwnedSlice();
        },
        .survey => {
            var w = W.init(alloc);
            errdefer w.deinit();
            // info fields inline (without closing brace), then sections+counts
            try infoObject(&w, bin);
            // infoObject closed with '}'; rewrite: use it as nested "info"
            // Simpler contract: {"info": <infoObject>} — rebuild:
            var w2 = W.init(alloc);
            errdefer w2.deinit();
            try w2.writer.writeAll("{\"schema_version\":1,\"info\":");
            try w2.writer.writeAll(w.written());
            try w2.writer.writeAll(",\"sections\":[");
            for (bin.sections, 0..) |s, i| {
                if (i > 0) try w2.writer.writeAll(",");
                try w2.writer.writeAll(try sectionItem(alloc, bin, s, true));
            }
            const imm_count: usize = blk: {
                var n: usize = 0;
                for (bin.imports) |m| n += m.symbols.len;
                break :blk n;
            };
            try w2.writer.print("],\"counts\":{{\"import_symbols\":{d},\"import_modules\":{d},\"exports\":{d},\"functions\":{d}}}", .{
                imm_count, bin.imports.len, bin.exports.len, bin.functions.len,
            });
            const strs = if (cache) |c| c.stringsFor(bin, 5) catch &.{} else scan.findStrings(alloc, bin, 5) catch &.{};
            try w2.writer.writeAll(",\"top_strings\":[");
            const top_n = @min(strs.len, 15);
            for (strs[0..top_n], 0..) |h, i| {
                if (i > 0) try w2.writer.writeAll(",");
                try w2.writer.writeAll("{\"addr\":");
                try jaddr(&w2, h.addr);
                try w2.writer.writeAll(",\"text\":");
                try jstr(&w2, h.text[0..@min(h.text.len, 256)]);
                try w2.writer.writeAll("}");
            }
            try w2.writer.print("],\"string_count\":{d}}}", .{strs.len});
            _ = &w;
            return w2.toOwnedSlice();
        },
        .xrefs_to, .xrefs_from => {
            const want: usize = @intCast(@min(@max(p.limit, 1), 100_000));
            const off: usize = @intCast(@min(p.offset, 100_000));
            var items: std.ArrayList([]const u8) = .empty;
            defer items.deinit(alloc);
            var total: usize = 0;
            var early = false;
            if (op == .xrefs_to) {
                if (cache) |c| {
                    // Session index: exact total, hashmap hit, no rescan.
                    const idx = c.index(bin) catch return error.OutOfMemory;
                    const refs_all = idx.groups.get(p.addr) orelse &.{};
                    total = refs_all.len;
                    const start = @min(off, total);
                    const stop = @min(off + want, total);
                    for (refs_all[start..stop]) |r| {
                        const frag = try xrefItem(alloc, r.from, r.to, r.kind);
                        try items.append(alloc, frag);
                    }
                } else {
                    // A sentinel match proves an early stop instead of guessing it.
                    const res = scan.xrefsScan(alloc, bin, p.addr, off + want) catch return error.OutOfMemory;
                    defer alloc.free(res.refs);
                    total = res.refs.len;
                    early = res.truncated;
                    const start = @min(off, total);
                    const stop = @min(off + want, total);
                    for (res.refs[start..stop]) |r| {
                        const frag = try xrefItem(alloc, r.from, r.to, r.kind);
                        try items.append(alloc, frag);
                    }
                }
            } else {
                const span = refSpan(bin, p);
                const refs = scan.xrefsFrom(alloc, bin, p.addr, span, @min(off + want, 100_000)) catch return error.OutOfMemory;
                total = refs.len;
                const start = @min(off, total);
                const stop = @min(off + want, total);
                for (refs[start..stop]) |r| {
                    const frag = try xrefItem(alloc, r.from, r.to, r.kind);
                    try items.append(alloc, frag);
                }
            }
            return renderPage(alloc, items.items, @intCast(total), off, BYTE_CAP, early);
        },
        .find_funcs => {
            const cap: usize = @intCast(@min(@max(p.limit, 1), 100_000));
            const found = scan.findFunctions(alloc, bin, cap) catch return error.OutOfMemory;
            const merged = try mergeFunctions(alloc, bin, found);
            return functionsJson(alloc, merged, p.offset, p.limit);
        },
        .decompile => return decompileObject(io, alloc, bin, p, cache),
    }
    unreachable;
}


/// Function dossier for one decompiled address.
const DFunc = struct {
    addr: u64,
    depth: u32,
    size: u64,
    name: []const u8,
    backend: []const u8,
    kind: []const u8,
    code: []const u8,
    code_truncated: bool,
    callers: []const u64,
    callees: []const u64,
};

fn renderDFunc(alloc: Allocator, f: DFunc) ![]const u8 {
    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("{\"addr\":");
    try jaddr(&w, f.addr);
    try w.writer.print(",\"depth\":{d},\"size\":{d},\"name\":", .{ f.depth, f.size });
    try jstr(&w, f.name);
    try w.writer.writeAll(",\"backend\":");
    try jstr(&w, f.backend);
    try w.writer.writeAll(",\"kind\":");
    try jstr(&w, f.kind);
    try w.writer.writeAll(",\"callers\":[");
    for (f.callers, 0..) |c, i| {
        if (i > 0) try w.writer.writeAll(",");
        try jaddr(&w, c);
    }
    try w.writer.writeAll("],\"callees\":[");
    for (f.callees, 0..) |c, i| {
        if (i > 0) try w.writer.writeAll(",");
        try jaddr(&w, c);
    }
    try w.writer.print("],\"code_truncated\":{s},\"code\":", .{if (f.code_truncated) "true" else "false"});
    try jstr(&w, f.code);
    try w.writer.writeAll("}");
    return w.toOwnedSlice();
}

/// Envelope with a caller-supplied header fragment (fields before the item
/// array), item key, and the same byte-cap loop as every other list.
fn renderWithHeader(alloc: Allocator, comptime key: []const u8, header: []const u8, items: []const []const u8) ![]const u8 {
    var count = items.len;
    var dropped = false;
    while (true) {
        var w = W.init(alloc);
        errdefer w.deinit();
        try w.writer.writeAll("{");
        try w.writer.writeAll(header);
        try w.writer.print(",\"{s}\":[", .{key});
        for (items[0..count], 0..) |it, i| {
            if (i > 0) try w.writer.writeAll(",");
            try w.writer.writeAll(it);
        }
        try w.writer.print("],\"returned\":{d},\"truncated\":{s}}}", .{
            count, if (dropped) "true" else "false",
        });
        const slice = try w.toOwnedSlice();
        if (slice.len <= BYTE_CAP or count == 0) return slice;
        alloc.free(slice);
        count -= 1;
        dropped = true;
    }
}

/// Decompile a function dossier: native x86 lifter first (see
/// native_decompile.zig), rizin + rz-ghidra as the fallback.
///
/// * `addr != 0` — the root function, plus its direct callees when
///   `--depth` > 0 (BFS, capped by `--max-funcs`), each with callers and
///   callees resolved from the binary itself.
/// * `addr == 0` and `--grep` — decompile up to `--max-funcs` functions
///   (largest first) and report bodies containing the substring.
///
/// All functions share one rizin process: `aa` runs once, so a dossier of
/// eight functions costs one analysis instead of eight.
fn decompileObject(io: std.Io, alloc: Allocator, bin: *const Binary, p: Params, cache: ?*OpCache) OpError![]const u8 {
    if (p.addr == 0) {
        if (p.grep) |pat| return grepDecompile(io, alloc, bin, p, pat);
        return error.BadAddress;
    }

    const max_funcs: usize = if (p.max_funcs == 0) 8 else @min(p.max_funcs, 64);
    const work = try collectGraph(alloc, bin, p.addr, p.depth, max_funcs);
    defer alloc.free(work.addrs);
    defer alloc.free(work.depths);

    var codes = try batchDecompile(io, alloc, bin, work.addrs, p.name, p.addr);
    defer {
        var it = codes.iterator();
        while (it.next()) |kv| alloc.free(kv.value_ptr.*.code);
        codes.deinit();
    }

    // All caller lists in one batched scan (or session-index lookups)
    // instead of one full exec-map scan per function.
    var sites_map = callerSitesMap(alloc, bin, if (p.callers) work.addrs else work.addrs[0..@min(work.addrs.len, 1)], 16, cache) catch return error.OutOfMemory;
    defer freeSitesMap(alloc, &sites_map);

    var funcs: std.ArrayList(DFunc) = .empty;
    defer funcs.deinit(alloc);
    for (work.addrs, 0..) |fa, idx| {
        const entry = codes.get(fa);
        const raw_code = if (entry) |e| e.code else "";
        const code_capped = raw_code.len > MAX_CODE;
        const code = if (code_capped) raw_code[0..MAX_CODE] else raw_code;
        const kind = if (entry) |e| e.kind else "unavailable";
        const backend = if (entry) |e| e.backend else "rizin";
        const want_callers = idx == 0 or p.callers;
        const raw_sites = if (want_callers) sites_map.get(fa) orelse &.{} else &.{};
        // Dossier callers are containing functions, not raw call sites:
        // sites mid-instruction and duplicates across one function are
        // agent noise (IDA lists caller functions).
        const callers = if (want_callers) try containingFuncsOfSites(alloc, bin, raw_sites, 16) else try alloc.alloc(u64, 0);
        const callees = try calleeAddrs(alloc, bin, fa, 16);
        try funcs.append(alloc, .{
            .addr = fa,
            .size = funcSize(bin, fa),
            .name = funcName(bin, fa),
            .backend = backend,
            .kind = kind,
            .code = code,
            .code_truncated = code_capped,
            .callers = callers,
            .callees = callees,
            .depth = work.depths[idx],
        });
    }

    var header = W.init(alloc);
    errdefer header.deinit();
    try header.writer.writeAll("\"schema_version\":1,\"path\":");
    try jstr(&header, bin.path);
    try header.writer.writeAll(",\"addr\":");
    try jaddr(&header, p.addr);
    try header.writer.print(",\"depth\":{d},\"requested_max\":{d},\"truncated_graph\":{s}", .{
        p.depth, max_funcs, if (work.truncated) "true" else "false",
    });

    var frags: std.ArrayList([]const u8) = .empty;
    defer {
        for (frags.items) |f| alloc.free(f);
        frags.deinit(alloc);
    }
    for (funcs.items) |f| try frags.append(alloc, try renderDFunc(alloc, f));

    return renderWithHeader(alloc, "functions", header.written(), frags.items);
}

/// `decompile --grep`: decompile the biggest functions first (code size is a
/// good proxy for logic density), keep bodies that contain the substring.
fn grepDecompile(io: std.Io, alloc: Allocator, bin: *const Binary, p: Params, pat: []const u8) OpError![]const u8 {
    const max_funcs: usize = if (p.max_funcs == 0) 24 else @min(p.max_funcs, 256);
    const order = blk: {
        if (bin.functions.len == 0) break :blk try alloc.alloc(u64, 0);
        const idx = try alloc.alloc(u64, bin.functions.len);
        defer alloc.free(idx);
        for (idx, 0..) |*slot, i| slot.* = i;
        std.sort.block(u64, idx, bin, struct {
            fn lt(b: *const Binary, a: u64, c: u64) bool {
                const fa = b.functions[@intCast(a)];
                const fc = b.functions[@intCast(c)];
                if (fa.size != fc.size) return fa.size > fc.size;
                return fa.addr < fc.addr;
            }
        }.lt);
        const take = @min(bin.functions.len, max_funcs);
        const addrs = try alloc.alloc(u64, take);
        for (addrs, 0..) |*slot, i| slot.* = bin.functions[@intCast(idx[i])].addr;
        break :blk addrs;
    };
    defer alloc.free(order);

    var codes = try batchDecompile(io, alloc, bin, order, null, null);
    defer {
        var it = codes.iterator();
        while (it.next()) |kv| alloc.free(kv.value_ptr.*.code);
        codes.deinit();
    }

    var header = W.init(alloc);
    errdefer header.deinit();
    try header.writer.writeAll("\"schema_version\":1,\"path\":");
    try jstr(&header, bin.path);
    try header.writer.writeAll(",\"grep\":");
    try jstr(&header, pat);
    try header.writer.print(",\"scanned\":{d}", .{order.len});

    var frags: std.ArrayList([]const u8) = .empty;
    defer {
        for (frags.items) |f| alloc.free(f);
        frags.deinit(alloc);
    }
    for (order) |fa| {
        const entry = codes.get(fa) orelse continue;
        const snippet = matchSnippet(alloc, entry.code, pat) orelse continue;
        defer alloc.free(snippet);
        var fw = W.init(alloc);
        errdefer fw.deinit();
        try fw.writer.writeAll("{\"addr\":");
        try jaddr(&fw, fa);
        try fw.writer.writeAll(",\"name\":");
        try jstr(&fw, funcName(bin, fa));
        try fw.writer.writeAll(",\"size\":");
        try fw.writer.print("{d}", .{funcSize(bin, fa)});
        try fw.writer.writeAll(",\"snippet\":");
        try jstr(&fw, snippet);
        try fw.writer.writeAll("}");
        try frags.append(alloc, try fw.toOwnedSlice());
    }
    return renderWithHeader(alloc, "matches", header.written(), frags.items);
}

const CodeEntry = struct { code: []const u8, kind: []const u8, backend: []const u8 };

/// Decompile every address: the native x86 lifter first (instant, no
/// subprocess), then whatever it rejects goes to one rizin process, which
/// falls back to `pdf` for functions where `pdg` returned nothing.
/// rz-ghidra needs seconds on very large functions (the biggest shipping
/// functions here are ~270 KB of code). Anything above this is reported as
/// `skipped_large` instead of stalling a whole batch.
const MAX_PDG_FUNC: u64 = 32 * 1024;

/// Per-function code ceiling. Keeps one giant ghidra body inside the global
/// byte cap instead of letting it push every other function out.
const MAX_CODE: usize = 96 * 1024;

fn batchDecompile(
    io: std.Io,
    alloc: Allocator,
    bin: *const Binary,
    addrs: []const u64,
    root_name: ?[]const u8,
    exempt: ?u64,
) OpError!std.AutoHashMap(u64, CodeEntry) {
    var result: std.AutoHashMap(u64, CodeEntry) = .init(alloc);
    if (addrs.len == 0) return result;

    // Native pass first: aire's own lifter answers x86/x86_64 outright at any
    // size rizin would skip. Anything it rejects falls through: oversized
    // non-root functions are reported skipped_large (that is rizin's budget),
    // the rest go to one rizin process below.
    var remaining: std.ArrayList(u64) = .empty;
    defer remaining.deinit(alloc);
    for (addrs) |a| {
        const is_root = exempt != null and a == exempt.?;
        const hint: []const u8 = if (is_root) (root_name orelse funcName(bin, a)) else funcName(bin, a);
        if (native_dec.decompile(alloc, bin, a, funcSize(bin, a), hint)) |code| {
            try result.put(a, .{ .code = code, .kind = "native", .backend = "aire-native" });
            continue;
        } else |err| switch (err) {
            error.UnsupportedArch, error.BadAddress, error.CapstoneFailed, error.Empty => {},
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        }
        if (!is_root and funcSize(bin, a) > MAX_PDG_FUNC) {
            try result.put(a, .{ .code = "", .kind = "skipped_large", .backend = "rizin+rz-ghidra" });
            continue;
        }
        try remaining.append(alloc, a);
    }
    if (remaining.items.len == 0) return result;

    var got = try runBatch(io, alloc, bin.path, remaining.items, root_name, "pdg");
    defer got.map.deinit();
    var missing: std.ArrayList(u64) = .empty;
    defer missing.deinit(alloc);

    for (remaining.items) |a| {
        if (got.map.get(a)) |body| {
            try result.put(a, .{ .code = body, .kind = "decompile", .backend = "rizin+rz-ghidra" });
        } else {
            try missing.append(alloc, a);
        }
    }
    // A timed-out pdg batch is not retried with pdf: those functions are the
    // expensive ones, and disassembly text is noise for a code search.
    if (missing.items.len > 0 and !got.timed_out) {
        var got2 = try runBatch(io, alloc, bin.path, missing.items, null, "pdf");
        defer got2.map.deinit();
        for (missing.items) |a| {
            if (got2.map.get(a)) |body| {
                try result.put(a, .{ .code = body, .kind = "disassembly", .backend = "rizin+pdf" });
            } else {
                try result.put(a, .{ .code = "", .kind = "unavailable", .backend = "rizin" });
            }
        }
    } else if (missing.items.len > 0) {
        for (missing.items) |a| {
            try result.put(a, .{ .code = "", .kind = "timeout", .backend = "rizin" });
        }
    }
    return result;
}

/// One rizin run for many functions: `aa` once, then per-address
/// `s; af; [afn;] echo MARK; <cmd>; echo ENDMARK`. Returns owned bodies.
fn runBatch(
    io: std.Io,
    alloc: Allocator,
    path: []const u8,
    addrs: []const u64,
    root_name: ?[]const u8,
    cmd: []const u8,
) OpError!BatchResult {
    var script = W.init(alloc);
    defer script.deinit();
    try script.writer.writeAll("aa;\n");
    for (addrs, 0..) |a, i| {
        try script.writer.print("s 0x{x}; af;", .{a});
        if (i == 0) {
            if (root_name) |nm| {
                if (isIdent(nm)) try script.writer.print("afn {s};", .{nm});
            }
        }
        try script.writer.print("echo AIREB:{x}; {s}; echo AIREE:{x};\n", .{ a, cmd, a });
    }

    var out = BatchResult{ .map = .init(alloc) };
    const res = (try runRizin(io, alloc, path, script.written())) orelse return out;
    out.timed_out = res.timed_out;
    defer {
        alloc.free(res.stdout);
        alloc.free(res.stderr);
    }
    const clean = try stripAnsi(alloc, res.stdout);
    defer alloc.free(clean);

    var cur: ?u64 = null;
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(alloc);
    var it = std.mem.splitScalar(u8, clean, '\n');
    while (it.next()) |raw| {
        const line = raw;
        if (std.mem.startsWith(u8, line, "AIREB:")) {
            if (cur) |a| try finishBody(alloc, &out.map, a, lines.items);
            lines.clearRetainingCapacity();
            cur = std.fmt.parseInt(u64, std.mem.trim(u8, line[6..], " \r"), 16) catch null;
            continue;
        }
        if (std.mem.startsWith(u8, line, "AIREE:")) {
            if (cur) |a| try finishBody(alloc, &out.map, a, lines.items);
            lines.clearRetainingCapacity();
            cur = null;
            continue;
        }
        if (cur != null) try lines.append(alloc, line);
    }
    if (cur) |a| try finishBody(alloc, &out.map, a, lines.items);
    return out;
}

const BatchResult = struct { map: std.AutoHashMap(u64, []u8), timed_out: bool = false };

fn finishBody(alloc: Allocator, map: *std.AutoHashMap(u64, []u8), addr: u64, lines: []const []const u8) !void {
    if (lines.len == 0) return;
    const joined = try std.mem.join(alloc, "\n", lines);
    const trimmed = std.mem.trim(u8, joined, " \n\r");
    if (!isCodeOutput(trimmed)) {
        alloc.free(joined);
        return;
    }
    const body = try alloc.dupe(u8, trimmed);
    alloc.free(joined);
    // A renamed/echoed duplicate replaces an empty earlier answer.
    const gop = try map.getOrPut(addr);
    if (gop.found_existing) alloc.free(gop.value_ptr.*);
    gop.value_ptr.* = body;
}

fn isIdent(s: []const u8) bool {
    if (s.len == 0 or s.len > 200) return false;
    for (s) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '$' or c == '.')) return false;
    }
    return true;
}

const Graph = struct { addrs: []u64, depths: []u32, truncated: bool };

/// BFS over direct call edges starting at `root`, bounded by `max_funcs`.
fn collectGraph(alloc: Allocator, bin: *const Binary, root: u64, depth: u32, max_funcs: usize) !Graph {
    var addrs: std.ArrayList(u64) = .empty;
    errdefer addrs.deinit(alloc);
    var depths: std.ArrayList(u32) = .empty;
    errdefer depths.deinit(alloc);
    var seen: std.AutoHashMap(u64, void) = .init(alloc);
    defer seen.deinit();

    try addrs.append(alloc, root);
    try depths.append(alloc, 0);
    try seen.put(root, {});

    var truncated = false;
    var i: usize = 0;
    while (i < addrs.items.len) : (i += 1) {
        const fa = addrs.items[i];
        const d = depths.items[i];
        if (d >= depth) continue;
        const size = funcSize(bin, fa);
        const callees = scan.directCallees(alloc, bin, fa, size, 64) catch continue;
        defer alloc.free(callees);
        for (callees) |c| {
            if (seen.contains(c)) continue;
            if (addrs.items.len >= max_funcs) {
                truncated = true;
                break;
            }
            try addrs.append(alloc, c);
            try depths.append(alloc, d + 1);
            try seen.put(c, {});
        }
    }
    const depths_slice = try depths.toOwnedSlice(alloc);
    errdefer alloc.free(depths_slice);
    return .{
        .addrs = try addrs.toOwnedSlice(alloc),
        .depths = depths_slice,
        .truncated = truncated,
    };
}

/// Reverse BFS twin of `collectGraph`: nodes are containing functions of
/// direct callers. `callerFuncs` falls back to the raw call site when no
/// function contains it, so stripped binaries still walk.
fn collectCallersGraph(alloc: Allocator, bin: *const Binary, root: u64, depth: u32, max_funcs: usize, cache: ?*OpCache) !Graph {
    var addrs: std.ArrayList(u64) = .empty;
    errdefer addrs.deinit(alloc);
    var depths: std.ArrayList(u32) = .empty;
    errdefer depths.deinit(alloc);
    var seen: std.AutoHashMap(u64, void) = .init(alloc);
    defer seen.deinit();

    try addrs.append(alloc, root);
    try depths.append(alloc, 0);
    try seen.put(root, {});

    var truncated = false;
    var level_start: usize = 0;
    var d: u32 = 0;
    while (d < depth and level_start < addrs.items.len) : (d += 1) {
        // Index-based frontier access: appending may reallocate the
        // addrs buffer, so no slice into it may outlive an append.
        const frontier_end = addrs.items.len;
        const sites_map = try callerSitesMap(alloc, bin, addrs.items[level_start..frontier_end], 4096, cache);
        var sites_map_mut = sites_map;
        defer freeSitesMap(alloc, &sites_map_mut);
        var k = level_start;
        while (k < frontier_end) : (k += 1) {
            const fa = addrs.items[k];
            const sites = sites_map_mut.get(fa) orelse continue;
            const funcs = try containingFuncsOfSites(alloc, bin, sites, 64);
            defer alloc.free(funcs);
            for (funcs) |cand| {
                if (seen.contains(cand)) continue;
                if (addrs.items.len >= max_funcs) {
                    truncated = true;
                    break;
                }
                try addrs.append(alloc, cand);
                try depths.append(alloc, d + 1);
                try seen.put(cand, {});
            }
            if (truncated) break;
        }
        level_start = frontier_end;
        if (truncated) break;
    }
    const depths_slice = try depths.toOwnedSlice(alloc);
    errdefer alloc.free(depths_slice);
    return .{
        .addrs = try addrs.toOwnedSlice(alloc),
        .depths = depths_slice,
        .truncated = truncated,
    };
}

fn funcSize(bin: *const Binary, addr: u64) u64 {
    for (bin.functions) |f| {
        if (f.addr == addr and f.size > 0) return @min(f.size, 1 << 20);
    }
    var next: u64 = 0;
    for (bin.functions) |f| {
        if (f.addr > addr and (next == 0 or f.addr < next)) next = f.addr;
    }
    if (next != 0) return @min(next - addr, 1 << 20);
    for (bin.maps) |m| {
        const span = @max(m.mem_size, m.file_size);
        if (addr >= m.va and addr < m.va +% span) {
            return @min(m.va + span - addr, 1 << 20);
        }
    }
    return 0;
}

fn funcName(bin: *const Binary, addr: u64) []const u8 {
    for (bin.functions) |f| {
        if (f.addr == addr and f.name.len > 0) return f.name;
    }
    for (bin.exports) |e| {
        if (e.va == addr) return e.name orelse "";
    }
    return "";
}

/// Direct caller sites for many targets in ONE scan (or one session-index
/// lookup per target when cached). Values are sorted `from` addresses,
/// capped at `per_limit` per target. Caller frees with `freeSitesMap`.
fn callerSitesMap(alloc: Allocator, bin: *const Binary, targets: []const u64, per_limit: usize, cache: ?*OpCache) !std.AutoHashMap(u64, []u64) {
    var out = std.AutoHashMap(u64, []u64).init(alloc);
    errdefer {
        var it = out.valueIterator();
        while (it.next()) |v| alloc.free(v.*);
        out.deinit();
    }
    if (cache) |c| {
        const idx = try c.index(bin);
        for (targets) |t| {
            const refs = idx.groups.get(t) orelse continue;
            const n = @min(refs.len, per_limit);
            const froms = try alloc.alloc(u64, n);
            for (refs[0..n], 0..) |r, k| froms[k] = r.from;
            std.sort.block(u64, froms, {}, std.sort.asc(u64));
            try out.put(t, froms);
        }
        return out;
    }
    var groups = try scan.xrefsToMany(alloc, bin, targets, per_limit);
    defer scan.freeXrefGroups(alloc, &groups);
    var it = groups.iterator();
    while (it.next()) |kv| {
        const refs = kv.value_ptr.*;
        const froms = try alloc.alloc(u64, refs.len);
        for (refs, 0..) |r, k| froms[k] = r.from;
        std.sort.block(u64, froms, {}, std.sort.asc(u64));
        try out.put(kv.key_ptr.*, froms);
    }
    return out;
}

fn freeSitesMap(alloc: Allocator, map: *std.AutoHashMap(u64, []u64)) void {
    var it = map.valueIterator();
    while (it.next()) |v| alloc.free(v.*);
    map.deinit();
}

/// Containing functions of caller `sites`: site -> nearest sized/containing
/// function (raw site when none is known), deduplicated, sorted, capped.
fn containingFuncsOfSites(alloc: Allocator, bin: *const Binary, sites: []const u64, limit: usize) ![]u64 {
    var seen: std.AutoHashMap(u64, void) = .init(alloc);
    defer seen.deinit();
    var out: std.ArrayList(u64) = .empty;
    errdefer out.deinit(alloc);
    for (sites) |s| {
        const f = containingFunc(bin, s) orelse s;
        if (seen.contains(f)) continue;
        try seen.put(f, {});
        try out.append(alloc, f);
        if (out.items.len >= limit) break;
    }
    std.sort.block(u64, out.items, {}, std.sort.asc(u64));
    return out.toOwnedSlice(alloc);
}

fn callerAddrs(alloc: Allocator, bin: *const Binary, addr: u64, limit: usize, cache: ?*OpCache) ![]const u64 {
    if (cache) |c| {
        const idx = try c.index(bin);
        const refs = idx.groups.get(addr) orelse return alloc.alloc(u64, 0);
        const n = @min(refs.len, limit);
        const out = try alloc.alloc(u64, n);
        for (refs[0..n], 0..) |r, k| out[k] = r.from;
        std.sort.block(u64, out, {}, std.sort.asc(u64));
        return out;
    }
    // xrefsTo's only error is OOM (scan failures are empty results).
    const refs = scan.xrefsTo(alloc, bin, addr, limit) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer alloc.free(refs);
    const out = try alloc.alloc(u64, refs.len);
    for (refs, 0..) |r, i| out[i] = r.from;
    std.sort.block(u64, out, {}, std.sort.asc(u64));
    return out;
}

fn calleeAddrs(alloc: Allocator, bin: *const Binary, addr: u64, limit: usize) ![]u64 {
    // directCallees' only error is OOM; non-OOM failures are already
    // empty results inside scan. Propagate OOM instead of hiding it.
    return scan.directCallees(alloc, bin, addr, funcSize(bin, addr), limit) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
    };
}

/// Function containing `site`, when the symbol table proves it (site in
/// [f.addr, f.addr+f.size) for a sized entry, else the nearest known
/// function start at or below the site — the only available attribution for
/// size-0 entries such as ELF eh_frame recoveries).
fn containingFunc(bin: *const Binary, site: u64) ?u64 {
    var containing: ?u64 = null;
    var best_below: ?u64 = null;
    for (bin.functions) |f| {
        if (f.addr > site) continue;
        if (best_below == null or f.addr > best_below.?) best_below = f.addr;
        if (f.size > 0 and site < f.addr +% f.size) {
            if (containing == null or f.addr > containing.?) containing = f.addr;
        }
    }
    return containing orelse best_below;
}

/// Distinct containing functions of direct callers of `addr`, sorted.
fn callerFuncs(alloc: Allocator, bin: *const Binary, addr: u64, limit: usize, cache: ?*OpCache) ![]u64 {
    const sites = try callerAddrs(alloc, bin, addr, 4096, cache);
    defer alloc.free(sites);
    return containingFuncsOfSites(alloc, bin, sites, limit);
}

/// First non-empty line containing `pat`, trimmed and length-capped.
fn matchSnippet(alloc: Allocator, code: []const u8, pat: []const u8) ?[]u8 {
    var it = std.mem.splitScalar(u8, code, '\n');
    while (it.next()) |line| {
        if (std.mem.indexOf(u8, line, pat) == null) continue;
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0) continue;
        const cap = @min(t.len, 400);
        return alloc.dupe(u8, t[0..cap]) catch null;
    }
    return null;
}

/// Runs one rizin script and returns ANSI-stripped output when it looks like
/// real code; null when the tool is missing, times out, fails, or answers with
/// usage/error text.
fn tryDecompile(io: std.Io, alloc: Allocator, path: []const u8, script: []const u8) OpError!?[]u8 {
    const res = (try runRizin(io, alloc, path, script)) orelse return null;
    defer { alloc.free(res.stdout); alloc.free(res.stderr); }
    if (res.term != .exited or res.term.exited != 0) return null;
    const clean = try stripAnsi(alloc, res.stdout);
    if (isCodeOutput(clean)) return clean;
    alloc.free(clean);
    return null;
}

/// A backend answer is real code only when it is non-empty and is neither a
/// command usage dump nor an error line.
fn isCodeOutput(s: []const u8) bool {
    if (s.len == 0) return false;
    if (std.mem.startsWith(u8, s, "Usage: ")) return false;
    if (std.mem.startsWith(u8, s, "ERROR")) return false;
    if (std.mem.indexOf(u8, s, "Unknown command") != null) return false;
    return true;
}

const ToolResult = struct { stdout: []u8, stderr: []u8, term: std.process.Child.Term, timed_out: bool = false };

/// Hard wall-clock budget: 20 s of analysis plus 3 s per scripted function,
/// capped at 300 s. `std.process.run`'s timeout only bounds each pipe read,
/// so a runaway script needs an external kill — `timeout(1)` on POSIX.
fn budgetSeconds(script: []const u8) u64 {
    const marks = std.mem.count(u8, script, "AIREB:");
    // A single function gets a generous budget: root dossiers are deliberate.
    if (marks <= 1) return 90;
    return @min(12 + 2 * @as(u64, @intCast(marks)), 90);
}

fn runRizin(io: std.Io, alloc: Allocator, path: []const u8, script: []const u8) OpError!?ToolResult {
    const secs = try std.fmt.allocPrint(alloc, "{d}", .{budgetSeconds(script)});

    defer alloc.free(secs);
    const argv_buf = if (@import("builtin").os.tag == .windows) [_][]const u8{
        "rizin", "-q", "-2", "-e", "scr.color=0", "-e", "scr.utf8=0", "-c", script, path,
    } else [_][]const u8{
        "timeout", "-s", "KILL", secs, "rizin", "-q", "-2", "-e", "scr.color=0", "-e", "scr.utf8=0", "-c", script, path,
    };
    const res = std.process.run(alloc, io, .{
        .argv = &argv_buf,
        .stdout_limit = .limited(16 * 1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    }) catch |e| switch (e) {
        error.FileNotFound => return null,
        error.Timeout => return null,
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    // timeout(1) exits 124 when it had to kill the child. Whatever rizin
    // flushed before the kill is still parsed: completed functions count.
    // Killed by our own deadline: timeout(1) ends the child with SIGKILL, so
    // the Term we see is `.signal`, not the 124/137 exit status.
    const timed_out = res.term == .signal or (res.term == .exited and res.term.exited == 124);
    return .{ .stdout = res.stdout, .stderr = res.stderr, .term = res.term, .timed_out = timed_out };
}

fn stripAnsi(alloc: Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == 0x1b) {
            if (i + 1 < s.len and s[i + 1] == '[') {
                i += 2;
                while (i < s.len and !(s[i] >= 0x40 and s[i] <= 0x7e)) i += 1;
                if (i < s.len) i += 1;
                continue;
            }
            if (i + 1 < s.len and (s[i + 1] == '(' or s[i + 1] == ')')) {
                i += 3;
                continue;
            }
            if (i + 1 < s.len and s[i + 1] == ']') {
                i += 2;
                while (i < s.len and s[i] != 0x07) {
                    if (s[i] == 0x1b and i + 1 < s.len and s[i + 1] == '\\') { i += 2; break; }
                    i += 1;
                }
                if (i < s.len and s[i] == 0x07) i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        try out.append(alloc, s[i]);
        i += 1;
    }
    var end = out.items.len;
    while (end > 0 and (out.items[end - 1] == '\n' or out.items[end - 1] == ' ' or out.items[end - 1] == '\r')) end -= 1;
    out.shrinkRetainingCapacity(end);
    return out.toOwnedSlice(alloc);
}

/// Text-mode flags: only what differs from the default, so an ordinary
/// binary does not print twelve lines of `false`.
fn infoFlagsText(w: *W, f: model.Flags) !void {
    inline for (.{
        .{ "is_dll", f.is_dll },        .{ "is_dotnet", f.is_dotnet },
        .{ "is_stripped", f.is_stripped }, .{ "has_tls", f.has_tls },
        .{ "has_relocs", f.has_relocs }, .{ "has_signature", f.has_signature },
        .{ "has_debug", f.has_debug },   .{ "packed_hint", f.packed_hint },
    }) |pair| {
        if (pair[1]) try w.writer.print("{s}: true\n", .{pair[0]});
    }
    if (f.forwarded_exports != 0) try w.writer.print("forwarded_exports: {d}\n", .{f.forwarded_exports});
    if (f.delay_imports != 0) try w.writer.print("delay_imports: {d}\n", .{f.delay_imports});
    if (f.overlay_size != 0) try w.writer.print("overlay_size: {d}\n", .{f.overlay_size});
    if (f.checksum != 0) try w.writer.print("checksum: 0x{x}\n", .{f.checksum});
}

/// Human text rendering for CLI without --json.
pub fn runOpText(io: std.Io, alloc: Allocator, bin: *const Binary, op: Op, p: Params, cache: ?*OpCache) OpError![]const u8 {
    const json = try runOp(io, alloc, bin, op, p, cache);
    var w = W.init(alloc);
    errdefer w.deinit();
    switch (op) {
        .info => {
            const hex = model.sha256Hex(bin.sha256);
            const f = bin.flags;
            try w.writer.print("path: {s}\nformat: {s}\narch: {s}\nis64: {}\nload_base: 0x{x}\nentrypoint: 0x{x}\nsha256: {s}\nsize: {d}\nsections: {d}\nimport_modules: {d}\nexports: {d}\nfunctions: {d}\n", .{
                bin.path, @tagName(bin.format), @tagName(bin.arch), bin.is64, bin.load_base, bin.entrypoint, &hex, bin.data.len, bin.sections.len, bin.imports.len, bin.exports.len, bin.functions.len,
            });
            try infoFlagsText(&w, f);
            try w.writer.print("slices: {d}\nrelocs: {d}\n", .{ bin.slices.len, bin.relocs.len });
        },
        .sections => {
            for (pageSlice(model.Section, bin.sections, p.offset, @min(p.limit, 1000))) |s| {
                try w.writer.print("0x{x} {s} vsize={d} raw={d} off={d} {s}{s}{s}\n", .{
                    s.va, s.name, s.vsize, s.raw_size, s.file_offset,
                    if (s.rights & 1 != 0) "r" else "-", if (s.rights & 2 != 0) "w" else "-", if (s.rights & 4 != 0) "x" else "-",
                });
            }
        },
        .imports => {
            for (pageSlice(model.ImportModule, bin.imports, p.offset, @min(p.limit, 1000))) |m| {
                try w.writer.print("[{s}] {d} symbols\n", .{ m.dll, m.symbols.len });
                for (m.symbols) |sym| {
                    if (sym.name) |n| {
                        try w.writer.print("  {s} iat=0x{x}\n", .{ n, sym.iat_va });
                    } else if (sym.ordinal) |o| {
                        try w.writer.print("  ordinal {d} iat=0x{x}\n", .{ o, sym.iat_va });
                    }
                }
            }
        },
        .exports => {
            for (pageSlice(model.ExportSym, bin.exports, p.offset, @min(p.limit, 1000))) |e| {
                try w.writer.print("0x{x} ord={d} {s}\n", .{ e.va, e.ordinal, e.name orelse "" });
            }
        },
        .functions => {
            for (pageSlice(model.FuncSym, bin.functions, p.offset, @min(p.limit, 1000))) |f| {
                try w.writer.print("0x{x} {s} size={d}\n", .{ f.addr, f.name, f.size });
            }
        },
        .strings => {
            // Render from the already-computed JSON page: rescanning here
            // would double the strings cost on every text invocation.
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const items = parsed.value.object.get("items") orelse return error.WriteFailed;
            for (items.array.items) |iv| {
                const h = iv.object;
                try w.writer.print("{s} [{s}] {s}\n", .{ h.get("addr").?.string, h.get("kind").?.string, h.get("text").?.string });
            }
        },
        .disasm => try disasmText(&w, io, alloc, bin, p.addr, p, cache),
        .entry => {
            if (bin.entrypoint == 0) return error.BadAddress;
            try disasmText(&w, io, alloc, bin, bin.entrypoint, p, cache);
        },
        .bytes => {
            const want: usize = @intCast(@min(p.len, MAX_BYTES));
            const got = bin.bytesAt(p.addr, want) orelse return error.BadAddress;
            try w.writer.writeAll(try hexdumpText(alloc, p.addr, got));
        },
        .slices => {
            for (pageSlice(model.Slice, bin.slices, p.offset, @min(p.limit, 1000))) |s| {
                try w.writer.print("off={d} size={d} arch={s} is64={} cputype=0x{x} cpusubtype=0x{x}\n", .{
                    s.file_off, s.size, @tagName(s.arch), s.is64, s.cputype, s.cpusubtype,
                });
            }
        },
        .relocs => {
            for (pageSlice(model.Reloc, bin.relocs, p.offset, @min(p.limit, 1000))) |r| {
                try w.writer.print("0x{x} {s} {s} addend={d}\n", .{ r.addr, r.kind, r.symbol orelse "-", r.addend });
            }
        },
        .sigscan => {
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const ms = parsed.value.object.get("matches") orelse return error.WriteFailed;
            for (ms.array.items) |mv| {
                const m = mv.object;
                try w.writer.writeAll(m.get("addr").?.string);
                if (m.get("resolved")) |rv| {
                    if (rv != .null) try w.writer.print(", resolved {s}", .{rv.string});
                }
                try w.writer.writeAll("\n");
            }
        },
        .siggen => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .xrefs_to, .xrefs_from => {
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const items = parsed.value.object.get("items") orelse return error.WriteFailed;
            for (items.array.items) |iv| {
                const r = iv.object;
                try w.writer.print("{s} -> {s} ({s})\n", .{ r.get("from").?.string, r.get("to").?.string, r.get("kind").?.string });
            }
        },
        .find_funcs => {
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const items = parsed.value.object.get("items") orelse return error.WriteFailed;
            for (items.array.items) |iv| {
                const f = iv.object;
                try w.writer.print("{s} {s} size={d}\n", .{ f.get("addr").?.string, f.get("name").?.string, f.get("size").?.integer });
            }
        },
        .survey => {
            const hex = model.sha256Hex(bin.sha256);
            try w.writer.print("path: {s}\nformat: {s}\narch: {s}\nload_base: 0x{x}\nentrypoint: 0x{x}\nsha256: {s}\nsize: {d}\n", .{
                bin.path, @tagName(bin.format), @tagName(bin.arch), bin.load_base, bin.entrypoint, &hex, bin.data.len,
            });
            // Sections/counts/strings come from the JSON survey already
            // computed by runOp; recomputing entropy + a second string
            // scan here doubled text-mode survey cost.
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const root = parsed.value.object;
            try w.writer.writeAll("sections:\n");
            if (root.get("sections")) |secs| {
                for (secs.array.items) |sv| {
                    const s = sv.object;
                    try w.writer.print("{s} {s} size={d} entropy={d:.4} {s}\n", .{
                        s.get("va").?.string, s.get("name").?.string,
                        s.get("vsize").?.integer, s.get("entropy").?.float,
                        s.get("rights").?.string,
                    });
                }
            }
            const counts = root.get("counts").?.object;
            try w.writer.print("counts: import_symbols={d} import_modules={d} exports={d} functions={d} strings={d}\n", .{
                counts.get("import_symbols").?.integer, counts.get("import_modules").?.integer,
                counts.get("exports").?.integer, counts.get("functions").?.integer,
                root.get("string_count").?.integer,
            });
            try w.writer.writeAll("top_strings:\n");
            if (root.get("top_strings")) |tops| {
                for (tops.array.items) |tv| {
                    const t = tv.object;
                    try w.writer.print("{s} {s}\n", .{ t.get("addr").?.string, t.get("text").?.string });
                }
            }
        },
        .cfg => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .callgraph => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .rename => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .comment => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .decrypt_strings => {
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
        .decompile => {
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, json, .{}) catch return error.WriteFailed;
            defer parsed.deinit();
            const root = parsed.value.object;
            if (root.get("functions")) |fs| {
                for (fs.array.items) |fv| {
                    const f = fv.object;
                    try w.writer.print("; {s} @ {s} size={d} depth={d} [{s}/{s}]\n", .{
                        f.get("name").?.string,
                        f.get("addr").?.string,
                        f.get("size").?.integer,
                        f.get("depth").?.integer,
                        f.get("backend").?.string,
                        f.get("kind").?.string,
                    });
                    if (f.get("callers")) |cl| {
                        if (cl.array.items.len > 0) {
                            try w.writer.writeAll("; callers:");
                            for (cl.array.items) |a| try w.writer.print(" {s}", .{a.string});
                            try w.writer.writeAll("\n");
                        }
                    }
                    try w.writer.writeAll(f.get("code").?.string);
                    try w.writer.writeAll("\n\n");
                }
                return w.toOwnedSlice();
            }
            if (root.get("matches")) |ms| {
                for (ms.array.items) |mv| {
                    const m = mv.object;
                    try w.writer.print("{s} {s} size={d}: {s}\n", .{
                        m.get("addr").?.string,
                        m.get("name").?.string,
                        m.get("size").?.integer,
                        m.get("snippet").?.string,
                    });
                }
                return w.toOwnedSlice();
            }
            try w.writer.writeAll(json);
            try w.writer.writeAll("\n");
        },
    }
    return w.toOwnedSlice();
}

test "page envelope marks a lower bound when the scan stopped early" {
    const alloc = std.testing.allocator;
    const items: [2][]const u8 = .{ "{\"from\":\"0x1\"}", "{\"from\":\"0x2\"}" };
    const out = try renderPageKey(alloc, "items", &items, items.len, 0, BYTE_CAP, true);
    defer alloc.free(out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expect(obj.get("total_lower_bound").?.bool);
    try std.testing.expect(obj.get("truncated").?.bool);
    try std.testing.expectEqual(@as(i64, 0), obj.get("offset").?.integer);
    try std.testing.expectEqual(@as(i64, 2), obj.get("returned").?.integer);
    try std.testing.expectEqual(@as(i64, 2), obj.get("next_offset").?.integer);

    // Without the flag the envelope stays exact and next_offset ends at null.
    const exact = try renderPageKey(alloc, "items", &items, items.len, 0, BYTE_CAP, false);
    defer alloc.free(exact);
    const parsed2 = try std.json.parseFromSlice(std.json.Value, alloc, exact, .{});
    defer parsed2.deinit();
    try std.testing.expect(parsed2.value.object.get("total_lower_bound") == null);
    try std.testing.expect(!parsed2.value.object.get("truncated").?.bool);
    try std.testing.expect(parsed2.value.object.get("next_offset").? == .null);
}

test "rebase shifts every image-relative address by the delta" {
    const alloc = std.testing.allocator;
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = 0x100, .file_off = 0, .file_size = 0x100, .rights = 5 }};
    const secs = [_]model.Section{.{ .name = ".text", .va = 0x1000, .vsize = 0x100, .file_offset = 0, .raw_size = 0x100, .rights = 5 }};
    const exps = [_]model.ExportSym{
        .{ .name = "f", .ordinal = 1, .va = 0x1000 },
        .{ .name = "KERNEL32.Sleep", .ordinal = 2, .va = 0 },
    };
    const funcs = [_]model.FuncSym{.{ .name = "main", .addr = 0x1000, .size = 16 }};
    var syms = [_]model.ImportSym{ .{ .name = "A", .iat_va = 0x1010 }, .{ .name = "B", .iat_va = 0 } };
    var mods = [_]model.ImportModule{.{ .dll = "k.dll", .symbols = &syms }};
    const bin = Binary{
        .path = "t", .data = "", .format = .elf, .arch = .x86_64, .is64 = true,
        .load_base = 0, .entrypoint = 0x1004, .sha256 = @splat(0),
        .maps = &maps, .sections = &secs, .imports = &mods, .exports = &exps, .functions = &funcs,
    };
    const out = try rebase(alloc, &bin, 0x400000);
    defer alloc.free(out.maps);
    defer alloc.free(out.sections);
    defer alloc.free(out.exports);
    defer alloc.free(out.functions);
    defer alloc.free(out.relocs);
    defer alloc.free(out.imports);
    defer for (out.imports) |m| alloc.free(m.symbols);

    try std.testing.expectEqual(@as(u64, 0x400000), out.load_base);
    try std.testing.expectEqual(@as(u64, 0x401004), out.entrypoint);
    try std.testing.expectEqual(@as(u64, 0x401000), out.maps[0].va);
    try std.testing.expectEqual(@as(u64, 0x401000), out.sections[0].va);
    try std.testing.expectEqual(@as(u64, 0x401000), out.functions[0].addr);
    try std.testing.expectEqual(@as(u64, 0x401000), out.exports[0].va);
    try std.testing.expectEqual(@as(u64, 0), out.exports[1].va); // forwarder kept
    try std.testing.expectEqual(@as(u64, 0x401010), out.imports[0].symbols[0].iat_va);
    try std.testing.expectEqual(@as(u64, 0), out.imports[0].symbols[1].iat_va);
    // Shallow: the input arrays are untouched.
    try std.testing.expectEqual(@as(u64, 0x1000), bin.maps[0].va);
}

test "hexdump rows are 16 bytes plus the tail, ascii maps non-printables" {
    const alloc = std.testing.allocator;
    var bytes: [17]u8 = undefined;
    bytes[0] = 0x00;
    @memcpy(bytes[1..16], "ABCDEFGHIJKLMNO");
    bytes[16] = 0x7f;
    const out = try hexdumpText(alloc, 0x1000, &bytes);
    defer alloc.free(out);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, out, "\n"));
    try std.testing.expect(std.mem.startsWith(u8, out, "00001000  00 41 42 "));
    try std.testing.expect(std.mem.indexOf(u8, out, "|.ABCDEFGHIJKLMNO|") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "00001010  7f ") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "|.|") != null);
}

test "arch names and aliases resolve, unknown is null" {
    try std.testing.expectEqual(model.Arch.x86_64, parseArch("x86_64").?);
    try std.testing.expectEqual(model.Arch.x86_64, parseArch("amd64").?);
    try std.testing.expectEqual(model.Arch.x86_64, parseArch("x64").?);
    try std.testing.expectEqual(model.Arch.x86_64, parseArch("X86_64").?);
    try std.testing.expectEqual(model.Arch.x86, parseArch("i386").?);
    try std.testing.expectEqual(model.Arch.aarch64, parseArch("arm64").?);
    try std.testing.expectEqual(model.Arch.aarch64, parseArch("aarch64e").?);
    try std.testing.expectEqual(model.Arch.armthumb, parseArch("thumb").?);
    try std.testing.expectEqual(model.Arch.arm, parseArch("arm").?);
    try std.testing.expect(parseArch("sparc64x") == null);
}

test "page envelope enforces the byte cap" {
    const alloc = std.testing.allocator;
    const big_arr: [9000]u8 = @splat('x');
    const big: []const u8 = &big_arr;
    var items: std.ArrayList([]const u8) = .empty;
    defer items.deinit(alloc);
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        try items.append(alloc, try std.fmt.allocPrint(alloc, "{{\"name\":\"{s}\"}}", .{big}));
    }
    defer for (items.items) |it| alloc.free(it);
    const out = try renderPage(alloc, items.items, items.items.len, 0, BYTE_CAP, false);
    defer alloc.free(out);
    try std.testing.expect(out.len <= BYTE_CAP);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("truncated").?.bool);
    try std.testing.expect(parsed.value.object.get("returned").?.integer < items.items.len);
}

test "mergeFunctions keeps one entry per address and prefers real names" {
    const alloc = std.testing.allocator;
    const named = [_]model.FuncSym{
        .{ .name = "main", .addr = 0x1000, .size = 32 },
        .{ .name = "sub_1100", .addr = 0x1100, .size = 0 },
    };
    const found = [_]model.FuncSym{
        .{ .name = "sub_1000", .addr = 0x1000, .size = 0 }, // duplicate, must lose
        .{ .name = "sub_1100", .addr = 0x1100, .size = 0 }, // same synthetic name
        .{ .name = "sub_1200", .addr = 0x1200, .size = 0 }, // new
    };
    const bin = Binary{
        .path = "t", .data = "", .format = .pe, .arch = .x86_64, .is64 = true,
        .load_base = 0, .entrypoint = 0, .sha256 = @splat(0),
        .maps = &.{}, .sections = &.{}, .imports = &.{}, .exports = &.{},
        .functions = &named,
    };
    const merged = try mergeFunctions(alloc, &bin, &found);
    defer alloc.free(merged);
    try std.testing.expectEqual(@as(usize, 3), merged.len);
    try std.testing.expectEqualStrings("main", merged[0].name);
    try std.testing.expectEqual(@as(u64, 0x1100), merged[1].addr);
    try std.testing.expectEqual(@as(u64, 0x1200), merged[2].addr);
    try std.testing.expectEqual(@as(u64, 32), merged[0].size);
}

test "refSpan uses the function size, else 4 KiB for a bare address" {
    const funcs = [_]model.FuncSym{.{ .name = "f", .addr = 0x1000, .size = 0x40 }};
    const bin = Binary{
        .path = "t", .data = "", .format = .elf, .arch = .x86_64, .is64 = true,
        .load_base = 0, .entrypoint = 0, .sha256 = @splat(0),
        .maps = &.{}, .sections = &.{}, .imports = &.{}, .exports = &.{}, .functions = &funcs,
    };
    try std.testing.expectEqual(@as(u64, 0x40), refSpan(&bin, .{ .addr = 0x1000 }));
    try std.testing.expectEqual(@as(u64, 4096), refSpan(&bin, .{ .addr = 0x2000 }));
    try std.testing.expectEqual(@as(u64, 0x200), refSpan(&bin, .{ .addr = 0x2000, .len = 0x200 }));
}

test "callgraph reverse: containingFunc, callerFuncs, BFS over callers" {
    const alloc = std.testing.allocator;
    // 0x1000: call 0x1010 ; ret        (func a)
    // 0x1010: call 0x1000 ; ret        (func b)
    var bytes: [0x20]u8 = @splat(0x90);
    @memcpy(bytes[0x00..][0..6], &[_]u8{ 0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3 });
    @memcpy(bytes[0x10..][0..6], &[_]u8{ 0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3 });
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const funcs = [_]model.FuncSym{
        .{ .name = "a", .addr = 0x1000, .size = 0x10 },
        .{ .name = "b", .addr = 0x1010, .size = 0x10 },
    };
    const bin = Binary{
        .path = "t", .data = &bytes, .format = .elf, .arch = .x86_64, .is64 = true,
        .load_base = 0x1000, .entrypoint = 0x1000, .sha256 = @splat(0),
        .maps = &maps, .sections = &.{}, .imports = &.{}, .exports = &.{}, .functions = &funcs,
    };
    try std.testing.expectEqual(@as(?u64, 0x1000), containingFunc(&bin, 0x1003));
    try std.testing.expectEqual(@as(?u64, 0x1010), containingFunc(&bin, 0x1012));
    try std.testing.expectEqual(@as(?u64, null), containingFunc(&bin, 0x900));

    const callers = try callerFuncs(alloc, &bin, 0x1010, 16, null);
    defer alloc.free(callers);
    try std.testing.expectEqualSlices(u64, &.{0x1000}, callers);

    const g = try collectCallersGraph(alloc, &bin, 0x1010, 4, 16, null);
    defer {
        alloc.free(g.addrs);
        alloc.free(g.depths);
    }
    try std.testing.expectEqualSlices(u64, &.{ 0x1010, 0x1000 }, g.addrs);
    try std.testing.expectEqualSlices(u32, &.{ 0, 1 }, g.depths);

    // Forward twin over the same bytes: a -> b.
    const fwd = try collectGraph(alloc, &bin, 0x1000, 1, 16);
    defer {
        alloc.free(fwd.addrs);
        alloc.free(fwd.depths);
    }
    try std.testing.expectEqualSlices(u64, &.{ 0x1000, 0x1010 }, fwd.addrs);
}

test "applySidecar renames by sha256-bound sidecar and ignores stale" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const funcs = [_]model.FuncSym{
        .{ .name = "sub_1000", .addr = 0x1000, .size = 16 },
        .{ .name = "sub_1010", .addr = 0x1010, .size = 16 },
    };
    var bin = Binary{
        .path = "sidecar-test.bin", .data = "", .format = .elf, .arch = .x86_64, .is64 = true,
        .load_base = 0, .entrypoint = 0, .sha256 = @splat(0),
        .maps = &.{}, .sections = &.{}, .imports = &.{}, .exports = &.{}, .functions = &funcs,
    };
    const side_path = "sidecar-test.bin.aire.json";
    defer std.Io.Dir.cwd().deleteFile(io, side_path) catch {};
    const zeros = "0000000000000000000000000000000000000000000000000000000000000000";
    const payload = try std.fmt.allocPrint(alloc, "{{\"sha256\":\"{s}\",\"names\":{{\"0x1010\":\"helper_b\",\"0x1020\":\"new_func\"}}}}\n", .{zeros});
    defer alloc.free(payload);
    var f = try std.Io.Dir.cwd().createFile(io, side_path, .{});
    defer f.close(io);
    try f.writeStreamingAll(io, payload);

    try applySidecar(alloc, io, &bin);
    try std.testing.expectEqual(@as(usize, 3), bin.functions.len);
    try std.testing.expectEqualStrings("sub_1000", bin.functions[0].name);
    try std.testing.expectEqualStrings("helper_b", bin.functions[1].name);
    try std.testing.expectEqualStrings("new_func", bin.functions[2].name);
    try std.testing.expectEqual(@as(u64, 0x1020), bin.functions[2].addr);

    // Stale sha256: sidecar must go inert, names untouched.
    var f2 = try std.Io.Dir.cwd().createFile(io, side_path, .{ .truncate = true });
    defer f2.close(io);
    try f2.writeStreamingAll(io, "{\"sha256\":\"ffff\",\"names\":{\"0x1000\":\"WRONG\"}}\n");
    var bin2 = bin;
    bin2.functions = bin.functions;
    try applySidecar(alloc, io, &bin2);
    try std.testing.expectEqualStrings("sub_1000", bin2.functions[0].name);

    // Free the grown copy and its two duped names (index 0 keeps the
    // string literal and must not be freed).
    alloc.free(bin.functions[1].name);
    alloc.free(bin.functions[2].name);
    alloc.free(bin.functions);
}
