//! Mach-O parser: thin 32/64 (little endian) and fat containers.
//! Segments become maps; symbols, dyld export tries, chained-fixup imports and
//! stub sections all feed one import/export view. Every offset is validated
//! against the slice it belongs to and every loop over file data is capped.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const Section = model.Section;
const Map = model.Map;
const FuncSym = model.FuncSym;
const ImportSym = model.ImportSym;
const ImportModule = model.ImportModule;
const ExportSym = model.ExportSym;
const ParseError = model.ParseError;

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_ID_DYLIB: u32 = 0xd;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_MAIN: u32 = 0x8000_0028;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const CPU_X86: u32 = 7;
const CPU_X86_64: u32 = 0x0100_0007;
const CPU_ARM: u32 = 12;
const CPU_ARM64: u32 = 0x0100_000c;
const CPU_PPC: u32 = 18;
const CPU_PPC64: u32 = 0x0100_0012;

const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;

const kMaxFatArch = 32;
const kMaxCommands = 4096;
const kMaxSectionsPerSeg = 4096;
const kMaxFatName = 4096;

// Export trie: node/entry ceiling, name ceiling, depth ceiling. The depth cap
// also bounds a cyclic trie, because each level is one step of the stack.
const kMaxTrieNodes = 2_000_000;
const kMaxTrieName = 1024;
const kMaxTrieDepth = 64;

const kMaxSymbols = 10_000_000;
const kMaxImports = 200_000;
const kMaxFixupImports = 200_000;
const kMaxFixupName = 512;
const kMaxStubSections = 256;
const kMaxIndirectEntries = 100_000;

/// Map a Mach-O cputype to the frozen `Arch` enum.
fn archOf(cputype: u32) model.Arch {
    return switch (cputype) {
        CPU_X86 => .x86,
        CPU_X86_64 => .x86_64,
        CPU_ARM => .arm,
        CPU_ARM64 => .aarch64,
        CPU_PPC => .ppc,
        CPU_PPC64 => .ppc64,
        else => .unknown,
    };
}

const FatKind = enum { fat32, fat64 };

fn fatKind(data: []const u8) ?FatKind {
    if (data.len < 8) return null;
    if (std.mem.eql(u8, data[0..4], "\xca\xfe\xba\xbe")) return .fat32;
    if (std.mem.eql(u8, data[0..4], "\xca\xfe\xba\xbf")) return .fat64;
    return null;
}

fn headerIs64(data: []const u8, off: usize) bool {
    const magic = model.rd32(data, off, .little) orelse return false;
    return magic == MH_MAGIC_64;
}

fn trim16(name: []const u8) []const u8 {
    const end = std.mem.indexOfScalar(u8, name, 0) orelse name.len;
    return name[0..end];
}

/// Segment-qualified section name, or the bare section name for MH_OBJECT
/// files where segment names are empty.
fn sectName(alloc: Allocator, segname: []const u8, sectname: []const u8) ![]const u8 {
    if (segname.len == 0) return alloc.dupe(u8, sectname);
    return std.fmt.allocPrint(alloc, "{s}/{s}", .{ segname, sectname });
}

/// Section flags used to infer protections when there is no segment:
/// S_ATTR_PURE_INSTRUCTIONS (0x80000000) / S_ATTR_SOME_INSTRUCTIONS (0x400).
fn sectRights(flags: u32) u8 {
    const attrs = flags & 0xffff_ff00;
    if (attrs & 0x8000_0000 != 0 or attrs & 0x0000_0400 != 0) return 5; // r-x
    if ((flags & 0xff) == 0x1) return 3; // S_ZEROFILL -> rw-
    return 1; // r--
}

/// Read one load command range against the slice it must fit inside. Kept
/// separate so both the fat slicer and the thin parser share the arity.
const Range = struct { off: usize, size: usize };

const Symtab = struct {
    symoff: usize,
    nsyms: usize,
    stroff: usize,
    strsize: usize,
};

const Dysym = struct {
    iundef: usize,
    nundef: usize,
    indirect_off: usize,
    nindirect: usize,
};

const RawSect = struct {
    name: []const u8,
    addr: u64,
    size: u64,
    offset: u64,
    flags: u32,
    rights: u8,
    reserved1: u32,
    reserved2: u32,
};

const Sym = struct {
    name: []const u8,
    typ: u8,
    sect: u8,
    desc: u16,
    value: u64,
};

/// Read the nlist at index `i`. Every read is bounded by `slice_end`, and a
/// partial entry returns null instead of a half-filled symbol.
fn readSymbol(data: []const u8, slice_end: usize, st: Symtab, is64: bool, i: usize) ?Sym {
    const entsize: usize = if (is64) 16 else 12;
    if (st.symoff >= slice_end) return null;
    if (i >= (slice_end - st.symoff) / entsize) return null;
    const o = st.symoff + i * entsize;
    const strx = model.rd32(data, o, .little) orelse return null;
    if (strx == 0 or strx >= st.strsize) return null;
    const no = st.stroff + strx;
    if (no >= slice_end) return null;
    // Symbol names are short in practice; the 4096 cap keeps a corrupted
    // strsize from turning one lookup into a full-file scan.
    const max = @min(st.strsize - strx, 4096);
    const name = model.cstrAt(data, no, max) orelse return null;
    return .{
        .name = name,
        .typ = data[o + 4],
        .sect = data[o + 5],
        .desc = model.rd16(data, o + 6, .little) orelse 0,
        .value = if (is64)
            (model.rd64(data, o + 8, .little) orelse 0)
        else
            (model.rd32(data, o + 8, .little) orelse 0),
    };
}

/// Mach-O library ordinal to a module label. 0/0xfe/0xff are the dyld special
/// ordinals; 1-based ordinals index the load-dylib commands in file order.
fn libLabel(buf: []u8, ord: u32, dylibs: []const []const u8) []const u8 {
    return switch (ord) {
        0 => "<self>",
        0xff => "<main>",
        0xfe => "<flat>",
        else => blk: {
            if (ord >= 1 and ord - 1 < dylibs.len) break :blk dylibs[ord - 1];
            break :blk std.fmt.bufPrint(buf, "<ordinal {d}>", .{ord}) catch "<ordinal ?>";
        },
    };
}

const Pend = struct { module: []const u8, name: []const u8, iat: u64 };

/// Accumulates imports from three independent sources (symbol table, stub
/// indirect table, chained fixups) behind one module+name dedupe set, so a
/// symbol found twice is reported once.
const ImportSink = struct {
    alloc: Allocator,
    list: std.ArrayList(Pend) = .empty,
    seen: std.StringHashMap(void),

    fn init(alloc: Allocator) ImportSink {
        return .{ .alloc = alloc, .seen = std.StringHashMap(void).init(alloc) };
    }

    fn deinit(self: *ImportSink) void {
        var it = self.seen.keyIterator();
        while (it.next()) |k| self.alloc.free(k.*);
        self.seen.deinit();
        self.list.deinit(self.alloc);
    }

    fn add(self: *ImportSink, module: []const u8, name: []const u8, iat: u64) !void {
        if (self.list.items.len >= kMaxImports) return;
        if (name.len == 0) return;
        const key = try std.fmt.allocPrint(self.alloc, "{s}\x00{s}", .{ module, name });
        if (self.seen.contains(key)) {
            self.alloc.free(key);
            return;
        }
        const m = try self.alloc.dupe(u8, module);
        errdefer self.alloc.free(m);
        const n = try self.alloc.dupe(u8, name);
        errdefer self.alloc.free(n);
        try self.seen.put(key, {});
        try self.list.append(self.alloc, .{ .module = m, .name = n, .iat = iat });
    }
};

fn ltPend(_: void, a: Pend, b: Pend) bool {
    const ord = std.mem.order(u8, a.module, b.module);
    if (ord != .eq) return ord == .lt;
    return std.mem.order(u8, a.name, b.name) == .lt;
}

/// Group the flat pending list by module. Symbol names are transferred to the
/// output, not copied a second time.
fn buildImports(alloc: Allocator, sink: *ImportSink) ![]ImportModule {
    const items = sink.list.items;
    std.sort.block(Pend, items, {}, ltPend);
    var out: std.ArrayList(ImportModule) = .empty;
    defer out.deinit(alloc);
    var i: usize = 0;
    while (i < items.len) {
        var j = i + 1;
        while (j < items.len and std.mem.eql(u8, items[j].module, items[i].module)) j += 1;
        const syms = try alloc.alloc(ImportSym, j - i);
        for (items[i..j], 0..) |p, k| syms[k] = .{ .name = p.name, .iat_va = p.iat };
        try out.append(alloc, .{
            .dll = try alloc.dupe(u8, items[i].module),
            .symbols = syms,
        });
        i = j;
    }
    return out.toOwnedSlice(alloc);
}

fn ltFunc(_: void, a: FuncSym, b: FuncSym) bool {
    if (a.addr != b.addr) return a.addr < b.addr;
    return std.mem.order(u8, a.name, b.name) == .lt;
}

fn ltExport(_: void, a: ExportSym, b: ExportSym) bool {
    if (a.va != b.va) return a.va < b.va;
    return std.mem.order(u8, a.name orelse "", b.name orelse "") == .lt;
}

/// Symbol table and export trie can both name the same address. Sorting puts
/// duplicates next to each other so the extra allocation can be freed.
fn dedupeFuncs(alloc: Allocator, list: *std.ArrayList(FuncSym)) void {
    if (list.items.len < 2) return;
    var w: usize = 1;
    var r: usize = 1;
    while (r < list.items.len) : (r += 1) {
        const prev = list.items[w - 1];
        const cur = list.items[r];
        if (prev.addr == cur.addr and std.mem.eql(u8, prev.name, cur.name)) {
            alloc.free(cur.name);
            continue;
        }
        list.items[w] = cur;
        w += 1;
    }
    list.shrinkRetainingCapacity(w);
}

fn dedupeExports(alloc: Allocator, list: *std.ArrayList(ExportSym)) void {
    if (list.items.len < 2) return;
    var w: usize = 1;
    var r: usize = 1;
    while (r < list.items.len) : (r += 1) {
        const prev = list.items[w - 1];
        const cur = list.items[r];
        if (prev.va == cur.va and
            std.mem.eql(u8, prev.name orelse "", cur.name orelse ""))
        {
            if (cur.name) |n| alloc.free(n);
            continue;
        }
        list.items[w] = cur;
        w += 1;
    }
    list.shrinkRetainingCapacity(w);
}

/// ULEB128 with a hard 10-byte ceiling. Returns null on truncation or
/// overflow; callers treat that as end-of-data and keep what they parsed.
fn readUleb(buf: []const u8, pos: *usize) ?u64 {
    var result: u64 = 0;
    var shift: u32 = 0;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        if (pos.* >= buf.len) return null;
        const b = buf[pos.*];
        pos.* += 1;
        if (shift >= 64) return null;
        result |= @as(u64, b & 0x7f) << @intCast(shift);
        if (b & 0x80 == 0) return result;
        shift += 7;
    }
    return null;
}

const TrieFrame = struct {
    off: usize,
    plen: usize,
    depth: u32,
    cursor: usize,
    remaining: u64,
    parsed: bool,
};

/// Emit one terminal node. Re-exports carry a library ordinal and an imported
/// name instead of an address, so they are consumed but not emitted: there is
/// no local VA to report.
fn trieTerminal(
    alloc: Allocator,
    term: []const u8,
    name: []const u8,
    image_base: u64,
    exports: *std.ArrayList(ExportSym),
    funcs: *std.ArrayList(FuncSym),
) ParseError!void {
    if (name.len == 0) return;
    var p: usize = 0;
    const flags = readUleb(term, &p) orelse return;
    if (flags & 0x08 != 0) return; // EXPORT_SYMBOL_FLAGS_REEXPORT
    const address = readUleb(term, &p) orelse return;
    if (exports.items.len >= kMaxTrieNodes) return;
    const va = image_base +% address;
    try exports.append(alloc, .{ .name = try alloc.dupe(u8, name), .ordinal = 0, .va = va });
    try funcs.append(alloc, .{ .name = try alloc.dupe(u8, name), .addr = va, .size = 0 });
}

/// Walk a dyld export trie with an explicit frame stack: no recursion on input
/// data. A frame holds the node cursor and the shared prefix length, so the
/// 1 KiB name buffer never needs a copy per level.
fn parseExportTrie(
    alloc: Allocator,
    region: []const u8,
    image_base: u64,
    exports: *std.ArrayList(ExportSym),
    funcs: *std.ArrayList(FuncSym),
) ParseError!void {
    if (region.len == 0) return;
    var frames: [kMaxTrieDepth]TrieFrame = undefined;
    var namebuf: [kMaxTrieName]u8 = undefined;
    var sp: usize = 0;
    frames[0] = .{ .off = 0, .plen = 0, .depth = 0, .cursor = 0, .remaining = 0, .parsed = false };
    sp = 1;
    var nodes: usize = 0;

    while (sp > 0) {
        const top = &frames[sp - 1];
        if (!top.parsed) {
            if (top.off >= region.len) {
                sp -= 1;
                continue;
            }
            var p = top.off;
            const tsize = readUleb(region, &p) orelse {
                sp -= 1;
                continue;
            };
            if (tsize > region.len - p) {
                sp -= 1;
                continue;
            }
            const tstart = p;
            p += @intCast(tsize);
            if (tsize > 0) {
                try trieTerminal(alloc, region[tstart..p], namebuf[0..top.plen], image_base, exports, funcs);
            }
            const nchild = readUleb(region, &p) orelse {
                sp -= 1;
                continue;
            };
            top.parsed = true;
            top.cursor = p;
            top.remaining = nchild;
            nodes += 1;
            if (nodes > kMaxTrieNodes) return;
        }
        if (top.remaining == 0) {
            sp -= 1;
            continue;
        }

        var p = top.cursor;
        const estart = p;
        while (p < region.len and region[p] != 0) : (p += 1) {}
        if (p >= region.len) {
            sp -= 1;
            continue;
        }
        const edge = region[estart..p];
        p += 1;
        const child_off = readUleb(region, &p) orelse {
            sp -= 1;
            continue;
        };
        top.cursor = p;
        top.remaining -= 1;

        // A too-long name, a too-deep node, a full stack or an out-of-range
        // child skips the subtree but still consumes its edge, so siblings
        // stay aligned.
        if (top.plen + edge.len <= kMaxTrieName and
            top.depth + 1 < kMaxTrieDepth and
            sp < frames.len and
            child_off < region.len)
        {
            @memcpy(namebuf[top.plen..][0..edge.len], edge);
            frames[sp] = .{
                .off = @intCast(child_off),
                .plen = top.plen + edge.len,
                .depth = top.depth + 1,
                .cursor = 0,
                .remaining = 0,
                .parsed = false,
            };
            sp += 1;
        }
    }
}

/// Imports half of LC_DYLD_CHAINED_FIXUPS. Fixup chains themselves are not
/// walked here; only the import table, which is what names calls.
fn parseChainedFixups(
    blob: []const u8,
    dylibs: []const []const u8,
    sink: *ImportSink,
) ParseError!void {
    if (blob.len < 28) return;
    const imports_off = model.rd32(blob, 8, .little) orelse return;
    const symbols_off = model.rd32(blob, 12, .little) orelse return;
    const count = model.rd32(blob, 16, .little) orelse return;
    const format = model.rd32(blob, 20, .little) orelse return;
    const sym_format = model.rd32(blob, 24, .little) orelse return;
    // Compressed (zlib) symbol pools are not decoded; the imports are skipped
    // rather than reported with guessed names.
    if (sym_format != 0) return;
    const entsize: usize = switch (format) {
        1 => 4,
        2 => 8,
        3 => 16,
        else => return,
    };
    const ioff: usize = imports_off;
    const soff: usize = symbols_off;
    if (ioff >= blob.len or soff >= blob.len) return;

    const avail = (blob.len - ioff) / entsize;
    const n: usize = @min(@as(usize, count), @min(avail, kMaxFixupImports));
    var lbuf: [64]u8 = undefined;

    var i: usize = 0;
    while (i < n) : (i += 1) {
        const o = ioff + i * entsize;
        var raw_ord: u32 = 0;
        var name_off: u64 = 0;
        switch (format) {
            1 => {
                const v = model.rd32(blob, o, .little) orelse return;
                raw_ord = v & 0xff;
                name_off = v >> 9;
            },
            2 => {
                const v = model.rd32(blob, o, .little) orelse return;
                raw_ord = v & 0xff;
                name_off = v >> 9;
            },
            3 => {
                const v = model.rd64(blob, o, .little) orelse return;
                raw_ord = @intCast(v & 0xffff);
                name_off = v >> 32;
            },
            else => return,
        }
        if (name_off >= blob.len - soff) continue;
        const name = model.cstrAt(blob, soff + @as(usize, @intCast(name_off)), kMaxFixupName) orelse continue;
        try sink.add(libLabel(&lbuf, raw_ord, dylibs), name, 0);
    }
}

/// Recover import names from S_SYMBOL_STUBS / S_LAZY_SYMBOL_POINTERS sections
/// through LC_DYSYMTAB's indirect table. This is the only import source on a
/// binary whose LC_SYMTAB has no undefined entries at all.
fn parseStubs(
    data: []const u8,
    slice_end: usize,
    st: Symtab,
    is64: bool,
    d: Dysym,
    sects: []const RawSect,
    dylibs: []const []const u8,
    sink: *ImportSink,
) ParseError!void {
    const ptr: u64 = if (is64) 8 else 4;
    const entries_end = d.indirect_off + d.nindirect * 4;
    if (d.nindirect == 0 or entries_end > slice_end) return;
    var done: usize = 0;
    var entries: usize = 0;
    var lbuf: [64]u8 = undefined;
    for (sects) |s| {
        if (done >= kMaxStubSections) return;
        const typ = s.flags & 0xff;
        if (typ != 0x7 and typ != 0x8) continue;
        done += 1;
        const count: u64 = if (typ == 0x8)
            (if (s.reserved2 == 0) 0 else s.size / s.reserved2)
        else
            s.size / ptr;
        var j: u64 = 0;
        while (j < count) : (j += 1) {
            if (entries >= kMaxIndirectEntries) return;
            entries += 1;
            const idx = @as(u64, s.reserved1) + j;
            if (idx >= d.nindirect) break;
            const off = d.indirect_off + @as(usize, @intCast(idx)) * 4;
            if (off + 4 > slice_end) break;
            const entry = model.rd32(data, off, .little) orelse break;
            // INDIRECT_SYMBOL_LOCAL / INDIRECT_SYMBOL_ABS are not symbols.
            if (entry & 0x8000_0000 != 0 or entry & 0x4000_0000 != 0) continue;
            const nl = readSymbol(data, slice_end, st, is64, entry) orelse continue;
            if (nl.typ & 0x0e != 0 or nl.name.len == 0) continue;
            const iat: u64 = if (typ == 0x7) s.addr + j * ptr else 0;
            try sink.add(libLabel(&lbuf, nl.desc >> 8, dylibs), nl.name, iat);
        }
    }
}

fn readFatSlices(alloc: Allocator, data: []const u8, kind: FatKind) ParseError![]model.Slice {
    const be = std.builtin.Endian.big;
    const nfat = model.rd32(data, 4, be) orelse return error.Truncated;
    if (nfat == 0 or nfat > kMaxFatArch) return error.BadFormat;
    const entsize: usize = if (kind == .fat64) 32 else 20;
    const need = 8 + @as(usize, nfat) * entsize;
    if (need > data.len) return error.Truncated;
    const out = try alloc.alloc(model.Slice, nfat);
    errdefer alloc.free(out);
    const total: u64 = data.len;
    var i: usize = 0;
    while (i < nfat) : (i += 1) {
        const o = 8 + i * entsize;
        const cputype = model.rd32(data, o, be) orelse 0;
        const cpusubtype = model.rd32(data, o + 4, be) orelse 0;
        var off: u64 = 0;
        var size: u64 = 0;
        if (kind == .fat64) {
            off = model.rd64(data, o + 8, be) orelse 0;
            size = model.rd64(data, o + 16, be) orelse 0;
        } else {
            off = model.rd32(data, o + 8, be) orelse 0;
            size = model.rd32(data, o + 12, be) orelse 0;
        }
        if (off > total or size > total - off) return error.Truncated;
        out[i] = .{
            .arch = archOf(cputype),
            .is64 = headerIs64(data, @intCast(off)),
            .file_off = off,
            .size = size,
            .cputype = cputype,
            .cpusubtype = cpusubtype,
        };
    }
    return out;
}

/// Default slice: x86_64 first, then arm64, else the first entry.
fn chooseSlice(slices: []const model.Slice) usize {
    for (slices, 0..) |s, i| if (s.cputype == CPU_X86_64) return i;
    for (slices, 0..) |s, i| if (s.cputype == CPU_ARM64) return i;
    return 0;
}

fn parseThin(
    alloc: Allocator,
    path: []const u8,
    data: []const u8,
    digest: [32]u8,
    base: usize,
    slice_end_in: usize,
) ParseError!Binary {
    const le = std.builtin.Endian.little;
    const slice_end = @min(slice_end_in, data.len);
    if (base + 4 > slice_end) return error.Truncated;

    const magic = model.rd32(data, base, le) orelse return error.Truncated;
    const is64 = magic == MH_MAGIC_64;
    if (!is64 and magic != MH_MAGIC) return error.BadFormat;
    const hdr: usize = if (is64) 32 else 28;
    if (base + hdr > slice_end) return error.Truncated;

    const cputype = model.rd32(data, base + 4, le) orelse return error.Truncated;
    const filetype = model.rd32(data, base + 12, le) orelse return error.Truncated;
    const ncmds = model.rd32(data, base + 16, le) orelse return error.Truncated;
    if (ncmds > kMaxCommands) return error.BadFormat;
    const arch = archOf(cputype);
    const slice_len: u64 = slice_end - base;

    var maps: std.ArrayList(Map) = .empty;
    defer maps.deinit(alloc);
    var sects: std.ArrayList(RawSect) = .empty;
    defer sects.deinit(alloc);
    var dylibs: std.ArrayList([]const u8) = .empty;
    defer {
        for (dylibs.items) |d| alloc.free(d);
        dylibs.deinit(alloc);
    }

    var symtab: ?Symtab = null;
    var dysym: ?Dysym = null;
    var entry_off: ?u64 = null;
    var trie: ?Range = null;
    var info_export: ?Range = null;
    var fixups: ?Range = null;
    var has_signature = false;
    var has_dwarf = false;
    var load_base: u64 = std.math.maxInt(u64);

    var cmd_off = base + hdr;
    var ci: usize = 0;
    while (ci < ncmds) : (ci += 1) {
        if (cmd_off + 8 > slice_end) return error.Truncated;
        const cmd = model.rd32(data, cmd_off, le) orelse return error.Truncated;
        const cmdsize = model.rd32(data, cmd_off + 4, le) orelse return error.Truncated;
        if (cmdsize < 8) return error.BadFormat;
        const csize: usize = cmdsize;
        if (cmd_off + csize > slice_end) return error.Truncated;

        switch (cmd) {
            LC_SEGMENT_64 => if (is64 and csize >= 72) {
                const segname = trim16(data[cmd_off + 8 ..][0..16]);
                const vmaddr = model.rd64(data, cmd_off + 24, le) orelse return error.Truncated;
                const vmsize = model.rd64(data, cmd_off + 32, le) orelse return error.Truncated;
                const fileoff = model.rd64(data, cmd_off + 40, le) orelse return error.Truncated;
                const filesize = model.rd64(data, cmd_off + 48, le) orelse return error.Truncated;
                const initprot = model.rd32(data, cmd_off + 60, le) orelse return error.Truncated;
                const nsects = model.rd32(data, cmd_off + 64, le) orelse return error.Truncated;
                if (nsects > kMaxSectionsPerSeg) return error.BadFormat;
                if (std.mem.eql(u8, segname, "__DWARF")) has_dwarf = true;
                const rights: u8 = @intCast(initprot & 7);
                if (filesize > 0 or vmsize > 0) {
                    const rel = if (fileoff > slice_len) slice_len else fileoff;
                    try maps.append(alloc, .{
                        .va = vmaddr,
                        .mem_size = vmsize,
                        .file_off = @as(u64, base) + rel,
                        .file_size = filesize,
                        .rights = rights,
                    });
                }
                // Image base is the lowest file-backed segment. __PAGEZERO is
                // Excluded: its vmaddr 0 is not the image base.
                if (filesize > 0 and vmaddr < load_base) load_base = vmaddr;
                var s: usize = 0;
                while (s < nsects) : (s += 1) {
                    const so = cmd_off + 72 + s * 80;
                    if (so + 80 > slice_end) break;
                    const sectname = trim16(data[so..][0..16]);
                    const addr = model.rd64(data, so + 32, le) orelse continue;
                    const size = model.rd64(data, so + 40, le) orelse continue;
                    const offset = model.rd32(data, so + 48, le) orelse continue;
                    const flags = model.rd32(data, so + 64, le) orelse 0;
                    const composed = try sectName(alloc, segname, sectname);
                    try sects.append(alloc, .{
                        .name = composed,
                        .addr = addr,
                        .size = size,
                        .offset = @as(u64, base) + @min(@as(u64, offset), slice_len),
                        .flags = flags,
                        .rights = if (segname.len == 0) sectRights(flags) else rights,
                        .reserved1 = model.rd32(data, so + 68, le) orelse 0,
                        .reserved2 = model.rd32(data, so + 72, le) orelse 0,
                    });
                }
            },
            LC_SEGMENT => if (!is64 and csize >= 56) {
                const segname = trim16(data[cmd_off + 8 ..][0..16]);
                const vmaddr = model.rd32(data, cmd_off + 24, le) orelse return error.Truncated;
                const vmsize = model.rd32(data, cmd_off + 28, le) orelse return error.Truncated;
                const fileoff = model.rd32(data, cmd_off + 32, le) orelse return error.Truncated;
                const filesize = model.rd32(data, cmd_off + 36, le) orelse return error.Truncated;
                const initprot = model.rd32(data, cmd_off + 44, le) orelse return error.Truncated;
                const nsects = model.rd32(data, cmd_off + 48, le) orelse return error.Truncated;
                if (nsects > kMaxSectionsPerSeg) return error.BadFormat;
                if (std.mem.eql(u8, segname, "__DWARF")) has_dwarf = true;
                const rights: u8 = @intCast(initprot & 7);
                if (filesize > 0 or vmsize > 0) {
                    const rel = if (fileoff > slice_len) slice_len else fileoff;
                    try maps.append(alloc, .{
                        .va = vmaddr,
                        .mem_size = vmsize,
                        .file_off = @as(u64, base) + rel,
                        .file_size = filesize,
                        .rights = rights,
                    });
                }
                if (filesize > 0 and vmaddr < load_base) load_base = vmaddr;
                var s: usize = 0;
                while (s < nsects) : (s += 1) {
                    const so = cmd_off + 56 + s * 68;
                    if (so + 68 > slice_end) break;
                    const sectname = trim16(data[so..][0..16]);
                    const addr = model.rd32(data, so + 32, le) orelse continue;
                    const size = model.rd32(data, so + 36, le) orelse continue;
                    const offset = model.rd32(data, so + 40, le) orelse continue;
                    const flags = model.rd32(data, so + 56, le) orelse 0;
                    const composed = try sectName(alloc, segname, sectname);
                    try sects.append(alloc, .{
                        .name = composed,
                        .addr = addr,
                        .size = size,
                        .offset = @as(u64, base) + @min(@as(u64, offset), slice_len),
                        .flags = flags,
                        .rights = if (segname.len == 0) sectRights(flags) else rights,
                        .reserved1 = model.rd32(data, so + 60, le) orelse 0,
                        .reserved2 = model.rd32(data, so + 64, le) orelse 0,
                    });
                }
            },
            LC_SYMTAB => if (csize >= 24) {
                const symoff_raw = model.rd32(data, cmd_off + 8, le) orelse 0;
                const nsyms = model.rd32(data, cmd_off + 12, le) orelse 0;
                const stroff_raw = model.rd32(data, cmd_off + 16, le) orelse 0;
                const strsize_raw = model.rd32(data, cmd_off + 20, le) orelse 0;
                const s_off = base + @as(usize, symoff_raw);
                const str_off = base + @as(usize, stroff_raw);
                const avail = if (str_off < slice_end) slice_end - str_off else 0;
                symtab = .{
                    .symoff = s_off,
                    .nsyms = nsyms,
                    .stroff = str_off,
                    .strsize = @min(@as(usize, strsize_raw), avail),
                };
            },
            LC_DYSYMTAB => if (csize >= 80) {
                const iundef = model.rd32(data, cmd_off + 24, le) orelse 0;
                const nundef = model.rd32(data, cmd_off + 28, le) orelse 0;
                const ind_off = model.rd32(data, cmd_off + 56, le) orelse 0;
                const nind = model.rd32(data, cmd_off + 60, le) orelse 0;
                dysym = .{
                    .iundef = iundef,
                    .nundef = nundef,
                    .indirect_off = base + @as(usize, ind_off),
                    .nindirect = nind,
                };
            },
            LC_LOAD_DYLIB,
            LC_LOAD_WEAK_DYLIB,
            LC_REEXPORT_DYLIB,
            LC_LAZY_LOAD_DYLIB,
            LC_LOAD_UPWARD_DYLIB,
            => if (csize >= 24) {
                const name_off = model.rd32(data, cmd_off + 8, le) orelse 0;
                if (name_off >= 24 and name_off < csize) {
                    const no = cmd_off + name_off;
                    const max = @min(@as(usize, kMaxFatName), slice_end - no);
                    const name = model.cstrAt(data, no, max) orelse "";
                    if (name.len > 0) try dylibs.append(alloc, try alloc.dupe(u8, name));
                }
            },
            LC_MAIN => if (csize >= 24) {
                if (model.rd64(data, cmd_off + 8, le)) |eo| entry_off = eo;
            },
            LC_CODE_SIGNATURE => has_signature = true,
            LC_DYLD_INFO, LC_DYLD_INFO_ONLY => if (csize >= 48) {
                const eoff = model.rd32(data, cmd_off + 40, le) orelse 0;
                const esize = model.rd32(data, cmd_off + 44, le) orelse 0;
                if (esize > 0) info_export = .{ .off = base + @as(usize, eoff), .size = esize };
            },
            LC_DYLD_EXPORTS_TRIE => if (csize >= 16) {
                const eoff = model.rd32(data, cmd_off + 8, le) orelse 0;
                const esize = model.rd32(data, cmd_off + 12, le) orelse 0;
                if (esize > 0) trie = .{ .off = base + @as(usize, eoff), .size = esize };
            },
            LC_DYLD_CHAINED_FIXUPS => if (csize >= 16) {
                const foff = model.rd32(data, cmd_off + 8, le) orelse 0;
                const fsize = model.rd32(data, cmd_off + 12, le) orelse 0;
                if (fsize > 0) fixups = .{ .off = base + @as(usize, foff), .size = fsize };
            },
            else => {},
        }
        cmd_off += csize;
    }
    if (load_base == std.math.maxInt(u64)) load_base = 0;

    var funcs: std.ArrayList(FuncSym) = .empty;
    defer funcs.deinit(alloc);
    var exports: std.ArrayList(ExportSym) = .empty;
    defer exports.deinit(alloc);
    var sink = ImportSink.init(alloc);
    defer sink.deinit();
    var lbuf: [64]u8 = undefined;

    if (symtab) |st| {
        const nsyms = @min(st.nsyms, kMaxSymbols);
        var i: usize = 0;
        while (i < nsyms) : (i += 1) {
            const nl = readSymbol(data, slice_end, st, is64, i) orelse break;
            if (nl.typ & 0xe0 != 0) continue; // N_STAB debug symbols are not imports
            // Undefined = N_TYPE field 0. Real linkers set N_EXT too (`0x01`),
            // so testing the whole byte for zero silently dropped imports.
            if (nl.typ & 0x0e == 0) {
                try sink.add(libLabel(&lbuf, nl.desc >> 8, dylibs.items), nl.name, 0);
            } else if (nl.sect != 0 and nl.value != 0) {
                try funcs.append(alloc, .{
                    .name = try alloc.dupe(u8, nl.name),
                    .addr = nl.value,
                    .size = 0,
                });
                if (nl.typ & 0x01 != 0) {
                    try exports.append(alloc, .{
                        .name = try alloc.dupe(u8, nl.name),
                        .ordinal = 0,
                        .va = nl.value,
                    });
                }
            }
        }
    }

    // The undefined range is the authoritative list on some linkers even when
    // the n_type bits are inconsistent; the sink dedupes against the pass above.
    if (dysym) |d| {
        if (d.nundef > 0 and symtab != null) {
            const st = symtab.?;
            const total = @min(st.nsyms, kMaxSymbols);
            const end = @min(d.iundef + d.nundef, total);
            var i = @min(d.iundef, total);
            while (i < end) : (i += 1) {
                const nl = readSymbol(data, slice_end, st, is64, i) orelse break;
                if (nl.typ & 0x0e != 0) continue;
                try sink.add(libLabel(&lbuf, nl.desc >> 8, dylibs.items), nl.name, 0);
            }
        }
    }

    if (dysym) |d| {
        if (symtab) |st| {
            try parseStubs(data, slice_end, st, is64, d, sects.items, dylibs.items, &sink);
        }
    }

    if (fixups) |r| {
        if (r.off < slice_end) {
            const end = @min(r.off + r.size, slice_end);
            try parseChainedFixups(data[r.off..end], dylibs.items, &sink);
        }
    }

    if (trie orelse info_export) |r| {
        if (r.off < slice_end) {
            const end = @min(r.off + r.size, slice_end);
            try parseExportTrie(alloc, data[r.off..end], load_base, &exports, &funcs);
        }
    }

    std.sort.block(FuncSym, funcs.items, {}, ltFunc);
    dedupeFuncs(alloc, &funcs);
    std.sort.block(ExportSym, exports.items, {}, ltExport);
    dedupeExports(alloc, &exports);

    var entrypoint: u64 = 0;
    if (entry_off) |eo| {
        const abs: u64 = @as(u64, base) + eo;
        for (maps.items) |m| {
            if (m.file_size > 0 and abs >= m.file_off and abs < m.file_off + m.file_size) {
                entrypoint = m.va + (abs - m.file_off);
                break;
            }
        }
    }

    // Overlay is what follows the last file-backed segment inside this slice.
    // __LINKEDIT (symtab, code signature) is a segment and counts as payload;
    // measuring against sections wrongly reported every signed dylib as having
    // a huge overlay. __PAGEZERO has no bytes on disk and is skipped by the
    // file_size > 0 guard.
    var last_end: u64 = 0;
    for (maps.items) |m| {
        if (m.file_size == 0) continue;
        const end = m.file_off +% m.file_size;
        if (end > last_end) last_end = end;
    }
    const slice_end64: u64 = slice_end;
    const overlay: u64 = if (last_end < slice_end64) slice_end64 - last_end else 0;

    var flags = model.Flags{};
    flags.is_dll = filetype == MH_DYLIB or filetype == MH_BUNDLE;
    const sym_count: usize = if (symtab) |st| st.nsyms else 0;
    flags.is_stripped = sym_count == 0 and exports.items.len == 0;
    flags.has_signature = has_signature;
    flags.has_debug = has_dwarf;
    flags.overlay_size = overlay;

    const sections = try alloc.alloc(Section, sects.items.len);
    for (sects.items, 0..) |s, i| {
        sections[i] = .{
            .name = s.name,
            .va = s.addr,
            .vsize = s.size,
            .file_offset = s.offset,
            .raw_size = s.size,
            .rights = s.rights,
        };
    }
    // Section names are owned by the output now; the raw list only drops its
    // backing array at the end of this function.

    return .{
        .path = path,
        .data = data,
        .format = .macho,
        .arch = arch,
        .is64 = is64,
        .load_base = load_base,
        .entrypoint = entrypoint,
        .sha256 = digest,
        .maps = try maps.toOwnedSlice(alloc),
        .sections = sections,
        .imports = try buildImports(alloc, &sink),
        .exports = try exports.toOwnedSlice(alloc),
        .functions = try funcs.toOwnedSlice(alloc),
        .flags = flags,
    };
}

/// Parse the default slice.
pub fn parse(alloc: Allocator, path: []const u8, data: []const u8, digest: [32]u8) ParseError!Binary {
    if (data.len < 8) return error.BadFormat;
    if (fatKind(data)) |kind| {
        const slices = try readFatSlices(alloc, data, kind);
        errdefer alloc.free(slices);
        const pick = chooseSlice(slices);
        const s = slices[pick];
        if (s.size == 0) return error.BadFormat;
        var bin = try parseThin(alloc, path, data, digest, @intCast(s.file_off), @intCast(s.file_off + s.size));
        bin.slices = slices;
        return bin;
    }
    var bin = try parseThin(alloc, path, data, digest, 0, data.len);
    const one = try alloc.alloc(model.Slice, 1);
    errdefer alloc.free(one);
    const cputype = model.rd32(data, 4, .little) orelse 0;
    const cpusubtype = model.rd32(data, 8, .little) orelse 0;
    one[0] = .{
        .arch = bin.arch,
        .is64 = bin.is64,
        .file_off = 0,
        .size = data.len,
        .cputype = cputype,
        .cpusubtype = cpusubtype,
    };
    bin.slices = one;
    return bin;
}

/// Re-parse one container slice. Fat files accept any valid index; a thin file
/// has exactly one slice, index 0.
pub fn parseSlice(
    alloc: Allocator,
    path: []const u8,
    data: []const u8,
    digest: [32]u8,
    index: u32,
) ParseError!Binary {
    if (data.len < 8) return error.BadFormat;
    if (fatKind(data)) |kind| {
        const slices = try readFatSlices(alloc, data, kind);
        errdefer alloc.free(slices);
        if (@as(usize, index) >= slices.len) return error.BadFormat;
        const s = slices[index];
        if (s.size == 0) return error.BadFormat;
        var bin = try parseThin(alloc, path, data, digest, @intCast(s.file_off), @intCast(s.file_off + s.size));
        bin.slices = slices;
        return bin;
    }
    if (index != 0) return error.BadFormat;
    return parse(alloc, path, data, digest);
}
