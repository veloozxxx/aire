//! PE32/PE32+ parser. Logic ported from miniwin's PE parser
//! (bounded reads, import/export walk), rewritten for aire's model.
//! Covers normal + delay-load imports, forwarder-aware exports, base relocs,
//! TLS presence, CLR presence, overlay/checksum and a packer hint.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const Section = model.Section;
const ImportSym = model.ImportSym;
const ImportModule = model.ImportModule;
const ExportSym = model.ExportSym;
const FuncSym = model.FuncSym;
const Map = model.Map;
const ParseError = model.ParseError;

const le = std.builtin.Endian.little;

const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_IMPORT_SYMBOLS: usize = 100_000;
const MAX_DELAY_SYMBOLS: usize = 200_000;
const MAX_RELOC_ENTRIES: usize = 2_000_000;
const MAX_TLS_CALLBACKS: usize = 64;
const MAX_SECTIONS: u16 = 96;
const MAX_EXPORT_FUNCS: u32 = 1_000_000;
const PACKED_ENTROPY: f32 = 7.2;
const PACKED_SAMPLE: usize = 4 * 1024 * 1024;
const SEC_EXECUTE: u32 = 0x2000_0000;
const IMAGE_FILE_DLL: u16 = 0x2000;
/// IMAGE_DELAYLOAD_DESCRIPTOR.Attributes bit 0: stored addresses are RVAs.
const DLL_ATTR_RVA: u32 = 1;

const packed_section_names = [_][]const u8{
    "UPX0",     "UPX1",    "UPX2", ".aspack", ".adata",
    ".themida", ".vmp0",   ".vmp1", ".packed",
};

fn rd16(d: []const u8, off: usize) ParseError!u16 {
    return model.rd16(d, off, le) orelse error.Truncated;
}
fn rd32(d: []const u8, off: usize) ParseError!u32 {
    return model.rd32(d, off, le) orelse error.Truncated;
}
fn rd64(d: []const u8, off: usize) ParseError!u64 {
    return model.rd64(d, off, le) orelse error.Truncated;
}

const RawSection = struct {
    name: [8]u8,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
};

fn rvaToOffset(sections: []const RawSection, size_of_headers: u32, rva: u32) ?usize {
    if (rva < size_of_headers) return rva;
    for (sections) |s| {
        const span = @max(s.vsize, s.raw_size);
        if (rva >= s.va and rva < s.va +% span) {
            return s.raw_ptr + (rva - s.va);
        }
    }
    return null;
}

/// Everything the directory walkers need; kept by value because it is four
/// words and passing it around a pointer would only add noise.
const Ctx = struct {
    alloc: Allocator,
    data: []const u8,
    secs: []const RawSection,
    size_of_headers: u32,
    image_base: u64,
    is64: bool,

    fn r16(self: Ctx, off: usize) ParseError!u16 {
        return rd16(self.data, off);
    }
    fn r32(self: Ctx, off: usize) ParseError!u32 {
        return rd32(self.data, off);
    }
    fn r64(self: Ctx, off: usize) ParseError!u64 {
        return rd64(self.data, off);
    }
    fn offFor(self: Ctx, rva: u32) ?usize {
        return rvaToOffset(self.secs, self.size_of_headers, rva);
    }
    fn cstr(self: Ctx, rva: u32) ParseError![]const u8 {
        const off = self.offFor(rva) orelse return error.BadFormat;
        const s = model.cstrAt(self.data, off, 8192) orelse return error.Truncated;
        return self.alloc.dupe(u8, s);
    }
    /// VA -> RVA, refusing anything that underflows or is not file-backed.
    fn vaToRva(self: Ctx, va: u64) ?u32 {
        if (va < self.image_base) return null;
        const rva = va - self.image_base;
        if (rva > std.math.maxInt(u32)) return null;
        const r: u32 = @intCast(rva);
        return if (self.offFor(r) != null) r else null;
    }
    /// Delay-load tables store either RVAs or VAs depending on Attributes bit 0.
    fn rvaOrVa(self: Ctx, value: u32, as_va: bool) ?u32 {
        if (!as_va) return if (self.offFor(value) != null) value else null;
        return self.vaToRva(value);
    }
};

fn freeThunks(alloc: Allocator, syms: []ImportSym) void {
    for (syms) |s| {
        if (s.name) |n| alloc.free(n);
    }
    alloc.free(syms);
}

/// Walks one thunk array (import name table or delay-load equivalent) and
/// returns the symbols. Stops at the null slot, an unmapped slot, or `max_syms`.
fn readThunkArray(ctx: Ctx, int_rva: u32, iat_rva: u32, max_syms: usize) ParseError![]ImportSym {
    var syms: std.ArrayList(ImportSym) = .empty;
    errdefer {
        for (syms.items) |s| {
            if (s.name) |n| ctx.alloc.free(n);
        }
        syms.deinit(ctx.alloc);
    }
    const stride: u64 = if (ctx.is64) 8 else 4;
    const ord_flag: u64 = if (ctx.is64) 0x8000_0000_0000_0000 else 0x8000_0000;
    var idx: usize = 0;
    while (idx < max_syms) : (idx += 1) {
        const slot = @as(u64, int_rva) + @as(u64, idx) * stride;
        if (slot > std.math.maxInt(u32)) break;
        const toff = ctx.offFor(@intCast(slot)) orelse break;
        const val: u64 = if (ctx.is64) (ctx.r64(toff) catch break) else (ctx.r32(toff) catch break);
        if (val == 0) break;
        const iat_va = ctx.image_base + @as(u64, iat_rva) + @as(u64, idx) * stride;
        if (val & ord_flag != 0) {
            syms.append(ctx.alloc, .{ .name = null, .ordinal = @truncate(val), .iat_va = iat_va }) catch |e| return e;
        } else {
            const nm = ctx.cstr(@truncate(val +% 2)) catch break;
            syms.append(ctx.alloc, .{ .name = nm, .ordinal = null, .iat_va = iat_va }) catch |e| {
                ctx.alloc.free(nm);
                return e;
            };
        }
    }
    return syms.toOwnedSlice(ctx.alloc);
}

fn relocKind(typ: u16) []const u8 {
    return switch (typ) {
        1, 2, 3 => "abs32", // HIGH, LOW, HIGHLOW all patch a 32-bit absolute
        10 => "abs64",
        else => "other",
    };
}

/// IMAGE_BASE_RELOCATION blocks. Entry count comes from BlockSize, not from the
/// directory size, and every block must stay inside both the directory and the file.
fn readRelocs(ctx: Ctx, dir_rva: u32, dir_size: u32) ParseError![]model.Reloc {
    if (dir_rva == 0 or dir_size < 8) return &.{};
    const start = ctx.offFor(dir_rva) orelse return &.{};
    var list: std.ArrayList(model.Reloc) = .empty;
    errdefer list.deinit(ctx.alloc);
    const dir_end: u64 = @min(@as(u64, start) + dir_size, @as(u64, ctx.data.len));
    var cursor: usize = start;
    outer: while (@as(u64, cursor) + 8 <= dir_end) {
        const page = try ctx.r32(cursor);
        const block_size = try ctx.r32(cursor + 4);
        // Corrupt block header: stop, keep whatever parsed cleanly.
        if (block_size < 8 or block_size % 2 != 0) break;
        const block_end = @as(u64, cursor) + block_size;
        if (block_end > dir_end) break;
        const count = (block_size - 8) / 2;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            if (list.items.len >= MAX_RELOC_ENTRIES) break :outer;
            const entry = try ctx.r16(cursor + 8 + @as(usize, i) * 2);
            const typ = entry >> 12;
            if (typ == 0) continue; // IMAGE_REL_BASED_ABSOLUTE is padding
            const offset = entry & 0x0fff;
            try list.append(ctx.alloc, .{
                .addr = ctx.image_base + page + offset,
                .kind = relocKind(typ),
            });
        }
        cursor = @intCast(block_end);
    }
    return list.toOwnedSlice(ctx.alloc);
}

pub fn parse(alloc: Allocator, path: []const u8, data: []const u8, digest: [32]u8) ParseError!Binary {
    if (data.len < 0x40 or data[0] != 'M' or data[1] != 'Z') return error.BadFormat;
    const pe_off_u32 = try rd32(data, 0x3c);
    const pe_off: usize = pe_off_u32;
    if (pe_off + 24 > data.len) return error.Truncated;
    if (!std.mem.eql(u8, data[pe_off..][0..4], "PE\x00\x00")) return error.BadFormat;
    const coff = pe_off + 4;
    const machine = try rd16(data, coff);
    const nsec = try rd16(data, coff + 2);
    const opt_size = try rd16(data, coff + 16);
    const chars = try rd16(data, coff + 18);
    const opt = coff + 20;
    if (opt + opt_size > data.len) return error.Truncated;
    const magic = try rd16(data, opt);
    const is64 = magic == 0x20b;
    if (magic != 0x20b and magic != 0x10b) return error.BadFormat;

    const image_base: u64 = if (is64) try rd64(data, opt + 24) else try rd32(data, opt + 28);
    const entry_rva = try rd32(data, opt + 16);
    const size_of_headers = try rd32(data, opt + 60);
    // Optional header +64 is the linker checksum; absent in a truncated header.
    const checksum: u32 = model.rd32(data, opt + 64, le) orelse 0;

    const Dir = struct { rva: u32 = 0, size: u32 = 0 };
    var dir_arr: [16]Dir = @splat(Dir{});
    const dir_base: usize = opt + if (is64) @as(usize, 112) else @as(usize, 96);
    const num_dirs = @min(16, try rd32(data, opt + (if (is64) @as(usize, 108) else @as(usize, 92))));
    for (0..num_dirs) |i| {
        dir_arr[i] = .{ .rva = try rd32(data, dir_base + i * 8), .size = try rd32(data, dir_base + i * 8 + 4) };
    }

    const sec_base = opt + opt_size;
    if (nsec > MAX_SECTIONS) return error.BadFormat;
    const raw_secs = try alloc.alloc(RawSection, nsec);
    defer alloc.free(raw_secs);
    for (0..nsec) |i| {
        const o = sec_base + i * 40;
        if (o + 40 > data.len) return error.Truncated;
        var nm: [8]u8 = undefined;
        @memcpy(&nm, data[o..][0..8]);
        raw_secs[i] = .{
            .name = nm,
            .vsize = try rd32(data, o + 8),
            .va = try rd32(data, o + 12),
            .raw_size = try rd32(data, o + 16),
            .raw_ptr = try rd32(data, o + 20),
            .chars = try rd32(data, o + 36),
        };
    }

    const sections = try alloc.alloc(Section, nsec);
    errdefer alloc.free(sections);
    const maps = try alloc.alloc(Map, nsec);
    errdefer alloc.free(maps);
    for (raw_secs, 0..) |s, i| {
        var rights: u8 = 0;
        if (s.chars & 0x4000_0000 != 0) rights |= 1;
        if (s.chars & 0x8000_0000 != 0) rights |= 2;
        if (s.chars & SEC_EXECUTE != 0) rights |= 4;
        const name_len = std.mem.indexOfScalar(u8, &s.name, 0) orelse 8;
        sections[i] = .{
            .name = try alloc.dupe(u8, s.name[0..name_len]),
            .va = image_base + s.va,
            .vsize = s.vsize,
            .file_offset = s.raw_ptr,
            .raw_size = s.raw_size,
            .rights = rights,
        };
        maps[i] = .{
            .va = image_base + s.va,
            .mem_size = s.vsize,
            .file_off = s.raw_ptr,
            .file_size = s.raw_size,
            .rights = rights,
        };
    }

    const ctx = Ctx{
        .alloc = alloc,
        .data = data,
        .secs = raw_secs,
        .size_of_headers = size_of_headers,
        .image_base = image_base,
        .is64 = is64,
    };

    // Imports (directory 1)
    var import_mods: std.ArrayList(ImportModule) = .empty;
    errdefer {
        for (import_mods.items) |m| {
            alloc.free(m.dll);
            freeThunks(alloc, m.symbols);
        }
        import_mods.deinit(alloc);
    }
    if (dir_arr[1].rva != 0) {
        var desc_rva = dir_arr[1].rva;
        var guard: usize = 0;
        while (guard < MAX_IMPORT_DESCRIPTORS) : (guard += 1) {
            const doff = ctx.offFor(desc_rva) orelse break;
            const oft = rd32(data, doff) catch break;
            const name_rva = rd32(data, doff + 12) catch break;
            const ft = rd32(data, doff + 16) catch break;
            if (oft == 0 and name_rva == 0 and ft == 0) break;
            const dll = ctx.cstr(name_rva) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    desc_rva +%= 20;
                    continue;
                },
            };
            const thunk_rva = if (oft != 0) oft else ft;
            const syms = readThunkArray(ctx, thunk_rva, ft, MAX_IMPORT_SYMBOLS) catch |e| {
                alloc.free(dll);
                return e;
            };
            import_mods.append(alloc, .{ .dll = dll, .symbols = syms }) catch |e| {
                alloc.free(dll);
                freeThunks(alloc, syms);
                return e;
            };
            desc_rva +%= 20;
        }
    }

    // Delay-load imports (directory 13). Descriptors are appended as ordinary
    // modules under their real DLL name; `flows.delay_imports` marks the count.
    var delay_imports: u32 = 0;
    var delay_budget: usize = MAX_DELAY_SYMBOLS;
    if (dir_arr[13].rva != 0) {
        var desc_rva = dir_arr[13].rva;
        var guard: usize = 0;
        while (guard < MAX_IMPORT_DESCRIPTORS and delay_budget > 0) : (guard += 1) {
            const doff = ctx.offFor(desc_rva) orelse break;
            const attrs = try rd32(data, doff);
            const name_field = try rd32(data, doff + 4);
            const module_field = try rd32(data, doff + 8);
            const iat_field = try rd32(data, doff + 12);
            const int_field = try rd32(data, doff + 16);
            if (attrs == 0 and name_field == 0 and iat_field == 0 and int_field == 0) break;
            const as_va = attrs & DLL_ATTR_RVA == 0;
            // A descriptor whose fields do not resolve is skipped, never guessed.
            const dll_rva = ctx.rvaOrVa(name_field, as_va) orelse {
                desc_rva +%= 32;
                continue;
            };
            if (module_field != 0 and ctx.rvaOrVa(module_field, as_va) == null) {
                desc_rva +%= 32;
                continue;
            }
            const int_use = ctx.rvaOrVa(int_field, as_va) orelse {
                desc_rva +%= 32;
                continue;
            };
            const iat_use = ctx.rvaOrVa(iat_field, as_va) orelse {
                desc_rva +%= 32;
                continue;
            };
            const dll = ctx.cstr(dll_rva) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    desc_rva +%= 32;
                    continue;
                },
            };
            const syms = readThunkArray(ctx, int_use, iat_use, delay_budget) catch |e| switch (e) {
                error.OutOfMemory => {
                    alloc.free(dll);
                    return error.OutOfMemory;
                },
                else => {
                    alloc.free(dll);
                    desc_rva +%= 32;
                    continue;
                },
            };
            import_mods.append(alloc, .{ .dll = dll, .symbols = syms }) catch |e| {
                alloc.free(dll);
                freeThunks(alloc, syms);
                return e;
            };
            delay_imports += 1;
            delay_budget -= syms.len;
            desc_rva +%= 32;
        }
    }

    // Exports (directory 0). An EAT entry pointing inside the export directory
    // is a forwarder string such as "KERNEL32.Sleep", not an address.
    var exports: std.ArrayList(ExportSym) = .empty;
    errdefer exports.deinit(alloc);
    var forwarded_exports: u32 = 0;
    var ordinal_base: u32 = 0;
    if (dir_arr[0].rva != 0) exp_blk: {
        const eo = ctx.offFor(dir_arr[0].rva) orelse break :exp_blk;
        ordinal_base = rd32(data, eo + 16) catch break :exp_blk;
        const nfuncs = rd32(data, eo + 20) catch break :exp_blk;
        const nnames = rd32(data, eo + 24) catch break :exp_blk;
        const addr_funcs = rd32(data, eo + 28) catch break :exp_blk;
        const addr_names = rd32(data, eo + 32) catch break :exp_blk;
        const addr_ord = rd32(data, eo + 36) catch break :exp_blk;
        const fwd_lo: u64 = dir_arr[0].rva;
        const fwd_hi: u64 = @as(u64, dir_arr[0].rva) + dir_arr[0].size;
        if (nfuncs > 0 and nfuncs < MAX_EXPORT_FUNCS) {
            const fo = ctx.offFor(addr_funcs) orelse break :exp_blk;
            const func_rvas = try alloc.alloc(u32, nfuncs);
            defer alloc.free(func_rvas);
            for (0..nfuncs) |i| func_rvas[i] = rd32(data, fo + i * 4) catch break :exp_blk;
            const by_idx = try alloc.alloc(?[]const u8, nfuncs);
            defer {
                for (by_idx) |maybe| {
                    if (maybe) |n| alloc.free(n);
                }
                alloc.free(by_idx);
            }
            for (by_idx) |*slot| slot.* = null;
            if (nnames > 0) {
                const no = ctx.offFor(addr_names) orelse break :exp_blk;
                const oo = ctx.offFor(addr_ord) orelse break :exp_blk;
                const lim = @min(nnames, nfuncs);
                for (0..lim) |i| {
                    const name_rva = rd32(data, no + i * 4) catch continue;
                    const ord_idx = rd16(data, oo + i * 2) catch continue;
                    if (ord_idx < nfuncs) {
                        by_idx[ord_idx] = ctx.cstr(name_rva) catch null;
                    }
                }
            }
            for (0..nfuncs) |i| {
                const nm = by_idx[i];
                by_idx[i] = null;
                const frva = func_rvas[i];
                if (frva == 0) { // unused EAT hole, not an address
                    if (nm) |n| alloc.free(n);
                    continue;
                }
                const in_dir = @as(u64, frva) >= fwd_lo and @as(u64, frva) < fwd_hi;
                if (in_dir) {
                    const target = ctx.cstr(frva) catch {
                        if (nm) |n| alloc.free(n);
                        continue;
                    };
                    if (nm) |n| alloc.free(n);
                    try exports.append(alloc, .{
                        .name = target,
                        .ordinal = ordinal_base + @as(u32, @intCast(i)),
                        .va = 0,
                    });
                    forwarded_exports += 1;
                } else {
                    try exports.append(alloc, .{
                        .name = nm,
                        .ordinal = ordinal_base + @as(u32, @intCast(i)),
                        .va = image_base + frva,
                    });
                }
            }
        }
    }
    const exports_slice = try exports.toOwnedSlice(alloc);
    errdefer {
        for (exports_slice) |e| {
            if (e.name) |n| alloc.free(n);
        }
        alloc.free(exports_slice);
    }

    // Base relocations (directory 5); slice is empty when the directory is absent.
    const relocs = try readRelocs(ctx, dir_arr[5].rva, dir_arr[5].size);
    errdefer alloc.free(relocs);

    // functions := exports + .pdata unwind entries (x64 12B, arm64 8B).
    // Exports carry names; .pdata carries the real code ranges for PEs with
    // no symbol table, which is the common shipping-binary case.
    var funcs: std.ArrayList(FuncSym) = .empty;
    errdefer {
        for (funcs.items) |f| alloc.free(f.name);
        funcs.deinit(alloc);
    }
    for (exports_slice) |e| {
        if (e.va == 0) continue; // forwarders have no code
        try funcs.append(alloc, .{
            .name = try alloc.dupe(u8, e.name orelse ""),
            .addr = e.va,
            .size = 0,
        });
    }
    const pdata_ent: usize = switch (machine) {
        0x8664 => 12,
        0xaa64 => 8,
        else => 0,
    };
    if (pdata_ent != 0) {
        for (raw_secs) |rs| {
            const name_len = std.mem.indexOfScalar(u8, &rs.name, 0) orelse 8;
            if (!std.mem.eql(u8, rs.name[0..name_len], ".pdata")) continue;
            const count = rs.raw_size / pdata_ent;
            // 100k entries is already a 2 GB image's worth of functions.
            const bounded = @min(count, 1_000_000);
            var i: usize = 0;
            while (i < bounded) : (i += 1) {
                const o = @as(usize, rs.raw_ptr) + i * pdata_ent;
                if (o + 8 > data.len) break;
                const begin = rd32(data, o) catch break;
                const end = rd32(data, o + 4) catch break;
                if (begin == 0 or end <= begin) continue;
                // `.pdata` has no names: label by address so `find_funcs` and
                // `functions` never emit blank entries, and a real export name
                // still wins the dedup below (non-empty sorts first).
                try funcs.append(alloc, .{
                    .name = try std.fmt.allocPrint(alloc, "sub_{x}", .{image_base + begin}),
                    .addr = image_base + begin,
                    .size = end - begin,
                });
            }
        }
    }
    std.sort.block(FuncSym, funcs.items, {}, struct {
        fn lt(_: void, a: FuncSym, b: FuncSym) bool {
            if (a.addr != b.addr) return a.addr < b.addr;
            // named entries first so the export name survives the dedup below
            return a.name.len > b.name.len;
        }
    }.lt);
    // dedupe by address, keeping the named entry
    var out_n: usize = 0;
    for (funcs.items, 0..) |f, idx| {
        if (out_n > 0 and funcs.items[out_n - 1].addr == f.addr) {
            alloc.free(f.name);
            continue;
        }
        funcs.items[out_n] = f;
        out_n += 1;
        _ = idx;
    }
    funcs.shrinkRetainingCapacity(out_n);
    // TLS (directory 9): presence plus a bounded callback walk. Callback
    // addresses are real function starts the loader calls before entry,
    // so they join the function list as sub_<hex> roots.
    var has_tls = false;
    if (dir_arr[9].rva != 0) {
        if (ctx.offFor(dir_arr[9].rva)) |tls_off| {
            const tls_len: usize = if (is64) 40 else 24;
            if (tls_off + tls_len <= data.len) {
                has_tls = true;
                const cb_field: usize = if (is64) 24 else 12;
                const cb_va: u64 = if (is64) try ctx.r64(tls_off + cb_field) else try ctx.r32(tls_off + cb_field);
                if (ctx.vaToRva(cb_va)) |cb_rva| {
                    var i: usize = 0;
                    while (i < MAX_TLS_CALLBACKS) : (i += 1) {
                        const slot = @as(u64, cb_rva) + @as(u64, i) * (if (is64) @as(u64, 8) else 4);
                        if (slot > std.math.maxInt(u32)) break;
                        const so = ctx.offFor(@intCast(slot)) orelse break;
                        const v: u64 = if (is64) (ctx.r64(so) catch break) else (ctx.r32(so) catch break);
                        if (v == 0) break;
                        var known = false;
                        for (funcs.items) |f| {
                            if (f.addr == v) {
                                known = true;
                                break;
                            }
                        }
                        if (!known and funcs.items.len < MAX_EXPORT_FUNCS) {
                            try funcs.append(alloc, .{ .name = try std.fmt.allocPrint(alloc, "sub_{x}", .{v}), .addr = v, .size = 0 });
                        }
                    }
                }
            }
        }
    }
    std.sort.block(FuncSym, funcs.items, {}, struct {
        fn lt(_: void, a: FuncSym, b: FuncSym) bool {
            if (a.addr != b.addr) return a.addr < b.addr;
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lt);
    const functions = try funcs.toOwnedSlice(alloc);

    // Overlay: file bytes past the last section image start + SizeOfHeaders.
    var image_end: u64 = size_of_headers;
    for (raw_secs) |s| {
        const end = @as(u64, s.raw_ptr) + s.raw_size;
        if (end > image_end) image_end = end;
    }
    const file_len: u64 = data.len;
    const overlay_size: u64 = if (file_len > image_end) file_len - image_end else 0;

    // Packer hint: high entropy in an executable section, or a known packer
    // section name. A hint only, never a verdict.
    var packed_hint = false;
    for (raw_secs) |s| {
        const name_len = std.mem.indexOfScalar(u8, &s.name, 0) orelse 8;
        const nm = s.name[0..name_len];
        for (packed_section_names) |p| {
            if (std.ascii.eqlIgnoreCase(nm, p)) {
                packed_hint = true;
                break;
            }
        }
        if (packed_hint) break;
        if (s.chars & SEC_EXECUTE != 0) {
            const off: usize = s.raw_ptr;
            if (off < data.len) {
                const take = @min(@as(usize, s.raw_size), PACKED_SAMPLE, data.len - off);
                if (take > 0 and model.entropy(data[off .. off + take]) >= PACKED_ENTROPY) packed_hint = true;
            }
        }
    }

    const arch: model.Arch = switch (machine) {
        0x014c => .x86,
        0x8664 => .x86_64,
        0x01c0, 0x01c4 => .arm,
        0xaa64 => .aarch64,
        0x5032 => .riscv32,
        0x5064 => .riscv64,
        0x01f0, 0x01f1 => .ppc,
        else => .unknown,
    };

    const flags: model.Flags = .{
        .is_dll = chars & IMAGE_FILE_DLL != 0,
        .is_dotnet = dir_arr[14].rva != 0, // CLR runtime header, metadata unparsed
        .has_tls = has_tls,
        .has_relocs = relocs.len != 0,
        .has_signature = dir_arr[4].rva != 0, // security directory is a file offset
        .has_debug = dir_arr[6].rva != 0,
        .packed_hint = packed_hint,
        .forwarded_exports = forwarded_exports,
        .delay_imports = delay_imports,
        .overlay_size = overlay_size,
        .checksum = checksum,
    };

    return .{
        .path = path,
        .data = data,
        .format = .pe,
        .arch = arch,
        .is64 = is64,
        .load_base = image_base,
        .entrypoint = image_base + entry_rva,
        .sha256 = digest,
        .maps = maps,
        .sections = sections,
        .imports = try import_mods.toOwnedSlice(alloc),
        .exports = exports_slice,
        .functions = functions,
        .relocs = relocs,
        .flags = flags,
    };
}

// ---------------------------------------------------------------------------
// Tests. All fixtures are synthetic; the builder below lays out one 4 KiB
// .text section at RVA 0x1000 / file 0x200 inside a 0x1400-byte image.
// ---------------------------------------------------------------------------

const test_image_base: u64 = 0x1_8000_0000;
const test_buf_len: usize = 0x1400;
const test_sec_raw: usize = 0x200;

fn wr16(b: []u8, o: usize, v: u16) void {
    std.mem.writeInt(u16, b[o..][0..2], v, .little);
}
fn wr32(b: []u8, o: usize, v: u32) void {
    std.mem.writeInt(u32, b[o..][0..4], v, .little);
}
fn wr64(b: []u8, o: usize, v: u64) void {
    std.mem.writeInt(u64, b[o..][0..8], v, .little);
}

const TestImage = struct {
    alloc: Allocator,
    buf: []u8,
    opt: usize,
    is64: bool,

    fn init(alloc: Allocator, machine: u16, is64: bool) !TestImage {
        const buf = try alloc.alloc(u8, test_buf_len);
        errdefer alloc.free(buf);
        @memset(buf, 0);
        buf[0] = 'M';
        buf[1] = 'Z';
        wr32(buf, 0x3c, 0x80);
        @memcpy(buf[0x80..][0..4], "PE\x00\x00");
        const coff = 0x84;
        wr16(buf, coff, machine);
        wr16(buf, coff + 2, 1); // one section
        wr16(buf, coff + 16, 240);
        wr16(buf, coff + 18, 0x0022);
        const opt = coff + 20;
        wr16(buf, opt, if (is64) 0x20b else 0x10b);
        wr32(buf, opt + 16, 0x1000); // entry rva
        if (is64) {
            wr64(buf, opt + 24, test_image_base);
        } else {
            wr32(buf, opt + 28, @truncate(test_image_base));
        }
        wr32(buf, opt + 56, 0x2000); // SizeOfImage
        wr32(buf, opt + 60, test_sec_raw); // SizeOfHeaders
        wr32(buf, opt + (if (is64) @as(usize, 108) else @as(usize, 92)), 16);
        const sec = opt + 240;
        @memcpy(buf[sec..][0..8], ".text\x00\x00\x00");
        wr32(buf, sec + 8, 0x1000); // vsize
        wr32(buf, sec + 12, 0x1000); // va
        wr32(buf, sec + 16, 0x1000); // raw_size
        wr32(buf, sec + 20, test_sec_raw); // raw_ptr
        wr32(buf, sec + 36, 0x6000_0020); // r-x
        return .{ .alloc = alloc, .buf = buf, .opt = opt, .is64 = is64 };
    }

    fn at(rva: u32) usize {
        return test_sec_raw + (rva - 0x1000);
    }

    fn dir(self: TestImage, idx: usize, rva: u32, size: u32) void {
        const base = self.opt + (if (self.is64) @as(usize, 112) else @as(usize, 96)) + idx * 8;
        wr32(self.buf, base, rva);
        wr32(self.buf, base + 4, size);
    }

    fn parseSelf(self: TestImage) ParseError!Binary {
        const digest: [32]u8 = @splat(0);
        return parse(self.alloc, "synthetic.exe", self.buf, digest);
    }

    fn deinit(self: TestImage) void {
        self.alloc.free(self.buf);
    }
};

fn freeParsed(alloc: Allocator, bin: Binary) void {
    for (bin.sections) |s| alloc.free(s.name);
    alloc.free(bin.sections);
    alloc.free(bin.maps);
    for (bin.functions) |f| alloc.free(f.name);
    alloc.free(bin.functions);
    for (bin.exports) |e| {
        if (e.name) |n| alloc.free(n);
    }
    alloc.free(bin.exports);
    for (bin.imports) |m| {
        alloc.free(m.dll);
        freeThunks(alloc, m.symbols);
    }
    alloc.free(bin.imports);
    alloc.free(bin.relocs);
}

test "synthetic pe sections+imports" {
    const alloc = std.testing.allocator;
    const data = try alloc.alloc(u8, 0x3000);
    defer alloc.free(data);
    @memset(data, 0);
    data[0] = 'M';
    data[1] = 'Z';
    std.mem.writeInt(u32, data[0x3c..][0..4], 0x80, .little);
    const pe = 0x80;
    @memcpy(data[pe..][0..4], "PE\x00\x00");
    const coff = pe + 4;
    std.mem.writeInt(u16, data[coff..][0..2], 0x8664, .little);
    std.mem.writeInt(u16, data[coff + 2 ..][0..2], 1, .little);
    std.mem.writeInt(u16, data[coff + 16 ..][0..2], 240, .little);
    std.mem.writeInt(u16, data[coff + 18 ..][0..2], 0x2022, .little);
    const opt = coff + 20;
    std.mem.writeInt(u16, data[opt..][0..2], 0x20b, .little);
    std.mem.writeInt(u32, data[opt + 16 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u64, data[opt + 24 ..][0..8], 0x180000000, .little);
    std.mem.writeInt(u32, data[opt + 56 ..][0..4], 0x2000, .little);
    std.mem.writeInt(u32, data[opt + 60 ..][0..4], 0x200, .little);
    std.mem.writeInt(u32, data[opt + 108 ..][0..4], 16, .little);
    const sec = opt + 240;
    @memcpy(data[sec..][0..8], ".text\x00\x00\x00");
    std.mem.writeInt(u32, data[sec + 8 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, data[sec + 12 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, data[sec + 16 ..][0..4], 0x200, .little);
    std.mem.writeInt(u32, data[sec + 20 ..][0..4], 0x200, .little);
    std.mem.writeInt(u32, data[sec + 36 ..][0..4], 0x6000_0020, .little);
    const digest: [32]u8 = @splat(0);
    const bin = try parse(alloc, "synthetic.exe", data, digest);
    defer freeParsed(alloc, bin);
    _ = &digest;
    try std.testing.expectEqual(model.Arch.x86_64, bin.arch);
    try std.testing.expectEqual(@as(usize, 1), bin.sections.len);
    try std.testing.expectEqualStrings(".text", bin.sections[0].name);
    try std.testing.expectEqual(@as(u64, 0x180001000), bin.entrypoint);
}

test "delay-load descriptors become modules" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    img.dir(13, 0x1000, 64);
    const d = TestImage.at(0x1000);
    wr32(img.buf, d, 1); // Attributes: fields are RVAs
    wr32(img.buf, d + 4, 0x1100); // DllNameRVA
    wr32(img.buf, d + 8, 0); // ModuleHandleRVA
    wr32(img.buf, d + 12, 0x1180); // ImportAddressTableRVA
    wr32(img.buf, d + 16, 0x1140); // ImportNameTableRVA
    @memcpy(img.buf[TestImage.at(0x1100)..][0..13], "KERNEL32.dll\x00");
    wr64(img.buf, TestImage.at(0x1140), 0x11c0); // IMAGE_IMPORT_BY_NAME "Sleep"
    wr64(img.buf, TestImage.at(0x1148), 0x11e0); // IMAGE_IMPORT_BY_NAME "Beep"
    wr64(img.buf, TestImage.at(0x1180), 0x11c0);
    wr64(img.buf, TestImage.at(0x1188), 0x11e0);
    wr16(img.buf, TestImage.at(0x11c0), 0);
    @memcpy(img.buf[TestImage.at(0x11c2)..][0..6], "Sleep\x00");
    wr16(img.buf, TestImage.at(0x11e0), 0);
    @memcpy(img.buf[TestImage.at(0x11e2)..][0..5], "Beep\x00");

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    try std.testing.expectEqual(@as(u32, 1), bin.flags.delay_imports);
    try std.testing.expectEqual(@as(usize, 1), bin.imports.len);
    try std.testing.expectEqualStrings("KERNEL32.dll", bin.imports[0].dll);
    try std.testing.expectEqual(@as(usize, 2), bin.imports[0].symbols.len);
    try std.testing.expectEqualStrings("Sleep", bin.imports[0].symbols[0].name.?);
    try std.testing.expectEqualStrings("Beep", bin.imports[0].symbols[1].name.?);
}

test "export forwarder has a name and no address" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    img.dir(0, 0x1000, 0x100);
    const eo = TestImage.at(0x1000);
    wr32(img.buf, eo + 16, 1); // ordinal base
    wr32(img.buf, eo + 20, 1); // NumberOfFunctions
    wr32(img.buf, eo + 24, 1); // NumberOfNames
    wr32(img.buf, eo + 28, 0x1040); // AddressOfFunctions
    wr32(img.buf, eo + 32, 0x1050); // AddressOfNames
    wr32(img.buf, eo + 36, 0x1060); // AddressOfNameOrdinals
    wr32(img.buf, TestImage.at(0x1040), 0x1080); // inside dir: forwarder string
    wr32(img.buf, TestImage.at(0x1050), 0x1070); // exported name
    wr16(img.buf, TestImage.at(0x1060), 0);
    @memcpy(img.buf[TestImage.at(0x1070)..][0..9], "DLL.Func\x00");
    @memcpy(img.buf[TestImage.at(0x1080)..][0..9], "DLL.Func\x00");

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    try std.testing.expectEqual(@as(u32, 1), bin.flags.forwarded_exports);
    try std.testing.expectEqual(@as(usize, 1), bin.exports.len);
    try std.testing.expectEqualStrings("DLL.Func", bin.exports[0].name.?);
    try std.testing.expectEqual(@as(u64, 0), bin.exports[0].va);
    try std.testing.expectEqual(@as(u32, 1), bin.exports[0].ordinal);
    try std.testing.expectEqual(@as(usize, 0), bin.functions.len);
}

test "base relocations map kinds and addresses" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    img.dir(5, 0x1000, 12);
    const b = TestImage.at(0x1000);
    wr32(img.buf, b, 0x2000); // PageRVA
    wr32(img.buf, b + 4, 12); // BlockSize: 2 entries
    wr16(img.buf, b + 8, 0x3010); // HIGHLOW, offset 0x10
    wr16(img.buf, b + 10, 0xa020); // DIR64, offset 0x20

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    try std.testing.expect(bin.flags.has_relocs);
    try std.testing.expectEqual(@as(usize, 2), bin.relocs.len);
    try std.testing.expectEqualStrings("abs32", bin.relocs[0].kind);
    try std.testing.expectEqual(test_image_base + 0x2000 + 0x10, bin.relocs[0].addr);
    try std.testing.expectEqualStrings("abs64", bin.relocs[1].kind);
    try std.testing.expectEqual(test_image_base + 0x2000 + 0x20, bin.relocs[1].addr);
    try std.testing.expect(bin.relocs[0].symbol == null);
    try std.testing.expectEqual(@as(i64, 0), bin.relocs[0].addend);
}

test "tls directory sets has_tls" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    img.dir(9, 0x1000, 40);
    const t = TestImage.at(0x1000);
    wr64(img.buf, t + 24, test_image_base + 0x1080); // AddressOfCallBacks as a VA
    wr64(img.buf, TestImage.at(0x1080), test_image_base + 0x1500);
    wr64(img.buf, TestImage.at(0x1088), test_image_base + 0x1600);
    wr64(img.buf, TestImage.at(0x1090), 0);

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    try std.testing.expect(bin.flags.has_tls);
}

test "clr directory sets is_dotnet" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    img.dir(14, 0x1000, 0x48);

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    try std.testing.expect(bin.flags.is_dotnet);
    try std.testing.expect(!bin.flags.has_tls);
}

test "overlay and checksum from a trailing region" {
    const alloc = std.testing.allocator;
    var img = try TestImage.init(alloc, 0x8664, true);
    defer img.deinit();
    wr32(img.buf, img.opt + 64, 0xdead_beef);

    const bin = try img.parseSelf();
    defer freeParsed(alloc, bin);
    // Section image ends at 0x1200; the image runs to 0x1400.
    try std.testing.expectEqual(@as(u64, 0x200), bin.flags.overlay_size);
    try std.testing.expectEqual(@as(u32, 0xdead_beef), bin.flags.checksum);
    try std.testing.expectEqual(model.Arch.x86_64, bin.arch);
}

test "bogus import descriptor is skipped, not fatal" {
    const alloc = std.testing.allocator;
    const data = try alloc.alloc(u8, 0x3000);
    defer alloc.free(data);
    @memset(data, 0);
    data[0] = 0x4d;
    data[1] = 0x5a;
    std.mem.writeInt(u32, data[0x3c..][0..4], 0x80, .little);
    const pe = 0x80;
    @memcpy(data[pe..][0..4], "PE\x00\x00");
    const coff = pe + 4;
    std.mem.writeInt(u16, data[coff..][0..2], 0x8664, .little);
    std.mem.writeInt(u16, data[coff + 2 ..][0..2], 1, .little);
    std.mem.writeInt(u16, data[coff + 16 ..][0..2], 240, .little);
    std.mem.writeInt(u16, data[coff + 18 ..][0..2], 0x2022, .little);
    const opt = coff + 20;
    std.mem.writeInt(u16, data[opt..][0..2], 0x20b, .little);
    std.mem.writeInt(u64, data[opt + 24 ..][0..8], 0x180000000, .little);
    std.mem.writeInt(u32, data[opt + 56 ..][0..4], 0x2000, .little);
    std.mem.writeInt(u32, data[opt + 60 ..][0..4], 0x200, .little);
    std.mem.writeInt(u32, data[opt + 108 ..][0..4], 16, .little);
    std.mem.writeInt(u32, data[opt + 112 + 8 ..][0..4], 0x1000, .little);
    const sec = opt + 240;
    @memcpy(data[sec..][0..8], ".text\x00\x00\x00");
    std.mem.writeInt(u32, data[sec + 8 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, data[sec + 12 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, data[sec + 16 ..][0..4], 0x200, .little);
    std.mem.writeInt(u32, data[sec + 20 ..][0..4], 0x200, .little);
    // Descriptor with unresolvable RVAs (encrypted/protected import table):
    // the file must still parse, with that descriptor skipped.
    const desc = 0x200;
    std.mem.writeInt(u32, data[desc..][0..4], 0x7fff_ff00, .little);
    std.mem.writeInt(u32, data[desc + 12 ..][0..4], 0x7fff_ff10, .little);
    std.mem.writeInt(u32, data[desc + 16 ..][0..4], 0x7fff_ff20, .little);
    const digest: [32]u8 = @splat(0);
    const bin = try parse(alloc, "synthetic.exe", data, digest);
    defer freeParsed(alloc, bin);
    try std.testing.expectEqual(@as(usize, 1), bin.sections.len);
    try std.testing.expectEqual(@as(usize, 0), bin.imports.len);
}
