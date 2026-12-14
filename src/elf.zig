//! ELF32/ELF64 parser (little and big endian). Sections via section headers,
//! maps via PT_LOAD program headers. Imports are grouped by DT_NEEDED and the
//! GNU version tables, relocations come from SHT_RELA/SHT_REL/SHT_RELR, and
//! functions come from SHT_SYMTAB/SHT_DYNSYM plus .eh_frame_hdr so stripped
//! binaries still yield an address list.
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
const Reloc = model.Reloc;
const ParseError = model.ParseError;

const PT_LOAD = 1;
const PT_TLS = 7;
const PT_GNU_EH_FRAME = 0x6474e550;

const ET_REL = 1;
const ET_DYN = 3;

const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_RELA = 4;
const SHT_DYNAMIC = 6;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHT_RELR = 19;
const SHT_GNU_VERNEED = 0x6ffffffe;
const SHT_GNU_VERSYM = 0x6fffffff;

const STT_FUNC = 2;
const DT_NULL = 0;
const DT_NEEDED = 1;
const DT_SONAME = 14;
const SHN_UNDEF = 0;
const SHF_WRITE = 0x1;
const SHF_ALLOC = 0x2;
const SHF_EXECINSTR = 0x4;

/// Hard ceilings. A corrupted header must never turn into unbounded work.
const kMaxHeaders = 4096;
const kMaxModules = 4096;
const kMaxUndefSyms = 200_000;
const kMaxSyms = 2_000_000;
const kMaxRelocs = 1_000_000;
const kMaxFunctions = 2_000_000;
const kMaxVersions = 65_536;
const kMaxDynEntries = 65_536;

const Ctx = struct {
    d: []const u8,
    en: std.builtin.Endian,
    is64: bool,
    fn r16(self: Ctx, off: usize) ParseError!u16 {
        return model.rd16(self.d, off, self.en) orelse error.Truncated;
    }
    fn r32(self: Ctx, off: usize) ParseError!u32 {
        return model.rd32(self.d, off, self.en) orelse error.Truncated;
    }
    fn r64(self: Ctx, off: usize) ParseError!u64 {
        return model.rd64(self.d, off, self.en) orelse error.Truncated;
    }
    /// Signed variants: implicit REL addends and im32/64 fields.
    fn rs32(self: Ctx, off: usize) ParseError!i32 {
        return @bitCast(try self.r32(off));
    }
    fn rs64(self: Ctx, off: usize) ParseError!i64 {
        return @bitCast(try self.r64(off));
    }
    fn word(self: Ctx, off: usize) ParseError!u64 {
        return if (self.is64) self.r64(off) else @as(u64, try self.r32(off));
    }
    fn sword(self: Ctx, off: usize) ParseError!i64 {
        return if (self.is64) self.rs64(off) else @as(i64, try self.rs32(off));
    }
};

const Shdr = struct {
    name_idx: u32,
    typ: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
};

fn readShdr(ctx: Ctx, base: usize, i: usize, entsize: usize) ParseError!Shdr {
    const o = base + i * entsize;
    if (ctx.is64) {
        return .{
            .name_idx = try ctx.r32(o),
            .typ = try ctx.r32(o + 4),
            .flags = try ctx.r64(o + 8),
            .addr = try ctx.r64(o + 16),
            .offset = try ctx.r64(o + 24),
            .size = try ctx.r64(o + 32),
            .link = try ctx.r32(o + 40),
            .entsize = try ctx.r64(o + 56),
        };
    }
    return .{
        .name_idx = try ctx.r32(o),
        .typ = try ctx.r32(o + 4),
        .flags = try ctx.r32(o + 8),
        .addr = try ctx.r32(o + 12),
        .offset = try ctx.r32(o + 16),
        .size = try ctx.r32(o + 20),
        .link = try ctx.r32(o + 24),
        .entsize = try ctx.r32(o + 36),
    };
}

const Sym = struct {
    name_idx: u32,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
};

fn readSym(ctx: Ctx, base: usize, i: usize, entsize: usize) ParseError!Sym {
    const o = base + i * entsize;
    if (ctx.is64) {
        if (o + 24 > ctx.d.len) return error.Truncated;
        return .{
            .name_idx = try ctx.r32(o),
            .info = ctx.d[o + 4],
            .shndx = try ctx.r16(o + 6),
            .value = try ctx.r64(o + 8),
            .size = try ctx.r64(o + 16),
        };
    }
    if (o + 16 > ctx.d.len) return error.Truncated;
    return .{
        .name_idx = try ctx.r32(o),
        .value = try ctx.r32(o + 4),
        .size = try ctx.r32(o + 8),
        .info = ctx.d[o + 12],
        .shndx = try ctx.r16(o + 14),
    };
}

/// A bounded string table view. `size` is clamped to the file so every
/// `strtabAt` lookup is in range by construction.
const Strtab = struct { base: usize, size: usize };

fn strtabOf(ctx: Ctx, sh: Shdr) Strtab {
    const dlen = ctx.d.len;
    if (sh.offset > dlen) return .{ .base = dlen, .size = 0 };
    const base: usize = @intCast(sh.offset);
    const avail = dlen - base;
    const size: usize = if (sh.size > @as(u64, avail)) avail else @intCast(sh.size);
    return .{ .base = base, .size = size };
}

fn strtabAt(d: []const u8, st: Strtab, idx: u64) []const u8 {
    if (st.size == 0 or idx >= @as(u64, st.size)) return "";
    const i: usize = @intCast(idx);
    return model.cstrAt(d, st.base + i, st.size - i) orelse "";
}

const SymTab = struct {
    base: usize,
    ent: usize,
    count: usize,
    str: Strtab,
};

/// Validate entsize and clamp the count to the bytes actually present, so an
/// absurd sh_size in a corrupt header cannot drive a huge loop.
fn symTabFor(ctx: Ctx, sh: Shdr, link_sh: ?Shdr) ?SymTab {
    const dlen = ctx.d.len;
    if (sh.offset > dlen) return null;
    const base: usize = @intCast(sh.offset);
    const avail = dlen - base;
    const min_ent: usize = if (ctx.is64) 24 else 16;
    const ent: usize = if (sh.entsize >= @as(u64, min_ent) and sh.entsize <= avail)
        @intCast(sh.entsize)
    else
        min_ent;
    if (ent > avail) return null;
    var count = sh.size / @as(u64, ent);
    if (count > kMaxSyms) count = kMaxSyms;
    const by_bytes = avail / ent;
    if (count > by_bytes) count = by_bytes;
    const str: Strtab = if (link_sh) |ls| strtabOf(ctx, ls) else .{ .base = 0, .size = 0 };
    return .{ .base = base, .ent = ent, .count = @intCast(count), .str = str };
}

const SecTable = struct { shdrs: []Shdr, shstrndx: u32 };

/// Read the section table, tolerating every shape of damage: shoff 0,
/// entsize 0, a table that runs past EOF, or the 0xffff extended count.
/// Anything unprovable becomes "no section table" so PT_LOAD still answers.
fn readSecTable(alloc: Allocator, ctx: Ctx, shoff: u64, shnum_in: u16, shentsize: u16, shstrndx_in: u16) ParseError!SecTable {
    const none = SecTable{ .shdrs = &.{}, .shstrndx = 0 };
    const min_ent: u16 = if (ctx.is64) 64 else 40;
    if (shoff == 0 or shentsize < min_ent) return none;
    if (shoff > ctx.d.len) return none;
    const off: usize = @intCast(shoff);
    const ent: usize = shentsize;
    var count: u64 = shnum_in;
    if (count == 0) {
        // Extended numbering: the real count lives in sh_size of section 0.
        if (off + ent > ctx.d.len) return none;
        const s0 = readShdr(ctx, off, 0, ent) catch return none;
        count = s0.size;
        if (count == 0) return none;
    }
    if (count > kMaxHeaders) return error.BadFormat;
    const table_end = off + @as(usize, @intCast(count)) * ent;
    if (table_end > ctx.d.len) return none;
    const shdrs = try alloc.alloc(Shdr, @intCast(count));
    for (shdrs, 0..) |*s, i| s.* = try readShdr(ctx, off, i, ent);
    var strndx: u32 = shstrndx_in;
    if (strndx == 0xffff) strndx = shdrs[0].link;
    if (strndx >= shdrs.len) strndx = 0;
    return .{ .shdrs = shdrs, .shstrndx = strndx };
}
fn vaToOff(maps: []const Map, va: u64) ?u64 {
    for (maps) |m| {
        const span = @max(m.mem_size, m.file_size);
        if (va >= m.va and va - m.va < span) return m.file_off + (va - m.va);
    }
    return null;
}

/// Map an ELF machine + type pair onto the contract's stable tag set.
/// Only common dynamic types are named; everything else is "other".
fn relocKind(machine: u16, t: u32) []const u8 {
    return switch (machine) {
        62 => switch (t) { // EM_X86_64
            1 => "abs64",
            2, 4, 9, 24, 26, 41, 42 => "pcrel32",
            5 => "copy",
            6 => "glob_dat",
            7 => "jump_slot",
            8, 38 => "relative",
            10, 11 => "abs32",
            16, 17, 18, 19, 20, 21, 22, 23, 34, 36 => "tls",
            37 => "irelative",
            else => "other",
        },
        183 => switch (t) { // EM_AARCH64
            257 => "abs64",
            258 => "abs32",
            261, 262, 275, 277, 311 => "pcrel32",
            512 => "copy",
            513 => "glob_dat",
            514 => "jump_slot",
            515 => "relative",
            516, 517, 518, 519, 280, 282, 283, 284, 286, 287, 288, 289, 290, 291, 292, 293, 294, 295, 296, 297, 298, 299, 300 => "tls",
            520 => "irelative",
            else => "other",
        },
        3 => switch (t) { // EM_386
            1 => "abs32",
            2, 4, 10 => "pcrel32",
            5 => "copy",
            6 => "glob_dat",
            7 => "jump_slot",
            8 => "relative",
            14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35 => "tls",
            42 => "irelative",
            else => "other",
        },
        40 => switch (t) { // EM_ARM
            2 => "abs32",
            3, 10, 25, 27, 28, 29, 30, 42 => "pcrel32",
            20 => "copy",
            21 => "glob_dat",
            22 => "jump_slot",
            23 => "relative",
            17, 18, 19, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111 => "tls",
            else => "other",
        },
        8 => switch (t) { // EM_MIPS
            2 => "abs32",
            3 => "relative",
            10 => "pcrel32",
            18 => "abs64",
            126 => "copy",
            127 => "jump_slot",
            else => "other",
        },
        20 => switch (t) { // EM_PPC
            1, 24 => "abs32",
            10, 11, 23, 26 => "pcrel32",
            19 => "copy",
            20 => "glob_dat",
            21 => "jump_slot",
            22 => "relative",
            67, 68, 69, 70, 71, 72, 73 => "tls",
            else => "other",
        },
        21 => switch (t) { // EM_PPC64
            1 => "abs32",
            10, 26, 44 => "pcrel32",
            19 => "copy",
            20 => "glob_dat",
            21 => "jump_slot",
            22 => "relative",
            38 => "abs64",
            67, 68, 69, 70, 71, 72, 73 => "tls",
            else => "other",
        },
        243 => switch (t) { // EM_RISCV
            1 => "abs32",
            2 => "abs64",
            3 => "relative",
            4 => "copy",
            5 => "jump_slot",
            6, 7, 8, 9, 10, 11, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55 => "tls",
            16, 17, 18, 19, 23, 24, 25 => "pcrel32",
            58 => "irelative",
            else => "other",
        },
        22 => switch (t) { // EM_S390
            4 => "abs32",
            5, 23 => "pcrel32",
            9 => "copy",
            10 => "glob_dat",
            11 => "jump_slot",
            12 => "relative",
            22 => "abs64",
            37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55 => "tls",
            61 => "irelative",
            else => "other",
        },
        2, 43 => switch (t) { // EM_SPARC / EM_SPARCV9
            3, 23 => "abs32",
            7, 17 => "pcrel32",
            19 => "copy",
            20 => "glob_dat",
            21 => "jump_slot",
            22 => "relative",
            32, 54 => "abs64",
            24, 25, 26, 27, 28 => "tls",
            else => "other",
        },
        else => "other",
    };
}

/// DWARF pointer encodings accepted here. The set is closed on purpose:
/// anything else means the table layout is unknown, so the caller skips it
/// instead of guessing at entry widths.
fn encSize(enc: u8, is64: bool) ?usize {
    return switch (enc) {
        0x00 => if (is64) 8 else 4,
        0x03, 0x0b, 0x1b, 0x3b => 4,
        else => null,
    };
}

/// `field_addr` is the VA of the field itself (for pcrel); `dr_base` is the
/// VA of the .eh_frame_hdr start (for datarel).
fn decodeEnc(ctx: Ctx, off: usize, enc: u8, field_addr: u64, dr_base: u64) ?u64 {
    return switch (enc) {
        0x00 => if (ctx.is64) model.rd64(ctx.d, off, ctx.en) else blk: {
            const v = model.rd32(ctx.d, off, ctx.en) orelse return null;
            break :blk @as(u64, v);
        },
        0x03 => blk: {
            const v = model.rd32(ctx.d, off, ctx.en) orelse return null;
            break :blk @as(u64, v);
        },
        0x0b, 0x1b, 0x3b => blk: {
            const raw = model.rd32(ctx.d, off, ctx.en) orelse return null;
            const sv: i64 = @as(i32, @bitCast(raw));
            const delta: u64 = @bitCast(sv);
            break :blk switch (enc) {
                0x1b => field_addr +% delta,
                0x3b => dr_base +% delta,
                else => delta,
            };
        },
        else => null,
    };
}

fn cmpStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}
fn archOf(machine: u16, is64: bool, en: std.builtin.Endian) model.Arch {
    return switch (machine) {
        3 => .x86, // EM_386
        62 => .x86_64, // EM_X86_64
        40 => if (en == .big) .armbe else .arm, // EM_ARM
        183 => .aarch64, // EM_AARCH64
        8 => if (is64) // EM_MIPS
            (if (en == .big) .mips64 else .mipsel64)
        else
            (if (en == .big) .mips else .mipsel),
        20 => .ppc, // EM_PPC
        21 => .ppc64, // EM_PPC64
        243 => if (is64) .riscv64 else .riscv32, // EM_RISCV
        22 => .s390x, // EM_S390
        2 => .sparc, // EM_SPARC
        43 => .sparcv9, // EM_SPARCV9
        else => .unknown,
    };
}

fn rightsOf(flags: u64) u8 {
    var rights: u8 = 0;
    if (flags & SHF_ALLOC != 0) rights |= 1;
    if (flags & SHF_WRITE != 0) rights |= 2;
    if (flags & SHF_EXECINSTR != 0) rights |= 4;
    return rights;
}

fn libIndex(needed: []const []const u8, vlibs: []const ?[]const u8, idx: u16) usize {
    const none = needed.len;
    if (idx <= 1 or @as(usize, idx) >= vlibs.len) return none;
    const lib = vlibs[idx] orelse return none;
    for (needed, 0..) |n, i| {
        if (std.mem.eql(u8, n, lib)) return i;
    }
    return none;
}

const Undef = struct { name: []const u8, lib: usize };
const VerPair = struct { idx: u16, lib: []const u8 };

pub fn parse(alloc: Allocator, path: []const u8, data: []const u8, digest: [32]u8) ParseError!Binary {
    if (data.len < 52 or !std.mem.eql(u8, data[0..4], "\x7fELF")) return error.BadFormat;
    const class = data[4];
    if (class != 1 and class != 2) return error.BadFormat;
    const is64 = class == 2;
    if (is64 and data.len < 64) return error.Truncated;
    const en: std.builtin.Endian = if (data[5] == 2) .big else .little;
    const ctx = Ctx{ .d = data, .en = en, .is64 = is64 };

    const etype = try ctx.r16(16);
    const machine = try ctx.r16(18);
    const arch = archOf(machine, is64, en);

    var entry: u64 = 0;
    var phoff: u64 = 0;
    var shoff: u64 = 0;
    var phentsize: u16 = 0;
    var phnum: u16 = 0;
    var shentsize: u16 = 0;
    var shnum: u16 = 0;
    var shstrndx: u16 = 0;
    if (is64) {
        entry = try ctx.r64(24);
        phoff = try ctx.r64(32);
        shoff = try ctx.r64(40);
        phentsize = try ctx.r16(54);
        phnum = try ctx.r16(56);
        shentsize = try ctx.r16(58);
        shnum = try ctx.r16(60);
        shstrndx = try ctx.r16(62);
    } else {
        entry = try ctx.r32(24);
        phoff = try ctx.r32(28);
        shoff = try ctx.r32(32);
        phentsize = try ctx.r16(42);
        phnum = try ctx.r16(44);
        shentsize = try ctx.r16(46);
        shnum = try ctx.r16(48);
        shstrndx = try ctx.r16(50);
    }
    if (phnum > kMaxHeaders or shnum > kMaxHeaders) return error.BadFormat;

    // PT_LOAD maps, load base, TLS, and the GNU EH frame segment.
    var maps_list: std.ArrayList(Map) = .empty;
    defer maps_list.deinit(alloc);
    var load_base: u64 = std.math.maxInt(u64);
    var has_tls = false;
    var eh_seg: ?struct { addr: u64, off: u64, size: u64 } = null;
    const min_ph: u16 = if (is64) 56 else 32;
    var ph_ok = phnum > 0 and phoff != 0 and phentsize >= min_ph;
    if (ph_ok and phoff + @as(u64, phnum) * phentsize > data.len) ph_ok = false;
    if (ph_ok) {
        const ph_base: usize = @intCast(phoff);
        const ph_ent: usize = phentsize;
        for (0..phnum) |i| {
            const o = ph_base + i * ph_ent;
            const p_type = try ctx.r32(o);
            if (p_type == PT_TLS) has_tls = true;
            var p_off: u64 = 0;
            var p_vaddr: u64 = 0;
            var p_filesz: u64 = 0;
            var p_memsz: u64 = 0;
            var p_flags: u32 = 0;
            if (is64) {
                p_flags = try ctx.r32(o + 4);
                p_off = try ctx.r64(o + 8);
                p_vaddr = try ctx.r64(o + 16);
                p_filesz = try ctx.r64(o + 32);
                p_memsz = try ctx.r64(o + 40);
            } else {
                p_off = try ctx.r32(o + 4);
                p_vaddr = try ctx.r32(o + 8);
                p_filesz = try ctx.r32(o + 16);
                p_memsz = try ctx.r32(o + 20);
                p_flags = try ctx.r32(o + 24);
            }
            if (p_type == PT_GNU_EH_FRAME and p_filesz > 0) {
                eh_seg = .{ .addr = p_vaddr, .off = p_off, .size = p_filesz };
            }
            if (p_type != PT_LOAD) continue;
            var rights: u8 = 0;
            if (p_flags & 4 != 0) rights |= 1;
            if (p_flags & 2 != 0) rights |= 2;
            if (p_flags & 1 != 0) rights |= 4;
            try maps_list.append(alloc, .{ .va = p_vaddr, .mem_size = p_memsz, .file_off = p_off, .file_size = p_filesz, .rights = rights });
            if (p_vaddr < load_base) load_base = p_vaddr;
        }
    }
    if (load_base == std.math.maxInt(u64)) load_base = 0;

    const table = try readSecTable(alloc, ctx, shoff, shnum, shentsize, shstrndx);
    const shdrs = table.shdrs;

    var shstr: Strtab = .{ .base = 0, .size = 0 };
    if (table.shstrndx > 0 and table.shstrndx < shdrs.len) {
        if (shdrs[table.shstrndx].typ == SHT_STRTAB) shstr = strtabOf(ctx, shdrs[table.shstrndx]);
    }

    // Sections; when there is no section table at all, name the PT_LOAD
    // segments so the section list is still usable.
    var sections_list: std.ArrayList(Section) = .empty;
    defer sections_list.deinit(alloc);
    var has_debug = false;
    var eh_hdr_sec: ?Shdr = null;
    var has_symtab = false;
    if (shdrs.len == 0) {
        for (maps_list.items, 0..) |m, i| {
            const name = try std.fmt.allocPrint(alloc, "<seg{d}>", .{i});
            try sections_list.append(alloc, .{
                .name = name,
                .va = m.va,
                .vsize = m.mem_size,
                .file_offset = m.file_off,
                .raw_size = m.file_size,
                .rights = m.rights,
            });
        }
    } else {
        for (shdrs, 0..) |s, i| {
            if (i == 0) continue; // null section header
            const name = strtabAt(data, shstr, s.name_idx);
            if (std.mem.startsWith(u8, name, ".debug_") or std.mem.startsWith(u8, name, ".zdebug_")) has_debug = true;
            if (std.mem.eql(u8, name, ".eh_frame_hdr") and s.size >= 4) eh_hdr_sec = s;
            if (s.typ == SHT_SYMTAB) has_symtab = true;
            try sections_list.append(alloc, .{
                .name = try alloc.dupe(u8, name),
                .va = s.addr,
                .vsize = s.size,
                .file_offset = s.offset,
                .raw_size = s.size,
                .rights = rightsOf(s.flags),
            });
        }
    }

    // DT_NEEDED in link order, plus SONAME. The dynamic string table is the
    // section sh_link points at, not the file's .shstrtab.
    var needed: std.ArrayList([]const u8) = .empty;
    defer needed.deinit(alloc);
    var soname: []const u8 = "";
    for (shdrs) |sh| {
        if (sh.typ != SHT_DYNAMIC or sh.size == 0) continue;
        if (sh.link >= shdrs.len or sh.offset > data.len) continue;
        const st = strtabOf(ctx, shdrs[sh.link]);
        const doff: usize = @intCast(sh.offset);
        const entsize: usize = if (is64) 16 else 8;
        var count = sh.size / @as(u64, entsize);
        if (count > kMaxDynEntries) count = kMaxDynEntries;
        const by_bytes = (data.len - doff) / entsize;
        if (count > by_bytes) count = by_bytes;
        var j: usize = 0;
        while (j < count) : (j += 1) {
            const o = doff + j * entsize;
            const tag = ctx.sword(o) catch break;
            const val = ctx.word(o + entsize / 2) catch break;
            if (tag == DT_NULL) break;
            if (tag == DT_NEEDED) {
                const name = strtabAt(data, st, val);
                if (name.len != 0 and needed.items.len < kMaxModules) {
                    try needed.append(alloc, try alloc.dupe(u8, name));
                }
            } else if (tag == DT_SONAME) {
                const name = strtabAt(data, st, val);
                if (name.len != 0) soname = try alloc.dupe(u8, name);
            }
        }
        break; // one dynamic section is the norm; ignore repeats
    }

    // .gnu.version_r: version index -> providing library name.
    var vpairs: std.ArrayList(VerPair) = .empty;
    defer vpairs.deinit(alloc);
    var max_ver: usize = 0;
    // Global work budget: many fake verneed sections must not multiply.
    var ver_budget: usize = kMaxVersions;
    for (shdrs) |sh| {
        if (sh.typ != SHT_GNU_VERNEED or sh.size == 0) continue;
        if (sh.link >= shdrs.len or sh.offset > data.len) continue;
        const st = strtabOf(ctx, shdrs[sh.link]);
        const start: usize = @intCast(sh.offset);
        const avail = data.len - start;
        const size: usize = if (sh.size > @as(u64, avail)) avail else @intCast(sh.size);
        const end = start + size;
        var vn: usize = start;
        var chain: usize = 0;
        while (vn != 0 and chain < kMaxHeaders and ver_budget > 0) : (chain += 1) {
            if (vn + 16 > end) break;
            const vn_cnt = ctx.r16(vn + 2) catch break;
            const vn_file = ctx.r32(vn + 4) catch break;
            const vn_aux = ctx.r32(vn + 8) catch break;
            const vn_next = ctx.r32(vn + 12) catch break;
            const lib = strtabAt(data, st, vn_file);
            var aux: usize = if (vn_aux == 0) 0 else vn + vn_aux;
            var aux_n: usize = 0;
            while (aux != 0 and aux_n < vn_cnt and aux_n < kMaxHeaders and ver_budget > 0) : (aux_n += 1) {
                ver_budget -= 1;
                if (aux + 16 > end) break;
                const vna_other = ctx.r16(aux + 6) catch break;
                const vna_next = ctx.r32(aux + 12) catch break;
                const vidx = vna_other & 0x7fff;
                if (vidx > 1 and vidx < kMaxVersions and vpairs.items.len < kMaxVersions) {
                    try vpairs.append(alloc, .{ .idx = vidx, .lib = lib });
                    if (vidx > max_ver) max_ver = vidx;
                }
                aux = if (vna_next == 0) 0 else aux + vna_next;
            }
            vn = if (vn_next == 0) 0 else vn + vn_next;
        }
    }
    var vlibs: []const ?[]const u8 = &.{};
    if (max_ver > 0) {
        const map = try alloc.alloc(?[]const u8, max_ver + 1);
        @memset(map, null);
        for (vpairs.items) |p| map[p.idx] = p.lib;
        vlibs = map;
    }

    // Symbols: STT_FUNC for the function list, defined dynsyms for exports,
    // undefined dynsyms grouped per providing library.
    var funcs: std.ArrayList(FuncSym) = .empty;
    defer funcs.deinit(alloc);
    var exports: std.ArrayList(ExportSym) = .empty;
    defer exports.deinit(alloc);
    var undefs: std.ArrayList(Undef) = .empty;
    defer undefs.deinit(alloc);
    const undef_bucket = needed.items.len;
    for (shdrs, 0..) |sh, si| {
        if (sh.typ != SHT_SYMTAB and sh.typ != SHT_DYNSYM) continue;
        if (sh.typ == SHT_SYMTAB) has_symtab = true;
        if (sh.entsize == 0) continue;
        const link_sh: ?Shdr = if (sh.link < shdrs.len) shdrs[sh.link] else null;
        const tab = symTabFor(ctx, sh, link_sh) orelse continue;
        if (tab.str.size == 0 or tab.count == 0) continue;
        var vs: ?Strtab = null;
        if (sh.typ == SHT_DYNSYM) {
            for (shdrs) |vs_sh| {
                if (vs_sh.typ == SHT_GNU_VERSYM and vs_sh.link == si and vs_sh.size >= 2) {
                    vs = strtabOf(ctx, vs_sh);
                    break;
                }
            }
        }
        var i: usize = 0;
        while (i < tab.count) : (i += 1) {
            const sym = readSym(ctx, tab.base, i, tab.ent) catch break;
            if (sym.name_idx == 0) continue;
            const name = strtabAt(data, tab.str, sym.name_idx);
            if (name.len == 0) continue;
            if (sym.shndx == SHN_UNDEF) {
                if (sh.typ == SHT_DYNSYM and undefs.items.len < kMaxUndefSyms) {
                    var lib = undef_bucket;
                    if (vs) |vst| {
                        const voff = i * 2;
                        if (voff + 2 <= vst.size) {
                            const raw = model.rd16(data, vst.base + voff, en) orelse 0;
                            lib = libIndex(needed.items, vlibs, raw & 0x7fff);
                        }
                    }
                    try undefs.append(alloc, .{ .name = try alloc.dupe(u8, name), .lib = lib });
                }
                continue;
            }
            if (sym.shndx >= 0xff00) continue; // SHN_ABS/COMMON: no code address
            if (sym.value == 0) continue;
            if ((sym.info & 0xf) == STT_FUNC and funcs.items.len < kMaxFunctions) {
                try funcs.append(alloc, .{ .name = try alloc.dupe(u8, name), .addr = sym.value, .size = sym.size });
            }
            if (sh.typ == SHT_DYNSYM and exports.items.len < kMaxFunctions) {
                try exports.append(alloc, .{ .name = try alloc.dupe(u8, name), .ordinal = 0, .va = sym.value });
            }
        }
    }

    // Group imports by library in DT_NEEDED order, "<undefined>" last. One
    // counting pass, so 200k symbols stay linear.
    var imports_slice: []ImportModule = &.{};
    if (undefs.items.len > 0) {
        const slot_count = needed.items.len + 1;
        const counts = try alloc.alloc(usize, slot_count);
        @memset(counts, 0);
        for (undefs.items) |u| counts[u.lib] += 1;
        const starts = try alloc.alloc(usize, slot_count);
        var run: usize = 0;
        for (counts, 0..) |c, i| {
            starts[i] = run;
            run += c;
        }
        const syms = try alloc.alloc(ImportSym, undefs.items.len);
        const cursor = try alloc.dupe(usize, starts);
        for (undefs.items) |u| {
            syms[cursor[u.lib]] = .{ .name = u.name };
            cursor[u.lib] += 1;
        }
        var mods: std.ArrayList(ImportModule) = .empty;
        for (0..slot_count) |i| {
            const c = counts[i];
            if (c == 0) continue;
            const slice = syms[starts[i]..][0..c];
            std.sort.block(ImportSym, slice, {}, struct {
                fn lt(_: void, a: ImportSym, b: ImportSym) bool {
                    return std.mem.order(u8, a.name orelse "", b.name orelse "") == .lt;
                }
            }.lt);
            const dll: []const u8 = if (i < needed.items.len) needed.items[i] else "<undefined>";
            try mods.append(alloc, .{ .dll = dll, .symbols = slice });
        }
        imports_slice = try mods.toOwnedSlice(alloc);
    }
    // Relocations. ET_REL is skipped: r_offset there is a section offset,
    // not an address this tool can map.
    var relocs: std.ArrayList(Reloc) = .empty;
    defer relocs.deinit(alloc);
    if (etype != ET_REL) {
        for (shdrs) |sh| {
            if (relocs.items.len >= kMaxRelocs) break;
            const is_rela = sh.typ == SHT_RELA;
            const is_rel = sh.typ == SHT_REL;
            const is_relr = sh.typ == SHT_RELR;
            if (!is_rela and !is_rel and !is_relr) continue;
            if (sh.size == 0 or sh.offset >= data.len) continue;
            const base: usize = @intCast(sh.offset);
            const word_off: usize = if (is64) 8 else 4;
            const min_ent: usize = if (is_relr) word_off else if (is_rela) (if (is64) 24 else 12) else (if (is64) 16 else 8);
            const ent: usize = if (sh.entsize >= @as(u64, min_ent) and sh.entsize <= @as(u64, data.len - base))
                @intCast(sh.entsize)
            else
                min_ent;
            if (ent < min_ent) continue;
            var count = sh.size / @as(u64, ent);
            const by_bytes = (data.len - base) / ent;
            if (count > by_bytes) count = by_bytes;
            if (is_relr) {
                // RELR: an even word is a relocation address; an odd word is
                // a bitmap of the 63 pointer slots that follow the anchor.
                var anchor: u64 = 0;
                var k: usize = 0;
                while (k < count and relocs.items.len < kMaxRelocs) : (k += 1) {
                    const e = if (is64) try ctx.r64(base + k * ent) else @as(u64, try ctx.r32(base + k * ent));
                    if ((e & 1) == 0) {
                        anchor = e;
                        try relocs.append(alloc, .{ .addr = e, .kind = "relative" });
                    } else {
                        var bit: u6 = 1;
                        while (bit < 64) : (bit += 1) {
                            if (e & (@as(u64, 1) << bit) != 0) {
                                try relocs.append(alloc, .{ .addr = anchor +% @as(u64, bit) * word_off, .kind = "relative" });
                                if (relocs.items.len >= kMaxRelocs) break;
                            }
                        }
                        anchor +%= @as(u64, 63) * word_off;
                    }
                }
                continue;
            }
            const symtab: ?SymTab = if (sh.link < shdrs.len)
                symTabFor(ctx, shdrs[sh.link], if (shdrs[sh.link].link < shdrs.len) shdrs[shdrs[sh.link].link] else null)
            else
                null;
            var k: usize = 0;
            while (k < count and relocs.items.len < kMaxRelocs) : (k += 1) {
                const o = base + k * ent;
                const r_offset = if (is64) try ctx.r64(o) else @as(u64, try ctx.r32(o));
                const info = try ctx.word(o + word_off);
                const sym_idx: u64 = if (is64) info >> 32 else info >> 8;
                const rtype: u32 = if (is64) @intCast(info & 0xffffffff) else @intCast(info & 0xff);
                var addend: i64 = 0;
                if (is_rela) {
                    const add_off: usize = if (is64) 16 else 8;
                    addend = ctx.sword(o + add_off) catch 0;
                } else if (vaToOff(maps_list.items, r_offset)) |add_off| {
                    // REL carries the addend in the relocated word itself.
                    if (add_off < data.len) addend = ctx.sword(@intCast(add_off)) catch 0;
                }
                // Symbol names point into `data`, which outlives Binary.
                var sym_name: ?[]const u8 = null;
                if (sym_idx != 0) {
                    if (symtab) |st| {
                        if (sym_idx < st.count) {
                            if (readSym(ctx, st.base, @intCast(sym_idx), st.ent)) |sym| {
                                if (sym.name_idx != 0) {
                                    const nm = strtabAt(data, st.str, sym.name_idx);
                                    if (nm.len != 0) sym_name = nm;
                                }
                            } else |_| {}
                        }
                    }
                }
                try relocs.append(alloc, .{ .addr = r_offset, .kind = relocKind(machine, rtype), .symbol = sym_name, .addend = addend });
            }
        }
        std.sort.block(Reloc, relocs.items, {}, struct {
            fn lt(_: void, a: Reloc, b: Reloc) bool {
                return a.addr < b.addr;
            }
        }.lt);
    }

    // Functions: symbol entries first, collapsed by address, then the
    // .eh_frame_hdr table fills in what a stripped symbol table does not.
    std.sort.block(FuncSym, funcs.items, {}, struct {
        fn lt(_: void, a: FuncSym, b: FuncSym) bool {
            if (a.addr != b.addr) return a.addr < b.addr;
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lt);
    if (funcs.items.len > 1) {
        var w: usize = 1;
        for (funcs.items[1..]) |f| {
            if (f.addr == funcs.items[w - 1].addr) continue;
            funcs.items[w] = f;
            w += 1;
        }
        funcs.shrinkRetainingCapacity(w);
    }

    var eh_funcs: std.ArrayList(EhFunc) = .empty;
    defer eh_funcs.deinit(alloc);
    var hdr_addr: u64 = 0;
    var hdr_off: usize = 0;
    var hdr_size: usize = 0;
    var have_hdr = false;
    if (eh_seg) |seg| {
        if (seg.off <= data.len) {
            hdr_addr = seg.addr;
            hdr_off = @intCast(seg.off);
            const avail = data.len - hdr_off;
            hdr_size = if (seg.size > @as(u64, avail)) avail else @intCast(seg.size);
            have_hdr = hdr_size >= 4;
        }
    }
    if (!have_hdr) {
        if (eh_hdr_sec) |s| {
            if (s.offset <= data.len) {
                hdr_addr = s.addr;
                hdr_off = @intCast(s.offset);
                const avail = data.len - hdr_off;
                hdr_size = if (s.size > @as(u64, avail)) avail else @intCast(s.size);
                have_hdr = hdr_size >= 4;
            }
        }
    }
    if (have_hdr) try readEhFrameHdr(alloc, ctx, maps_list.items, hdr_addr, hdr_off, hdr_size, &eh_funcs);

    if (eh_funcs.items.len > 0) {
        std.sort.block(EhFunc, eh_funcs.items, {}, struct {
            fn lt(_: void, a: EhFunc, b: EhFunc) bool {
                return a.addr < b.addr;
            }
        }.lt);
        var prev: ?u64 = null;
        for (eh_funcs.items) |ef| {
            if (prev == ef.addr) {
                // Duplicate table row: keep a proven size over 0.
                if (ef.size > 0 and funcs.items.len > 0) {
                    const last = &funcs.items[funcs.items.len - 1];
                    if (last.addr == ef.addr and last.size == 0) last.size = ef.size;
                }
                continue;
            }
            prev = ef.addr;
            if (funcs.items.len >= kMaxFunctions) break;
            if (findFuncByAddr(funcs.items, ef.addr)) continue;
            try funcs.append(alloc, .{ .name = try std.fmt.allocPrint(alloc, "sub_{x}", .{ef.addr}), .addr = ef.addr, .size = ef.size });
        }
        std.sort.block(FuncSym, funcs.items, {}, struct {
            fn lt(_: void, a: FuncSym, b: FuncSym) bool {
                if (a.addr != b.addr) return a.addr < b.addr;
                return std.mem.order(u8, a.name, b.name) == .lt;
            }
        }.lt);
    }

    std.sort.block(ExportSym, exports.items, {}, struct {
        fn lt(_: void, a: ExportSym, b: ExportSym) bool {
            if (a.va != b.va) return a.va < b.va;
            return std.mem.order(u8, a.name orelse "", b.name orelse "") == .lt;
        }
    }.lt);

    var flags = model.Flags{};
    flags.is_dll = etype == ET_DYN and soname.len > 0;
    flags.is_stripped = !has_symtab;
    flags.has_tls = has_tls;
    flags.has_relocs = relocs.items.len > 0;
    flags.has_debug = has_debug;

    return .{
        .path = path,
        .data = data,
        .format = .elf,
        .arch = arch,
        .is64 = is64,
        .load_base = load_base,
        .entrypoint = entry,
        .sha256 = digest,
        .maps = try maps_list.toOwnedSlice(alloc),
        .sections = try sections_list.toOwnedSlice(alloc),
        .imports = imports_slice,
        .exports = try exports.toOwnedSlice(alloc),
        .functions = try funcs.toOwnedSlice(alloc),
        .relocs = try relocs.toOwnedSlice(alloc),
        .flags = flags,
    };
}

fn findFuncByAddr(items: []const FuncSym, addr: u64) bool {
    var lo: usize = 0;
    var hi: usize = items.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (items[mid].addr < addr) lo = mid + 1 else hi = mid;
    }
    return lo < items.len and items[lo].addr == addr;
}

/// One .eh_frame_hdr table row resolved to a function extent. `size` is
/// the FDE's `address_range` when it could be proven, else 0.
const EhFunc = struct { addr: u64, size: u64 };

/// `address_range` of the FDE at `fde_va`, proven by matching its
/// `initial_location` field against the eh_frame_hdr table value.
fn fdeRange(ctx: Ctx, maps: []const Map, fde_va: u64, want_initial: u64) ?u64 {
    const fde_off_u = vaToOff(maps, fde_va) orelse return null;
    if (fde_off_u >= ctx.d.len) return null;
    const fde_off: usize = @intCast(fde_off_u);
    const len32 = model.rd32(ctx.d, fde_off, ctx.en) orelse return null;
    if (len32 == 0 or len32 == 0xffff_ffff) return null; // empty or 64-bit DWARF

    // Field starts: plain FDE, and z-augmented FDE (ULEB aug-data length
    // then that many bytes precede initial_location).
    var starts: [2]usize = .{ fde_off + 8, std.math.maxInt(usize) };
    if (uleb128At(ctx.d, fde_off + 8)) |aug| {
        starts[1] = aug.next_off + @as(usize, @intCast(@min(aug.value, 1 << 20)));
    }
    const encs = [_]u8{ 0x1b, 0x00, 0x03, 0x0b, 0x3b };
    for (starts) |start| {
        if (start == std.math.maxInt(usize) or start >= ctx.d.len) continue;
        const field_addr = fde_va + (start - fde_off);
        for (encs) |enc| {
            const got = decodeEnc(ctx, start, enc, field_addr, 0) orelse continue;
            if (got != want_initial) continue;
            const esz = encSize(enc, ctx.is64) orelse continue;
            const range = decodeEnc(ctx, start + esz, enc & 0x0f, field_addr + esz, 0) orelse continue;
            if (range == 0 or range > (16 << 20)) continue;
            return range;
        }
    }
    return null;
}

const Uleb = struct { value: u64, next_off: usize };

fn uleb128At(d: []const u8, off: usize) ?Uleb {
    var value: u64 = 0;
    var shift: u6 = 0;
    var i = off;
    while (i < d.len and i - off < 8) : (i += 1) {
        const byte = d[i];
        value |= @as(u64, byte & 0x7f) << shift;
        if (byte & 0x80 == 0) return .{ .value = value, .next_off = i + 1 };
        shift += 7;
        if (shift >= 64) return null;
    }
    return null;
}

/// Walk the .eh_frame_hdr binary search table. Supports the five encodings
/// this tool can size unambiguously; anything else aborts the walk, because
/// guessing at entry widths would silently invent function addresses.
fn readEhFrameHdr(alloc: Allocator, ctx: Ctx, maps: []const Map, hdr_addr: u64, hdr_off: usize, hdr_size: usize, out: *std.ArrayList(EhFunc)) ParseError!void {
    if (hdr_size < 4) return;
    const end = hdr_off + hdr_size;
    if (ctx.d[hdr_off] != 1) return; // version
    const ptr_enc = ctx.d[hdr_off + 1];
    const cnt_enc = ctx.d[hdr_off + 2];
    const table_enc = ctx.d[hdr_off + 3];
    var p = hdr_off + 4;
    if (ptr_enc != 0xff) {
        const sz = encSize(ptr_enc, ctx.is64) orelse return;
        p += sz;
    }
    var fde_count: u64 = 0;
    if (cnt_enc != 0xff) {
        const sz = encSize(cnt_enc, ctx.is64) orelse return;
        if (p + sz > end) return;
        fde_count = decodeEnc(ctx, p, cnt_enc, hdr_addr + (p - hdr_off), hdr_addr) orelse return;
        p += sz;
    }
    const esz = encSize(table_enc, ctx.is64) orelse return;
    const room: u64 = if (p < end) @intCast((end - p) / (2 * esz)) else 0;
    var n: u64 = fde_count;
    if (n > room) n = room;
    if (n > kMaxFunctions) n = kMaxFunctions;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const field_addr = hdr_addr + (p - hdr_off);
        const initial = decodeEnc(ctx, p, table_enc, field_addr, hdr_addr) orelse break;
        const fde_va = decodeEnc(ctx, p + esz, table_enc, field_addr + esz, hdr_addr);
        p += 2 * esz;
        if (initial != 0) {
            const size = if (fde_va) |fv| fdeRange(ctx, maps, fv, initial) orelse 0 else 0;
            try out.append(alloc, .{ .addr = initial, .size = size });
        }
    }
}
// ---------------------------------------------------------------------------
// Tests: every fixture is synthesized in memory, no external binaries.
// ---------------------------------------------------------------------------

const testing = std.testing;

fn w16(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .little);
}
fn w32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .little);
}
fn w64(b: []u8, off: usize, v: u64) void {
    std.mem.writeInt(u64, b[off..][0..8], v, .little);
}

fn hdr64(b: []u8, machine: u16, etype: u16, entry: u64, phoff: u64, phnum: u16, shoff: u64, shnum: u16, shstrndx: u16) void {
    @memset(b, 0);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    w16(b, 16, etype);
    w16(b, 18, machine);
    w32(b, 20, 1);
    w64(b, 24, entry);
    w64(b, 32, phoff);
    w64(b, 40, shoff);
    w16(b, 52, 64);
    w16(b, 54, 56);
    w16(b, 56, phnum);
    w16(b, 58, 64);
    w16(b, 60, shnum);
    w16(b, 62, shstrndx);
}

fn elfHdr32(b: []u8, machine: u16, en: std.builtin.Endian) void {
    @memset(b, 0);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 1;
    b[5] = if (en == .big) 2 else 1;
    b[6] = 1;
    std.mem.writeInt(u16, b[16..18], 2, en);
    std.mem.writeInt(u16, b[18..20], machine, en);
    std.mem.writeInt(u32, b[20..24], 1, en);
    std.mem.writeInt(u16, b[40..42], 52, en);
    std.mem.writeInt(u16, b[42..44], 32, en);
    std.mem.writeInt(u16, b[46..48], 40, en);
}

fn elfHdr64BE(b: []u8, machine: u16) void {
    @memset(b, 0);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 2;
    b[5] = 2;
    b[6] = 1;
    std.mem.writeInt(u16, b[16..18], 2, .big);
    std.mem.writeInt(u16, b[18..20], machine, .big);
    std.mem.writeInt(u32, b[20..24], 1, .big);
    std.mem.writeInt(u16, b[52..54], 64, .big);
    std.mem.writeInt(u16, b[54..56], 56, .big);
    std.mem.writeInt(u16, b[58..60], 64, .big);
}

fn sh64(b: []u8, base: usize, i: usize, name: u32, typ: u32, flags: u64, addr: u64, off: u64, size: u64, link: u32, entsize: u64) void {
    const o = base + i * 64;
    w32(b, o, name);
    w32(b, o + 4, typ);
    w64(b, o + 8, flags);
    w64(b, o + 16, addr);
    w64(b, o + 24, off);
    w64(b, o + 32, size);
    w32(b, o + 40, link);
    w64(b, o + 56, entsize);
}

test "bad elf magic" {
    const alloc = std.testing.allocator;
    const digest: [32]u8 = @splat(0);
    try std.testing.expectError(error.BadFormat, parse(alloc, "x", "nope", digest));
}

test "imports grouped by DT_NEEDED with verneed attribution" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var buf: [0x800]u8 = undefined;
    hdr64(&buf, 62, 3, 0, 0, 0, 0x600, 7, 6);

    const dynstr = "\x00liba.so\x00libb.so\x00func_a\x00func_b\x00mylib.so\x00";
    @memcpy(buf[0x100 .. 0x100 + dynstr.len], dynstr);
    const off_liba = 1;
    const off_libb = 9;
    const off_fa = 17;
    const off_fb = 24;
    const off_soname = 31;

    w64(&buf, 0x200, 1);
    w64(&buf, 0x208, off_liba);
    w64(&buf, 0x210, 1);
    w64(&buf, 0x218, off_libb);
    w64(&buf, 0x220, 14);
    w64(&buf, 0x228, off_soname);
    w64(&buf, 0x230, 0);
    w64(&buf, 0x238, 0);

    // dynsym: null, func_a (undefined), func_b (undefined)
    w32(&buf, 0x318, off_fa);
    buf[0x31c] = 0x12;
    w32(&buf, 0x330, off_fb);
    buf[0x334] = 0x12;

    // .gnu.version: 0, 2, 3
    w16(&buf, 0x380, 0);
    w16(&buf, 0x382, 2);
    w16(&buf, 0x384, 3);

    // .gnu.version_r: two verneed entries, one vernaux each
    w16(&buf, 0x400, 1);
    w16(&buf, 0x402, 1);
    w32(&buf, 0x404, off_liba);
    w32(&buf, 0x408, 16);
    w32(&buf, 0x40c, 32);
    w16(&buf, 0x416, 2); // vna_other
    w16(&buf, 0x420, 1);
    w16(&buf, 0x422, 1);
    w32(&buf, 0x424, off_libb);
    w32(&buf, 0x428, 16);
    w32(&buf, 0x42c, 0);
    w16(&buf, 0x436, 3);

    const shstr = "\x00.dynstr\x00.dynamic\x00.dynsym\x00.gnu.version\x00.gnu.version_r\x00.shstrtab\x00";
    @memcpy(buf[0x500 .. 0x500 + shstr.len], shstr);
    const n_dynstr = 1;
    const n_dynamic = 9;
    const n_dynsym = 18;
    const n_versym = 26;
    const n_verneed = 39;
    const n_shstr = 54;

    sh64(&buf, 0x600, 1, n_dynstr, 3, 0, 0, 0x100, dynstr.len, 0, 0);
    sh64(&buf, 0x600, 2, n_dynamic, 6, 0, 0, 0x200, 64, 1, 16);
    sh64(&buf, 0x600, 3, n_dynsym, 11, 0, 0, 0x300, 72, 1, 24);
    sh64(&buf, 0x600, 4, n_versym, 0x6fffffff, 0, 0, 0x380, 6, 3, 2);
    sh64(&buf, 0x600, 5, n_verneed, 0x6ffffffe, 0, 0, 0x400, 64, 1, 0);
    sh64(&buf, 0x600, 6, n_shstr, 3, 0, 0, 0x500, shstr.len, 0, 0);

    const bin = try parse(a, "synth", &buf, @splat(0));
    try testing.expectEqual(@as(usize, 2), bin.imports.len);
    try testing.expectEqualStrings("liba.so", bin.imports[0].dll);
    try testing.expectEqual(@as(usize, 1), bin.imports[0].symbols.len);
    try testing.expectEqualStrings("func_a", bin.imports[0].symbols[0].name.?);
    try testing.expectEqualStrings("libb.so", bin.imports[1].dll);
    try testing.expectEqualStrings("func_b", bin.imports[1].symbols[0].name.?);
    try testing.expect(bin.flags.is_dll);
    // No SHT_SYMTAB in the fixture, only the dynamic symbol table.
    try testing.expect(bin.flags.is_stripped);
}

test "rela relocations carry kind, symbol and addend" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var buf: [0x600]u8 = undefined;
    hdr64(&buf, 62, 3, 0, 0, 0, 0x400, 5, 4);

    const dynstr = "\x00resolved\x00";
    @memcpy(buf[0x100 .. 0x100 + dynstr.len], dynstr);

    // dynsym[1]: "resolved", STT_FUNC, shndx 1, value 0x2000
    w32(&buf, 0x198, 1);
    buf[0x19c] = 0x12;
    w16(&buf, 0x19e, 1);
    w64(&buf, 0x1a0, 0x2000);
    w64(&buf, 0x1a8, 16);

    // .rela.dyn: GLOB_DAT, JUMP_SLOT, RELATIVE
    w64(&buf, 0x200, 0x1000);
    w64(&buf, 0x208, (@as(u64, 1) << 32) | 6);
    w64(&buf, 0x218, 0x1008);
    w64(&buf, 0x220, (@as(u64, 1) << 32) | 7);
    w64(&buf, 0x230, 0x1010);
    w64(&buf, 0x238, 8);
    w64(&buf, 0x240, 0x555);

    const shstr = "\x00.dynstr\x00.dynsym\x00.rela.dyn\x00.shstrtab\x00";
    @memcpy(buf[0x300 .. 0x300 + shstr.len], shstr);
    sh64(&buf, 0x400, 1, 1, 3, 0, 0, 0x100, dynstr.len, 0, 0);
    sh64(&buf, 0x400, 2, 9, 11, 0, 0, 0x180, 48, 1, 24);
    sh64(&buf, 0x400, 3, 17, 4, 0, 0, 0x200, 72, 2, 24);
    sh64(&buf, 0x400, 4, 27, 3, 0, 0, 0x300, shstr.len, 0, 0);

    const bin = try parse(a, "synth", &buf, @splat(0));
    try testing.expectEqual(@as(usize, 3), bin.relocs.len);
    try testing.expectEqual(@as(u64, 0x1000), bin.relocs[0].addr);
    try testing.expectEqualStrings("glob_dat", bin.relocs[0].kind);
    try testing.expectEqualStrings("resolved", bin.relocs[0].symbol.?);
    try testing.expectEqualStrings("jump_slot", bin.relocs[1].kind);
    try testing.expectEqualStrings("resolved", bin.relocs[1].symbol.?);
    try testing.expectEqualStrings("relative", bin.relocs[2].kind);
    try testing.expectEqual(@as(?[]const u8, null), bin.relocs[2].symbol);
    try testing.expectEqual(@as(i64, 0x555), bin.relocs[2].addend);
    try testing.expect(bin.flags.has_relocs);
}
test "eh_frame_hdr recovers functions on a stripped binary" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var buf: [0x600]u8 = undefined;
    hdr64(&buf, 62, 3, 0, 0, 0, 0x400, 3, 2);

    buf[0x200] = 1; // version
    buf[0x201] = 0x00; // eh_frame_ptr_enc: absptr
    buf[0x202] = 0x03; // fde_count_enc: udata4
    buf[0x203] = 0x3b; // table_enc: datarel | sdata4
    w64(&buf, 0x204, 0x180); // eh_frame_ptr
    w32(&buf, 0x20c, 2); // fde_count
    w32(&buf, 0x210, 0x1000 - 0x200); // initial_location 0
    w32(&buf, 0x214, 0x1500 - 0x200); // fde address 0
    w32(&buf, 0x218, 0x1010 - 0x200); // initial_location 1
    w32(&buf, 0x21c, 0x1510 - 0x200); // fde address 1

    const shstr = "\x00.eh_frame_hdr\x00.shstrtab\x00";
    @memcpy(buf[0x300 .. 0x300 + shstr.len], shstr);
    sh64(&buf, 0x400, 1, 1, 1, 2, 0x200, 0x200, 0x20, 0, 0);
    sh64(&buf, 0x400, 2, 15, 3, 0, 0, 0x300, shstr.len, 0, 0);

    const bin = try parse(a, "synth", &buf, @splat(0));
    try testing.expect(bin.flags.is_stripped);
    try testing.expectEqual(@as(usize, 2), bin.functions.len);
    try testing.expectEqualStrings("sub_1000", bin.functions[0].name);
    try testing.expectEqual(@as(u64, 0x1000), bin.functions[0].addr);
    try testing.expectEqual(@as(u64, 0), bin.functions[0].size);
    try testing.expectEqualStrings("sub_1010", bin.functions[1].name);
}

test "arch mapping covers the contract machines" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const Case = struct { machine: u16, is64: bool, big: bool, want: model.Arch };
    const cases = [_]Case{
        .{ .machine = 3, .is64 = false, .big = false, .want = .x86 },
        .{ .machine = 62, .is64 = true, .big = false, .want = .x86_64 },
        .{ .machine = 40, .is64 = false, .big = false, .want = .arm },
        .{ .machine = 40, .is64 = false, .big = true, .want = .armbe },
        .{ .machine = 183, .is64 = true, .big = false, .want = .aarch64 },
        .{ .machine = 8, .is64 = false, .big = true, .want = .mips },
        .{ .machine = 8, .is64 = false, .big = false, .want = .mipsel },
        .{ .machine = 8, .is64 = true, .big = true, .want = .mips64 },
        .{ .machine = 8, .is64 = true, .big = false, .want = .mipsel64 },
        .{ .machine = 20, .is64 = false, .big = true, .want = .ppc },
        .{ .machine = 21, .is64 = true, .big = true, .want = .ppc64 },
        .{ .machine = 243, .is64 = false, .big = false, .want = .riscv32 },
        .{ .machine = 243, .is64 = true, .big = false, .want = .riscv64 },
        .{ .machine = 22, .is64 = true, .big = true, .want = .s390x },
        .{ .machine = 2, .is64 = false, .big = true, .want = .sparc },
        .{ .machine = 43, .is64 = true, .big = true, .want = .sparcv9 },
        .{ .machine = 999, .is64 = true, .big = false, .want = .unknown },
    };
    for (cases) |c| {
        var buf: [64]u8 = undefined;
        if (c.is64 and c.big) {
            elfHdr64BE(&buf, c.machine);
        } else if (c.is64) {
            hdr64(&buf, c.machine, 2, 0, 0, 0, 0, 0, 0);
        } else {
            elfHdr32(&buf, c.machine, if (c.big) .big else .little);
        }
        const bin = try parse(a, "arch", &buf, @splat(0));
        try testing.expectEqual(c.want, bin.arch);
    }
}

test "section-less ELF synthesizes sections from PT_LOAD" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var buf: [0x100]u8 = undefined;
    hdr64(&buf, 62, 3, 0x400100, 64, 1, 0, 0, 0);
    w32(&buf, 64, 1); // PT_LOAD
    w32(&buf, 68, 5); // r-x
    w64(&buf, 72, 0); // p_offset
    w64(&buf, 80, 0x400000); // p_vaddr
    w64(&buf, 88, 0x400000); // p_paddr
    w64(&buf, 96, 0x100); // p_filesz
    w64(&buf, 104, 0x200); // p_memsz
    w64(&buf, 112, 0x1000); // p_align

    const bin = try parse(a, "synth", &buf, @splat(0));
    try testing.expectEqual(@as(usize, 1), bin.maps.len);
    try testing.expectEqual(@as(usize, 1), bin.sections.len);
    try testing.expectEqualStrings("<seg0>", bin.sections[0].name);
    try testing.expectEqual(@as(u8, 5), bin.sections[0].rights);
    try testing.expectEqual(@as(u64, 0x400100), bin.entrypoint);
    try testing.expectEqual(@as(u64, 0x400000), bin.load_base);
    try testing.expect(bin.flags.is_stripped);
}

test "ELF32 header offsets: phoff at 28, shoff at 32" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    // Minimal ELF32-LE: ehdr(52) + 1 phdr(32) + 3 shdrs(40) + shstrtab.
    // e_phoff=28 and e_shoff=32 are the ELF32 offsets; reading them at the
    // ELF64 offsets (32/40) silently yields empty maps/sections (the bug
    // this test guards on a real arm-linux-musleabihf binary).
    const shstr = "\x00.text\x00.shstrtab\x00";
    const phoff: u32 = 52;
    const shoff: u32 = 52 + 32;
    const str_off: u32 = shoff + 3 * 40;
    const total: usize = @intCast(str_off + shstr.len);
    const b = try alloc.alloc(u8, total);
    @memset(b, 0);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 1; // ELFCLASS32
    b[5] = 1; // little endian
    b[6] = 1;
    w16(b, 16, 2); // ET_EXEC
    w16(b, 18, 40); // EM_ARM
    w32(b, 20, 1);
    w32(b, 24, 0x10010); // entry
    w32(b, 28, phoff);
    w32(b, 32, shoff);
    w32(b, 36, 0); // flags
    w16(b, 40, 52);
    w16(b, 42, 32); // phentsize
    w16(b, 44, 1); // phnum
    w16(b, 46, 40); // shentsize
    w16(b, 48, 3); // shnum
    w16(b, 50, 2); // shstrndx
    // PT_LOAD phdr at 52 (Elf32: type, offset, vaddr, paddr, filesz, memsz, flags, align)
    w32(b, phoff + 0, 1);
    w32(b, phoff + 4, 0);
    w32(b, phoff + 8, 0x10000);
    w32(b, phoff + 12, 0x10000);
    w32(b, phoff + 16, 0x1000);
    w32(b, phoff + 20, 0x1000);
    w32(b, phoff + 24, 5);
    w32(b, phoff + 28, 0x1000);
    // shdr[1] = .text (name offset 1), shdr[2] = .shstrtab (name offset 7)
    const s1: usize = @intCast(shoff + 40);
    w32(b, s1 + 0, 1);
    w32(b, s1 + 4, 1); // SHT_PROGBITS
    w32(b, s1 + 8, 6);
    w32(b, s1 + 12, 0x10000);
    w32(b, s1 + 16, 0);
    w32(b, s1 + 20, 0x100);
    w32(b, s1 + 24, 4);
    const s2: usize = @intCast(shoff + 80);
    w32(b, s2 + 0, 7);
    w32(b, s2 + 4, 3); // SHT_STRTAB
    w32(b, s2 + 16, str_off);
    w32(b, s2 + 20, @intCast(shstr.len));
    w32(b, s2 + 24, 1);
    @memcpy(b[@intCast(str_off)..], shstr);

    const digest: [32]u8 = @splat(0);
    const bin = try parse(alloc, "elf32", b, digest);
    try std.testing.expectEqual(model.Arch.arm, bin.arch);
    try std.testing.expectEqual(@as(u64, 0x10010), bin.entrypoint);
    try std.testing.expectEqual(@as(usize, 1), bin.maps.len);
    try std.testing.expectEqual(@as(u64, 0x10000), bin.maps[0].va);
    try std.testing.expectEqual(@as(usize, 2), bin.sections.len);
    try std.testing.expectEqualStrings(".text", bin.sections[0].name);
}
