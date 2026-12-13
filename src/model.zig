const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Format = enum { pe, elf, macho };

/// Architecture carries its own byte order and width, because ELF/Mach-O
/// headers do not give a single canonical answer across the families and the
/// disassembler needs both without extra plumbing through `Binary`.
pub const Arch = enum {
    x86,
    x86_64,
    arm, // A32, little endian
    armbe,
    armthumb,
    aarch64,
    mips,
    mips64,
    mipsel,
    mipsel64,
    ppc,
    ppc64,
    ppcle,
    ppcle64,
    riscv32,
    riscv64,
    s390x,
    sparc,
    sparcv9,
    unknown,

    pub fn bits(self: Arch) u8 {
        return switch (self) {
            .x86, .arm, .armbe, .armthumb, .mips, .mipsel, .ppc, .ppcle, .riscv32, .sparc => 32,
            .x86_64, .aarch64, .mips64, .mipsel64, .ppc64, .ppcle64, .riscv64, .s390x, .sparcv9 => 64,
            .unknown => 0,
        };
    }

    pub fn byteOrder(self: Arch) std.builtin.Endian {
        return switch (self) {
            .armbe, .mips, .mips64, .ppc, .ppc64, .s390x, .sparc, .sparcv9 => .big,
            else => .little,
        };
    }

    pub fn name(self: Arch) []const u8 {
        return @tagName(self);
    }
};

pub const Map = struct {
    va: u64,
    mem_size: u64,
    file_off: u64,
    file_size: u64,
    rights: u8, // bit0 r, bit1 w, bit2 x
};

pub const Section = struct {
    name: []const u8,
    va: u64,
    vsize: u64,
    file_offset: u64,
    raw_size: u64,
    rights: u8,
    entropy: ?f32 = null,
};

pub const ImportSym = struct {
    name: ?[]const u8,
    ordinal: ?u16 = null,
    iat_va: u64 = 0,
};

pub const ImportModule = struct {
    dll: []const u8,
    symbols: []ImportSym,
};

pub const ExportSym = struct {
    name: ?[]const u8,
    ordinal: u32,
    va: u64,
};

pub const FuncSym = struct {
    name: []const u8,
    addr: u64,
    size: u64,
};

/// One architecture slice of a container that can hold several (Mach-O fat,
/// PE with multiple images is not a thing, but the field is uniform).
pub const Slice = struct {
    arch: Arch,
    is64: bool,
    file_off: u64,
    size: u64,
    cputype: u32 = 0,
    cpusubtype: u32 = 0,
};

/// A relocation site. `kind` is a short stable tag, not a vendor enum name:
/// "abs64", "abs32", "pcrel32", "glob_dat", "jump_slot", "relative",
/// "tls", "copy", "irelative", "other".
pub const Reloc = struct {
    addr: u64,
    kind: []const u8,
    symbol: ?[]const u8 = null,
    addend: i64 = 0,
};

/// Cheap format-level facts that used to be "look at a few dirs by hand".
/// Parsers fill what they can prove; everything stays false/0 otherwise.
pub const Flags = struct {
    is_dll: bool = false,
    is_dotnet: bool = false,
    is_stripped: bool = false,
    has_tls: bool = false,
    has_relocs: bool = false,
    has_signature: bool = false,
    has_debug: bool = false,
    /// PE export forwarders, count of EAT entries that are strings not VAs.
    forwarded_exports: u32 = 0,
    /// PE delay-load descriptors seen.
    delay_imports: u32 = 0,
    /// Bytes after the last section/image (PE overlay, Mach-O trailing data).
    overlay_size: u64 = 0,
    /// PE optional-header checksum as stored, 0 when absent.
    checksum: u32 = 0,
    /// Packing hint: any executable section with entropy >= 7.2, or a known
    /// packer section name. A hint, never a verdict.
    packed_hint: bool = false,
};

pub const Binary = struct {
    path: []const u8,
    data: []const u8,
    format: Format,
    arch: Arch,
    is64: bool,
    load_base: u64,
    entrypoint: u64,
    sha256: [32]u8,
    maps: []const Map,
    sections: []const Section,
    imports: []const ImportModule,
    exports: []const ExportSym,
    functions: []const FuncSym,
    /// Container slices; empty or a single entry for non-fat formats.
    slices: []const Slice = &.{},
    /// Relocation sites, when the parser can enumerate them cheaply.
    relocs: []const Reloc = &.{},
    /// Format-level flags; see `Flags`.
    flags: Flags = .{},

    pub fn offsetToVa(self: *const Binary, off: u64) ?u64 {
        for (self.maps) |m| {
            if (off >= m.file_off and off < m.file_off + m.file_size) {
                return m.va + (off - m.file_off);
            }
        }
        return null;
    }

    pub fn vaToOffset(self: *const Binary, va: u64) ?u64 {
        for (self.maps) |m| {
            const span = @max(m.mem_size, m.file_size);
            if (va >= m.va and va < m.va +% span) {
                return m.file_off + (va - m.va);
            }
        }
        return null;
    }

    /// Bytes backing [va, va+len) if fully inside a file-backed map; clamped to map end.
    pub fn bytesAt(self: *const Binary, va: u64, len: usize) ?[]const u8 {
        const off = self.vaToOffset(va) orelse return null;
        if (off >= self.data.len) return null;
        // find map to clamp
        var end: usize = self.data.len;
        for (self.maps) |m| {
            if (va >= m.va and va < m.va +% @max(m.mem_size, m.file_size)) {
                const map_file_end = m.file_off + m.file_size;
                if (map_file_end < end) end = @intCast(map_file_end);
                break;
            }
        }
        const want_end = @min(off + len, end);
        if (want_end <= off) return &.{};
        return self.data[@intCast(off)..@intCast(want_end)];
    }
};

pub fn entropy(bytes: []const u8) f32 {
    if (bytes.len == 0) return 0;
    var counts: [256]u64 = @splat(0);
    for (bytes) |b| counts[b] += 1;
    const n: f64 = @floatFromInt(bytes.len);
    var ent: f64 = 0;
    for (counts) |c| {
        if (c == 0) continue;
        const p: f64 = @floatFromInt(c);
        const pr = p / n;
        ent -= pr * @log2(pr);
    }
    return @floatCast(ent);
}

pub fn sha256Hex(digest: [32]u8) [64]u8 {
    var out: [64]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{x}", .{digest}) catch unreachable;
    return out;
}

pub fn rd16(d: []const u8, off: usize, endian: std.builtin.Endian) ?u16 {
    if (off + 2 > d.len) return null;
    return std.mem.readInt(u16, d[off..][0..2], endian);
}
pub fn rd32(d: []const u8, off: usize, endian: std.builtin.Endian) ?u32 {
    if (off + 4 > d.len) return null;
    return std.mem.readInt(u32, d[off..][0..4], endian);
}
pub fn rd64(d: []const u8, off: usize, endian: std.builtin.Endian) ?u64 {
    if (off + 8 > d.len) return null;
    return std.mem.readInt(u64, d[off..][0..8], endian);
}

pub fn cstrAt(data: []const u8, off: usize, max_len: usize) ?[]const u8 {
    if (off >= data.len) return null;
    const limit = @min(data.len - off, max_len);
    var end: usize = 0;
    while (end < limit and data[off + end] != 0) end += 1;
    return data[off .. off + end];
}

pub fn dupeOrEmpty(alloc: Allocator, s: []const u8) []const u8 {
    return alloc.dupe(u8, s) catch "";
}

pub const ParseError = error{ BadFormat, Truncated, OutOfMemory, UnsupportedArch };
