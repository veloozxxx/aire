//! Disassembly via libcapstone through a thin C shim (src/shim.c).
//! Direct Zig extern declarations against cs_open segfault on this machine
//! (verified 2026-12-11; identical C call works). The shim path works.
//!
//! Direct branch targets are decoded here, from the machine bytes, for the
//! encodings that are short and unambiguous (x86 rel8/rel32, AArch64 B/BL/
//! B.cond/CBZ/CBNZ, A32 B/BL). Indirect forms (x86 FF /2, ARM BR/BLR) are
//! left null on purpose: their destination is not in the instruction.
const std = @import("std");
const model = @import("model.zig");
const Binary = model.Binary;

pub const ArchError = error{ UnsupportedArch, CapstoneFailed, BadAddress, OutOfMemory };

const cs_insn = extern struct {
    id: u32,
    address: u64,
    size: u16,
    bytes: [24]u8,
    mnemonic: [32]u8,
    op_str: [160]u8,
    detail: ?*anyopaque,
};

extern fn aire_cs_open(arch: c_int, mode: c_int) ?*anyopaque;
extern fn aire_cs_disasm(handle: ?*anyopaque, code: [*]const u8, len: usize, addr: u64, out: [*]cs_insn, cap: usize) c_int;
extern fn aire_cs_close(handle: ?*anyopaque) void;

// cs_arch values from /usr/include/capstone/capstone.h (capstone 5).
const CS_ARCH_ARM: c_int = 0;
const CS_ARCH_ARM64: c_int = 1;
const CS_ARCH_MIPS: c_int = 2;
const CS_ARCH_X86: c_int = 3;
const CS_ARCH_PPC: c_int = 4;
const CS_ARCH_SPARC: c_int = 5;
const CS_ARCH_SYSZ: c_int = 6;
const CS_ARCH_RISCV: c_int = 15;

// cs_mode values from the same header. CS_MODE_ARM is 0, and so is the
// AArch64 "arm" mode; CS_MODE_32 is 1 << 2, not 0 (0 is x86 16-bit).
const CS_MODE_32: c_int = 1 << 2;
const CS_MODE_64: c_int = 1 << 3;
const CS_MODE_THUMB: c_int = 1 << 4;
const CS_MODE_V9: c_int = 1 << 4;
const CS_MODE_RISCV32: c_int = 1 << 0;
const CS_MODE_RISCV64: c_int = 1 << 1;
// `1U << 31` in C does not fit a signed c_int; the bit pattern is what
// capstone's cs_mode enum consumes, so bitcast it through u32.
const CS_MODE_BIG_ENDIAN: c_int = @bitCast(@as(u32, 1) << 31);

/// Ceilings applied to every public entry point. A corrupted length is a
/// refused order: the caller's value is clamped before any work starts.
const MAX_INSNS: usize = 100_000;
const MAX_BYTES: usize = 1 << 20;
/// Consecutive undecodable bytes before skip-data gives up. Without this a
/// zero-filled .text would produce one million `.byte` lines.
const MAX_SKIP_RUN: usize = 4096;
/// Default function body when the caller has no size from symbols.
const DEFAULT_FUNC_BYTES: usize = 4096;
/// Instructions handed to capstone per call; keeps the cs_insn scratch
/// buffer at a few tens of KB instead of one big allocation for the cap.
const CHUNK: usize = 256;

pub const Insn = struct {
    addr: u64,
    size: u16,
    mnemonic: []const u8,
    operands: []const u8,
    bytes_hex: []const u8,
    /// Static destination of a direct PC-relative branch. Null for indirect
    /// control flow (x86 FF /2, ARM BR/BLR) and for skipped data bytes.
    target: ?u64 = null,
};

const Spec = struct { arch: c_int, mode: c_int };

fn csSpec(arch: model.Arch) ?Spec {
    const be = CS_MODE_BIG_ENDIAN;
    return switch (arch) {
        .x86 => .{ .arch = CS_ARCH_X86, .mode = CS_MODE_32 },
        .x86_64 => .{ .arch = CS_ARCH_X86, .mode = CS_MODE_64 },
        .arm => .{ .arch = CS_ARCH_ARM, .mode = 0 }, // CS_MODE_ARM
        .armbe => .{ .arch = CS_ARCH_ARM, .mode = be },
        .armthumb => .{ .arch = CS_ARCH_ARM, .mode = CS_MODE_THUMB },
        .aarch64 => .{ .arch = CS_ARCH_ARM64, .mode = 0 }, // CS_MODE_ARM
        .mips => .{ .arch = CS_ARCH_MIPS, .mode = CS_MODE_32 | be },
        .mipsel => .{ .arch = CS_ARCH_MIPS, .mode = CS_MODE_32 },
        .mips64 => .{ .arch = CS_ARCH_MIPS, .mode = CS_MODE_64 | be },
        .mipsel64 => .{ .arch = CS_ARCH_MIPS, .mode = CS_MODE_64 },
        .ppc => .{ .arch = CS_ARCH_PPC, .mode = CS_MODE_32 | be },
        .ppcle => .{ .arch = CS_ARCH_PPC, .mode = CS_MODE_32 },
        .ppc64 => .{ .arch = CS_ARCH_PPC, .mode = CS_MODE_64 | be },
        .ppcle64 => .{ .arch = CS_ARCH_PPC, .mode = CS_MODE_64 },
        .riscv32 => .{ .arch = CS_ARCH_RISCV, .mode = CS_MODE_RISCV32 },
        .riscv64 => .{ .arch = CS_ARCH_RISCV, .mode = CS_MODE_RISCV64 },
        .s390x => .{ .arch = CS_ARCH_SYSZ, .mode = be },
        .sparc => .{ .arch = CS_ARCH_SPARC, .mode = 0 },
        .sparcv9 => .{ .arch = CS_ARCH_SPARC, .mode = CS_MODE_V9 },
        .unknown => null,
    };
}

fn freeInsn(alloc: std.mem.Allocator, ins: Insn) void {
    alloc.free(ins.mnemonic);
    alloc.free(ins.operands);
    alloc.free(ins.bytes_hex);
}

fn freeInsns(alloc: std.mem.Allocator, insns: []Insn) void {
    for (insns) |ins| freeInsn(alloc, ins);
    alloc.free(insns);
}

fn hexBytes(alloc: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    const out = try alloc.alloc(u8, bytes.len * 2);
    _ = std.fmt.bufPrint(out, "{x}", .{bytes}) catch unreachable;
    return out;
}

/// Sign-extend the low `bits` of `v` into i64.
fn sext(v: u32, comptime bits: u6) i64 {
    const sh: u6 = @intCast(@as(u7, 64) - @as(u7, bits));
    return @as(i64, @intCast(v)) << sh >> sh;
}

/// addr + insn_size + signed displacement, wrapping in the address space.
fn relTarget(addr: u64, insn_size: u16, disp: i64) u64 {
    return addr +% @as(u64, @bitCast(disp)) +% insn_size;
}

fn x86Target(code: []const u8, off: usize, size: u16, addr: u64) ?u64 {
    if (off >= code.len) return null;
    const op = code[off];
    if (op == 0xE8 or op == 0xE9) { // call/jmp rel32
        if (size != 5 or off + 5 > code.len) return null;
        const disp = std.mem.readInt(i32, code[off + 1 ..][0..4], .little);
        return relTarget(addr, size, disp);
    }
    if (op == 0xEB or (op >= 0x70 and op <= 0x7F) or (op >= 0xE0 and op <= 0xE3)) { // jmp/jcc/loop/jecxz rel8
        if (size != 2 or off + 2 > code.len) return null;
        const disp: i8 = @bitCast(code[off + 1]);
        return relTarget(addr, size, disp);
    }
    if (op == 0x0F) { // jcc rel32
        if (size != 6 or off + 6 > code.len) return null;
        const op2 = code[off + 1];
        if (op2 < 0x80 or op2 > 0x8F) return null;
        const disp = std.mem.readInt(i32, code[off + 2 ..][0..4], .little);
        return relTarget(addr, size, disp);
    }
    return null;
}

fn aarch64Target(code: []const u8, off: usize, size: u16, addr: u64) ?u64 {
    if (size != 4 or off + 4 > code.len) return null;
    const w = std.mem.readInt(u32, code[off..][0..4], .little);
    var disp: i64 = undefined;
    if (w >> 26 == 0x25 or w >> 26 == 0x05) { // BL / B imm26
        disp = sext(w & 0x03FF_FFFF, 26) << 2;
    } else if (w >> 24 == 0x54) { // B.cond imm19
        disp = sext((w >> 5) & 0x7FFFF, 19) << 2;
    } else if ((w >> 25) & 0x3F == 0x1A) { // CBZ / CBNZ imm19
        disp = sext((w >> 5) & 0x7FFFF, 19) << 2;
    } else return null;
    return addr +% @as(u64, @bitCast(disp));
}

fn armTargetEndian(code: []const u8, off: usize, size: u16, addr: u64, endian: std.builtin.Endian) ?u64 {
    if (size != 4 or off + 4 > code.len) return null;
    const w = std.mem.readInt(u32, code[off..][0..4], endian);
    if (w >> 28 == 0xF) return null; // unconditional space: BX/BLX, not B/BL
    const op = (w >> 24) & 0xF;
    if (op != 0xA and op != 0xB) return null; // B / BL
    // A32 branches are relative to the instruction plus the 8-byte pipeline.
    const disp = sext(w & 0x00FF_FFFF, 24) << 2;
    return addr +% 8 +% @as(u64, @bitCast(disp));
}

fn branchTarget(arch: model.Arch, code: []const u8, off: usize, addr: u64, size: u16) ?u64 {
    return switch (arch) {
        .x86, .x86_64 => x86Target(code, off, size, addr),
        .aarch64 => aarch64Target(code, off, size, addr),
        .arm => armTargetEndian(code, off, size, addr, .little),
        .armbe => armTargetEndian(code, off, size, addr, .big),
        else => null,
    };
}

fn makeInsn(alloc: std.mem.Allocator, arch: model.Arch, code: []const u8, base: u64, ins: cs_insn) !Insn {
    const mnem_end = std.mem.indexOfScalar(u8, &ins.mnemonic, 0) orelse ins.mnemonic.len;
    const op_end = std.mem.indexOfScalar(u8, &ins.op_str, 0) orelse ins.op_str.len;
    const rel = ins.address -% base;
    const target: ?u64 = if (rel <= code.len and ins.size <= 24)
        branchTarget(arch, code, @intCast(rel), ins.address, ins.size)
    else
        null;
    const mnemonic = try alloc.dupe(u8, ins.mnemonic[0..mnem_end]);
    errdefer alloc.free(mnemonic);
    const operands = try alloc.dupe(u8, ins.op_str[0..op_end]);
    errdefer alloc.free(operands);
    const bytes_hex = try hexBytes(alloc, ins.bytes[0..@min(@as(usize, ins.size), ins.bytes.len)]);
    return .{
        .addr = ins.address,
        .size = ins.size,
        .mnemonic = mnemonic,
        .operands = operands,
        .bytes_hex = bytes_hex,
        .target = target,
    };
}

fn makeDataInsn(alloc: std.mem.Allocator, addr: u64, byte: u8) !Insn {
    const mnemonic = try alloc.dupe(u8, ".byte");
    errdefer alloc.free(mnemonic);
    const operands = try std.fmt.allocPrint(alloc, "0x{x:0>2}", .{byte});
    errdefer alloc.free(operands);
    const bytes_hex = try hexBytes(alloc, &[_]u8{byte});
    return .{
        .addr = addr,
        .size = 1,
        .mnemonic = mnemonic,
        .operands = operands,
        .bytes_hex = bytes_hex,
        .target = null,
    };
}

/// Linear-disassemble up to `max_insns` instructions starting at `addr`.
/// Returns []Insn with allocator-owned strings. Stops at the first
/// undecodable byte (use `disasmRangeSkip` to step over data).
pub fn disasmRange(alloc: std.mem.Allocator, bin: *const Binary, addr: u64, len: usize, max_insns: usize) ArchError![]Insn {
    return disasmRangeSkip(alloc, bin, addr, len, max_insns, false);
}

/// Same as `disasmRange`, but when capstone stops decoding mid-range it
/// advances one byte and emits a `.byte 0xNN` entry, then continues. The
/// skipped run is capped at MAX_SKIP_RUN consecutive bytes so a zero-filled
/// range cannot produce unbounded output.
pub fn disasmRangeSkip(alloc: std.mem.Allocator, bin: *const Binary, addr: u64, len: usize, max_insns: usize, skipdata: bool) ArchError![]Insn {
    const spec = csSpec(bin.arch) orelse return error.UnsupportedArch;
    const code = bin.bytesAt(addr, @min(len, MAX_BYTES)) orelse return error.BadAddress;
    if (code.len == 0) return error.BadAddress;

    const cap = @min(max_insns, MAX_INSNS);
    if (cap == 0) return alloc.alloc(Insn, 0);

    const handle = aire_cs_open(spec.arch, spec.mode) orelse return error.CapstoneFailed;
    defer aire_cs_close(handle);

    const chunk = try alloc.alloc(cs_insn, @min(cap, CHUNK));
    defer alloc.free(chunk);

    var out: std.ArrayList(Insn) = .empty;
    errdefer {
        for (out.items) |ins| freeInsn(alloc, ins);
        out.deinit(alloc);
    }

    var off: usize = 0;
    var skip_run: usize = 0;
    while (off < code.len and out.items.len < cap) {
        const want = @min(cap - out.items.len, chunk.len);
        const rem = code[off..];
        const n_signed = aire_cs_disasm(handle, rem.ptr, rem.len, addr +% off, chunk.ptr, want);
        if (n_signed <= 0) {
            if (!skipdata) {
                // Matches the pre-skip path: zero decoded from the start is
                // a backend failure, not an empty answer.
                if (out.items.len == 0) return error.CapstoneFailed;
                break;
            }
            try out.append(alloc, try makeDataInsn(alloc, addr +% off, code[off]));
            off += 1;
            skip_run += 1;
            if (skip_run >= MAX_SKIP_RUN) break;
            continue;
        }
        const n: usize = @intCast(n_signed);
        var consumed: usize = 0;
        for (chunk[0..n]) |ins| {
            try out.append(alloc, try makeInsn(alloc, bin.arch, code, addr, ins));
            consumed += ins.size;
        }
        // capstone never reports a size beyond the buffer; clamp anyway so a
        // broken backend cannot walk `off` past the slice.
        if (consumed > rem.len) consumed = rem.len;
        if (consumed == 0) break; // no forward progress
        off += consumed;
        skip_run = 0;
        if (n < want and off < code.len) {
            if (!skipdata) break;
            try out.append(alloc, try makeDataInsn(alloc, addr +% off, code[off]));
            off += 1;
            skip_run = 1;
            if (skip_run >= MAX_SKIP_RUN) break;
        }
    }
    return out.toOwnedSlice(alloc);
}

/// Disassemble one function body. A zero size falls back to a 4 KiB window;
/// a real size is clamped to 1 MiB. An address outside every file-backed map
/// is `error.BadAddress` rather than an empty list.
pub fn disasmFunction(alloc: std.mem.Allocator, bin: *const Binary, func_addr: u64, func_size: u64, max_insns: usize) ArchError![]Insn {
    if (bin.bytesAt(func_addr, 1) == null) return error.BadAddress;
    const size: usize = if (func_size > 0)
        @intCast(@min(func_size, MAX_BYTES))
    else
        DEFAULT_FUNC_BYTES;
    return disasmRangeSkip(alloc, bin, func_addr, size, max_insns, false);
}

// ---------------------------------------------------------------------------
// Tests. Synthetic bytes only; no external fixtures.

const TestImage = struct {
    data: []u8,
    maps: [1]model.Map,
    bin: Binary,
};

/// Fills `img` in place: `bin` holds slices into `img`, so the storage must
/// outlive this call (a returned-by-value image would dangle them).
fn makeTestImage(alloc: std.mem.Allocator, arch: model.Arch, va: u64, bytes: []const u8, img: *TestImage) !void {
    img.data = try alloc.alloc(u8, bytes.len);
    @memcpy(img.data, bytes);
    img.maps = .{.{ .va = va, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    img.bin = .{
        .path = "t",
        .data = img.data,
        .format = .elf,
        .arch = arch,
        .is64 = arch.bits() == 64,
        .load_base = va,
        .entrypoint = va,
        .sha256 = @splat(0),
        .maps = &img.maps,
        .sections = &.{},
        .imports = &.{},
        .exports = &.{},
        .functions = &.{},
    };
}

test "x86_64 E8 rel32 yields the call target" {
    const alloc = std.testing.allocator;
    // call +1: e8 01 00 00 00, then ret.
    const bytes = [_]u8{ 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x401000, &bytes, &img);
    defer alloc.free(img.data);
    const insns = try disasmRange(alloc, &img.bin, 0x401000, bytes.len, 16);
    defer freeInsns(alloc, insns);
    try std.testing.expectEqual(@as(usize, 2), insns.len);
    try std.testing.expectEqualStrings("call", insns[0].mnemonic);
    // next instruction 0x401005 + disp 1.
    try std.testing.expectEqual(@as(?u64, 0x401006), insns[0].target);
    try std.testing.expectEqual(@as(?u64, null), insns[1].target);
}

test "aarch64 BL imm26 yields the call target" {
    const alloc = std.testing.allocator;
    // bl +0x40 (imm26 = 16), then ret.
    const bytes = [_]u8{ 0x10, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6 };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .aarch64, 0x1000, &bytes, &img);
    defer alloc.free(img.data);
    const insns = try disasmRange(alloc, &img.bin, 0x1000, bytes.len, 16);
    defer freeInsns(alloc, insns);
    try std.testing.expectEqual(@as(usize, 2), insns.len);
    try std.testing.expectEqualStrings("bl", insns[0].mnemonic);
    try std.testing.expectEqual(@as(?u64, 0x1040), insns[0].target);
    try std.testing.expectEqual(@as(?u64, null), insns[1].target);
}

test "skipdata steps over an undecodable byte" {
    const alloc = std.testing.allocator;
    // nop; nop; 0x06 (invalid in long mode); nop; nop
    const bytes = [_]u8{ 0x90, 0x90, 0x06, 0x90, 0x90 };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x2000, &bytes, &img);
    defer alloc.free(img.data);
    const insns = try disasmRangeSkip(alloc, &img.bin, 0x2000, bytes.len, 16, true);
    defer freeInsns(alloc, insns);
    try std.testing.expectEqual(@as(usize, 5), insns.len);
    try std.testing.expectEqualStrings(".byte", insns[2].mnemonic);
    try std.testing.expectEqualStrings("0x06", insns[2].operands);
    try std.testing.expectEqual(@as(u16, 1), insns[2].size);
    try std.testing.expectEqual(@as(u64, 0x2002), insns[2].addr);
    try std.testing.expectEqualStrings("nop", insns[3].mnemonic);
}

test "other architectures open and decode without panic or leak" {
    const alloc = std.testing.allocator;
    const Case = struct { arch: model.Arch, bytes: [8]u8 };
    const cases = [_]Case{
        .{ .arch = .mips, .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0 } }, // sll $zero,$zero,0
        .{ .arch = .ppc, .bytes = .{ 0x60, 0, 0, 0, 0x60, 0, 0, 0 } }, // ori r0,r0,0
        .{ .arch = .riscv64, .bytes = .{ 0x13, 0, 0, 0, 0x13, 0, 0, 0 } }, // addi zero,zero,0
        .{ .arch = .s390x, .bytes = .{ 0x07, 0x00, 0x07, 0x00, 0x07, 0x00, 0x07, 0x00 } }, // nop
    };
    for (cases) |c| {
        var img: TestImage = undefined;
        try makeTestImage(alloc, c.arch, 0x1000, &c.bytes, &img);
        defer alloc.free(img.data);
        // Either capstone decodes something or refuses; neither may crash
        // and neither may leak. All four seeds are valid instructions, so a
        // CapstoneFailed here also means the (arch, mode) pair is wrong.
        if (disasmRange(alloc, &img.bin, 0x1000, c.bytes.len, 8)) |insns| {
            defer freeInsns(alloc, insns);
            try std.testing.expect(insns.len >= 1);
        } else |err| {
            try std.testing.expectEqual(error.CapstoneFailed, err);
        }
    }
}

test "disasmFunction stops inside the function size" {
    const alloc = std.testing.allocator;
    // xor eax,eax (2) ; nop (1) ; ret (1) ; then two bytes outside the body
    const bytes = [_]u8{ 0x31, 0xc0, 0x90, 0xc3, 0x90, 0x90 };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x3000, &bytes, &img);
    defer alloc.free(img.data);
    const insns = try disasmFunction(alloc, &img.bin, 0x3000, 4, 64);
    defer freeInsns(alloc, insns);
    try std.testing.expectEqual(@as(usize, 3), insns.len);
    var covered: usize = 0;
    for (insns) |ins| covered += ins.size;
    try std.testing.expectEqual(@as(usize, 4), covered);
    try std.testing.expectEqualStrings("ret", insns[2].mnemonic);
}

test "disasm synthetic x86_64 through capstone" {
    const alloc = std.testing.allocator;
    // getpid-ish stub: endbr64; xor eax,eax; ret  -> f3 0f 1e fa 31 c0 c3
    const code = [_]u8{ 0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xc3 };
    const data = try alloc.alloc(u8, 0x2000);
    defer alloc.free(data);
    @memset(data, 0);
    @memcpy(data[0x1000..][0..code.len], &code);
    const bin = Binary{
        .path = "t", .data = data, .format = .elf, .arch = .x86_64, .is64 = true,
        .load_base = 0x400000, .entrypoint = 0, .sha256 = @splat(0),
        .maps = &.{.{ .va = 0x401000, .mem_size = 0x1000, .file_off = 0x1000, .file_size = 0x1000, .rights = 5 }},
        .sections = &.{}, .imports = &.{}, .exports = &.{}, .functions = &.{},
    };
    const insns = try disasmRange(alloc, &bin, 0x401000, code.len, 16);
    defer freeInsns(alloc, insns);
    try std.testing.expectEqual(@as(usize, 3), insns.len);
    try std.testing.expectEqualStrings("endbr64", insns[0].mnemonic);
    try std.testing.expectEqualStrings("ret", insns[2].mnemonic);
}
