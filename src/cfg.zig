//! Control-flow graph: basic blocks over one function body.
//!
//! The graph is built from Capstone's linear decode of the body
//! (`disasm.disasmFunction`), not from a byte scan, so block boundaries sit
//! on real instruction boundaries. Leaders are the entry, every in-body
//! direct branch target (calls included — their targets get a block of
//! their own to land on), and the instruction after every transfer. Successors are the target block of a direct branch plus the
//! fallthrough block of a conditional branch; calls stay inside their
//! block (they return) and are recorded per block in `calls`; direct
//! targets outside the body land in `ext_succ`. Indirect transfers
//! (`jmp rax`, `br x0`, ...) set `has_indirect` and contribute no edge —
//! their destinations are not in the instruction. Arches whose Capstone
//! target decode yields null (Thumb, MIPS, RISC-V mainline forms) still
//! get blocks, but their branch edges are absent rather than guessed.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const disasm = @import("disasm.zig");
const Insn = disasm.Insn;

/// One basic block. Address lists are sorted and deduplicated.
pub const Block = struct {
    /// First instruction address; also the block's identity in succ/pred.
    start: u64,
    /// Address one past the last instruction byte.
    end: u64,
    insns: usize,
    /// Mnemonic of the last instruction (owned copy).
    term: []const u8,
    /// In-body successor block starts.
    succ: []u64,
    /// In-body predecessor block starts.
    pred: []u64,
    /// Direct branch targets outside the decoded body, sorted.
    ext_succ: []u64,
    /// Direct call targets made by instructions in this block, sorted.
    calls: []u64,
    /// Reachable from the entry block through succ edges.
    reachable: bool,
    /// Terminator is an indirect transfer with no decodable target.
    indirect: bool,
};

/// Result of `buildGraph`. Blocks are sorted by start address.
pub const Graph = struct {
    blocks: []Block,
    has_indirect: bool,
};

pub const GraphError = disasm.ArchError || error{OutOfMemory};

fn eqlAny(s: []const u8, list: []const []const u8) bool {
    for (list) |x| {
        if (std.mem.eql(u8, s, x)) return true;
    }
    return false;
}

/// Direct-call mnemonics across the arches Capstone decodes here. Indirect
/// forms (`call rax`, `blr x0`) share the mnemonic; their `target` is null
/// and they contribute nothing to `calls`.
pub fn isCallMnemonic(m: []const u8) bool {
    if (eqlAny(m, &.{ "call", "callq", "bl", "blx", "blr", "jal", "jalr", "bal" })) return true;
    // A32 conditional calls: bl<cond> (bleq, blne.w, ...).
    if (std.mem.startsWith(u8, m, "bl")) {
        var suf = m[2..];
        if (std.mem.endsWith(u8, suf, ".w")) suf = suf[0 .. suf.len - 2];
        if (eqlAny(suf, &.{ "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al" })) return true;
    }
    return false;
}

/// Conditional branches: x86 Jcc (mnemonics starting with 'j' that are not
/// jmp/jmpq), AArch64 `b.<cond>`, `cbz`/`cbnz`; A32 conditional branches
/// fold the condition into the mnemonic (`beq`, `bne`, ...), a leading 'b'
/// followed by a condition suffix that is neither the unconditional `b`
/// nor a call/jump-register form; MIPS/PPC/RISC-V conditional forms.
pub fn isCondMnemonic(m: []const u8) bool {
    if (eqlAny(m, &.{ "b.al", "b.w" })) return false; // unconditional spellings, not b.<cond>
    if (eqlAny(m, &.{ "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp", "jnc", "jna", "jnae", "jng", "jnl", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne", "cbz", "cbnz", "bc", "beq", "bne", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz", "bge", "ble", "blt", "bgt", "beql", "bnel", "blezl", "bgezl", "bltzl", "bgtzl" })) return true;
    if (std.mem.startsWith(u8, m, "b.")) return true; // AArch64 b.ne etc.
    // A32 conditional branch mnemonics (beq..bvs including wide/suffix
    // forms capstone prints like "bne.w"): starts with 'b', second char is
    // a condition letter, and it is not bl/blx/bx/bkpt/bfc/..." forms.
    if (m.len >= 3 and m[0] == 'b' and !isCallMnemonic(m) and !eqlAny(m, &.{ "bx", "b.w", "bic", "bfc", "bfi", "bfm", "bkt", "bkpt" })) {
        var suf = m[1..];
        if (std.mem.endsWith(u8, suf, ".w")) suf = suf[0 .. suf.len - 2];
        if (eqlAny(suf, &.{ "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al" })) return true;
    }
    return false;
}

/// Unconditional direct/indirect jump mnemonics (tail-transfer forms).
pub fn isJmpMnemonic(m: []const u8) bool {
    // `blr` is an indirect CALL (falls through), so it is not here.
    return eqlAny(m, &.{ "jmp", "jmpq", "b", "b.al", "j", "jr", "br", "b.w", "bu" });
}

pub fn isRetMnemonic(m: []const u8) bool {
    if (std.mem.startsWith(u8, m, "ret")) return true;
    return eqlAny(m, &.{ "eret", "sret", "mret", "dret", "bx" });
}

/// True when control may not fall through past this instruction, so the
/// next instruction (if any) starts a new block even when nothing
/// branches to it.
fn endsBlock(ins: *const Insn) bool {
    const m = ins.mnemonic;
    if (isRetMnemonic(m)) return true;
    if (isCondMnemonic(m)) return true;
    if (isJmpMnemonic(m)) return true;
    if (std.mem.eql(u8, m, "loop") or std.mem.startsWith(u8, m, "loop")) return true;
    // A direct branch of any other spelling still splits after itself:
    // `braa`-style AArch64 pointer-auth branches print as `br` variants
    // covered above; anything else with a target that is not a call and
    // not a conditional is treated as a transfer.
    if (ins.target != null and !isCallMnemonic(m) and !isCondMnemonic(m)) return true;
    return false;
}

fn appendUnique(alloc: Allocator, list: *std.ArrayList(u64), v: u64) !void {
    for (list.items) |x| {
        if (x == v) return;
    }
    try list.append(alloc, v);
}

fn finishSorted(alloc: Allocator, list: *std.ArrayList(u64)) ![]u64 {
    std.sort.block(u64, list.items, {}, std.sort.asc(u64));
    return list.toOwnedSlice(alloc);
}

const BlockBuild = struct {
    start: u64,
    end: u64,
    insns: usize,
    term: []const u8,
    succ_list: std.ArrayList(u64) = .empty,
    ext_list: std.ArrayList(u64) = .empty,
    calls_list: std.ArrayList(u64) = .empty,
    indirect: bool = false,
};

/// Build the CFG over an already-decoded instruction stream. The stream
/// is the function's linear decode; it must be non-empty and address
/// ordered (exactly what `disasmFunction` returns).
pub fn buildGraph(alloc: Allocator, insns: []const Insn) !Graph {
    if (insns.len == 0) return .{ .blocks = &.{}, .has_indirect = false };

    var addr_idx = std.AutoHashMap(u64, usize).init(alloc);
    defer addr_idx.deinit();
    for (insns, 0..) |ins, i| try addr_idx.put(ins.addr, i);

    const body_lo = insns[0].addr;
    const body_hi = insns[insns.len - 1].addr +% insns[insns.len - 1].size;

    var leader = std.AutoHashMap(u64, void).init(alloc);
    defer leader.deinit();
    try leader.put(insns[0].addr, {});
    var has_indirect = false;
    for (insns, 0..) |ins, i| {
        if (ins.target) |t| {
            if (t >= body_lo and t < body_hi and addr_idx.contains(t)) try leader.put(t, {});
        }
        if (endsBlock(&ins) and i + 1 < insns.len) try leader.put(insns[i + 1].addr, {});
    }

    // Block starts in address order (the decode is ordered).
    var starts: std.ArrayList(u64) = .empty;
    defer starts.deinit(alloc);
    for (insns) |ins| {
        if (leader.contains(ins.addr)) try starts.append(alloc, ins.addr);
    }

    var builds: std.ArrayList(BlockBuild) = .empty;
    errdefer {
        for (builds.items) |*b| {
            alloc.free(b.term);
            b.succ_list.deinit(alloc);
            b.ext_list.deinit(alloc);
            b.calls_list.deinit(alloc);
        }
        builds.deinit(alloc);
    }

    var bi: usize = 0;
    while (bi < starts.items.len) : (bi += 1) {
        const s_idx = addr_idx.get(starts.items[bi]) orelse continue;
        var e_idx = s_idx + 1;
        while (e_idx < insns.len and !leader.contains(insns[e_idx].addr)) e_idx += 1;
        const last = &insns[e_idx - 1];

        var bb = BlockBuild{
            .start = starts.items[bi],
            .end = last.addr +% last.size,
            .insns = e_idx - s_idx,
            .term = try alloc.dupe(u8, last.mnemonic),
        };
        errdefer {
            alloc.free(bb.term);
            bb.succ_list.deinit(alloc);
            bb.ext_list.deinit(alloc);
            bb.calls_list.deinit(alloc);
        }

        for (insns[s_idx..e_idx]) |*ins| {
            if (isCallMnemonic(ins.mnemonic)) {
                if (ins.target) |t| try appendUnique(alloc, &bb.calls_list, t);
            }
        }

        const m = last.mnemonic;
        const cond = isCondMnemonic(m);
        const uncond = isJmpMnemonic(m);
        const fall_next: ?u64 = if (e_idx < insns.len) insns[e_idx].addr else null;

        if (last.target) |t| {
            if (uncond or cond) {
                if (t >= body_lo and t < body_hi and addr_idx.contains(t)) {
                    try appendUnique(alloc, &bb.succ_list, t);
                } else {
                    try appendUnique(alloc, &bb.ext_list, t);
                }
            }
        } else if (uncond and !isCallMnemonic(m)) {
            // Indirect jump: destination is not in the instruction.
            bb.indirect = true;
            has_indirect = true;
        }
        if (cond) {
            if (fall_next) |f| try appendUnique(alloc, &bb.succ_list, f);
        } else if (!isRetMnemonic(m) and !uncond) {
            // Ordinary terminator (the block ended only because the next
            // instruction is a leader): control falls through.
            if (fall_next) |f| try appendUnique(alloc, &bb.succ_list, f);
        }

        try builds.append(alloc, bb);
    }

    // Preds + reachability.
    var pred_map = std.AutoHashMap(u64, std.ArrayList(u64)).init(alloc);
    defer {
        var it = pred_map.valueIterator();
        while (it.next()) |v| v.deinit(alloc);
        pred_map.deinit();
    }
    for (builds.items) |b| {
        for (b.succ_list.items) |s| {
            const gop = try pred_map.getOrPut(s);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try appendUnique(alloc, gop.value_ptr, b.start);
        }
    }

    var reachable = std.AutoHashMap(u64, void).init(alloc);
    defer reachable.deinit();
    var queue: std.ArrayList(u64) = .empty;
    defer queue.deinit(alloc);
    if (builds.items.len > 0) {
        try reachable.put(builds.items[0].start, {});
        try queue.append(alloc, builds.items[0].start);
    }
    var qi: usize = 0;
    var by_start = std.AutoHashMap(u64, usize).init(alloc);
    defer by_start.deinit();
    for (builds.items, 0..) |b, k| try by_start.put(b.start, k);
    while (qi < queue.items.len) : (qi += 1) {
        const cur = by_start.get(queue.items[qi]) orelse continue;
        for (builds.items[cur].succ_list.items) |s| {
            if (!reachable.contains(s)) {
                try reachable.put(s, {});
                try queue.append(alloc, s);
            }
        }
    }

    const blocks = try alloc.alloc(Block, builds.items.len);
    var completed: usize = 0;
    errdefer {
        for (blocks[0..completed]) |*b| {
            alloc.free(b.succ);
            alloc.free(b.pred);
            alloc.free(b.ext_succ);
            alloc.free(b.calls);
        }
        alloc.free(blocks);
    }
    for (builds.items, 0..) |*b, k| {
        // Locals first, struct literal last: an OOM mid-literal would
        // otherwise leak the already-transferred slices. `committed`
        // flips only once blocks[k] owns them.
        const succ = try finishSorted(alloc, &b.succ_list);
        var committed = false;
        errdefer if (!committed) alloc.free(succ);
        const preds: []u64 = if (pred_map.getPtr(b.start)) |lp| try finishSorted(alloc, lp) else try alloc.alloc(u64, 0);
        errdefer if (!committed) alloc.free(preds);
        const ext_succ = try finishSorted(alloc, &b.ext_list);
        errdefer if (!committed) alloc.free(ext_succ);
        const calls = try finishSorted(alloc, &b.calls_list);
        errdefer if (!committed) alloc.free(calls);
        blocks[k] = .{
            .start = b.start,
            .end = b.end,
            .insns = b.insns,
            .term = b.term,
            .succ = succ,
            .pred = preds,
            .ext_succ = ext_succ,
            .calls = calls,
            .reachable = reachable.contains(b.start),
            .indirect = b.indirect,
        };
        committed = true;
        completed = k + 1;
    }
    builds.deinit(alloc);
    return .{ .blocks = blocks, .has_indirect = has_indirect };
}

pub fn freeGraph(alloc: Allocator, g: *const Graph) void {
    for (g.blocks) |b| {
        alloc.free(b.term);
        alloc.free(b.succ);
        alloc.free(b.pred);
        alloc.free(b.ext_succ);
        alloc.free(b.calls);
    }
    alloc.free(g.blocks);
}

/// Decode the function at `addr` (size 0 = the 4 KiB default window, same
/// rule as the decompile dossier) and build its CFG.
pub fn buildForFunction(alloc: Allocator, bin: *const Binary, addr: u64, size: u64, max_insns: usize) GraphError!Graph {
    const insns = try disasm.disasmFunction(alloc, bin, addr, size, max_insns);
    defer {
        for (insns) |ins| {
            alloc.free(ins.mnemonic);
            alloc.free(ins.operands);
            alloc.free(ins.bytes_hex);
        }
        alloc.free(insns);
    }
    return buildGraph(alloc, insns);
}

// ---------------------------------------------------------------------------
// Tests. Synthetic bytes only.
// ---------------------------------------------------------------------------

const TestImage = struct {
    data: []u8,
    maps: [1]model.Map,
    bin: Binary,
};

fn makeTestImage(alloc: Allocator, arch: model.Arch, va: u64, bytes: []const u8, img: *TestImage) !void {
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

test "cfg: x86_64 if/else splits with join preds at the ret block" {
    const alloc = std.testing.allocator;
    // 0x1000 test edi,edi
    // 0x1002 je +7         -> 0x100b (else)
    // 0x1004 mov eax,1
    // 0x1009 jmp +5        -> 0x1010 (join)
    // 0x100b xor eax,eax
    // 0x100d nop
    // 0x100e nop
    // 0x100f nop
    // 0x1010 ret
    const bytes = [_]u8{
        0x85, 0xff, // test edi, edi
        0x74, 0x07, // je +7 -> 0x100b
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xeb, 0x05, // jmp +5 -> 0x1010
        0x31, 0xc0, // xor eax, eax
        0x90, 0x90, 0x90, // nops -> 0x1010
        0xc3, // ret
    };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x1000, &bytes, &img);
    defer alloc.free(img.data);
    const g = try buildForFunction(alloc, &img.bin, 0x1000, bytes.len, 64);
    defer freeGraph(alloc, &g);
    // entry, then, else, join(ret)
    try std.testing.expectEqual(@as(usize, 4), g.blocks.len);
    try std.testing.expect(!g.has_indirect);
    // entry block: je terminator, succ = fallthrough + else target
    try std.testing.expectEqualSlices(u64, &.{ 0x1004, 0x100b }, g.blocks[0].succ);
    try std.testing.expectEqualStrings("je", g.blocks[0].term);
    // then block: jmp terminator to join
    try std.testing.expectEqualSlices(u64, &.{0x1010}, g.blocks[1].succ);
    try std.testing.expectEqualStrings("jmp", g.blocks[1].term);
    // else block falls through to join; join preds are then+else
    try std.testing.expectEqualSlices(u64, &.{0x1010}, g.blocks[2].succ);
    try std.testing.expectEqualSlices(u64, &.{ 0x1004, 0x100b }, g.blocks[3].pred);
    for (g.blocks) |b| try std.testing.expect(b.reachable);
}

test "cfg: backward conditional makes a loop block with a self-back edge" {
    const alloc = std.testing.allocator;
    // 0x2000 xor eax,eax
    // 0x2002 inc eax
    // 0x2004 cmp eax, 0xa
    // 0x2007 jl -7           -> 0x2002 (loop body start)
    // 0x2009 ret
    const bytes = [_]u8{
        0x31, 0xc0, // xor eax,eax
        0xff, 0xc0, // inc eax
        0x83, 0xf8, 0x0a, // cmp eax, 0xa
        0x7c, 0xf9, // jl -7 -> 0x2002
        0xc3, // ret
    };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x2000, &bytes, &img);
    defer alloc.free(img.data);
    const g = try buildForFunction(alloc, &img.bin, 0x2000, bytes.len, 64);
    defer freeGraph(alloc, &g);
    try std.testing.expectEqual(@as(usize, 3), g.blocks.len);
    // loop block starting at 0x2002 branches back to itself and falls to ret
    try std.testing.expectEqual(@as(u64, 0x2002), g.blocks[1].start);
    try std.testing.expectEqualSlices(u64, &.{ 0x2002, 0x2009 }, g.blocks[1].succ);
    try std.testing.expectEqualStrings("jl", g.blocks[1].term);
}

test "cfg: internal call is recorded per block, not an edge" {
    const alloc = std.testing.allocator;
    // 0x3000 call +3 -> 0x3008 ; xor eax,eax ; ret ; helper: nop; ret
    const bytes = [_]u8{
        0xe8, 0x03, 0x00, 0x00, 0x00, // call 0x3008
        0x31, 0xc0, // xor eax,eax
        0xc3, // ret
        0x90, // nop (helper at 0x3008, unreachable by fallthrough)
        0xc3, // ret
    };
    var img: TestImage = undefined;
    try makeTestImage(alloc, .x86_64, 0x3000, &bytes, &img);
    defer alloc.free(img.data);
    const g = try buildForFunction(alloc, &img.bin, 0x3000, bytes.len, 64);
    defer freeGraph(alloc, &g);
    try std.testing.expectEqual(@as(usize, 2), g.blocks.len);
    try std.testing.expectEqualSlices(u64, &.{0x3008}, g.blocks[0].calls);
    try std.testing.expectEqual(@as(usize, 0), g.blocks[0].succ.len);
    try std.testing.expectEqual(@as(usize, 0), g.blocks[0].ext_succ.len);
    try std.testing.expect(!g.blocks[1].reachable);
}

test "cfg: aarch64 blr is an indirect call with fallthrough, not a jump" {
    const alloc = std.testing.allocator;
    const words = [_]u32{
        0xd63f0000, // blr x0
        0xd65f03c0, // ret
        0xd503201f, // nop (padding block after ret)
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    var img: TestImage = undefined;
    try makeTestImage(alloc, .aarch64, 0x1000, &bytes, &img);
    defer alloc.free(img.data);
    const g = try buildForFunction(alloc, &img.bin, 0x1000, bytes.len, 64);
    defer freeGraph(alloc, &g);
    try std.testing.expect(!g.has_indirect);
    try std.testing.expectEqual(@as(usize, 2), g.blocks.len);
    try std.testing.expectEqualStrings("ret", g.blocks[0].term);
    try std.testing.expect(!g.blocks[0].indirect);
    try std.testing.expect(g.blocks[0].reachable);
    try std.testing.expect(!g.blocks[1].reachable);
}

test "cfg: aarch64 bl/b.cond/ret edges" {
    const alloc = std.testing.allocator;
    const words = [_]u32{
        0x94000400, // 0x1000 bl 0x2000 (external to this body window? no: body is whole buffer; 0x2000 outside -> ext)
        0x7100041f, // 0x1004 cmp w0, #1
        0x54000101, // 0x1008 b.ne +0x20 -> 0x1028 (outside buffer -> ext)
        0xd65f03c0, // 0x100c ret
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    var img: TestImage = undefined;
    try makeTestImage(alloc, .aarch64, 0x1000, &bytes, &img);
    defer alloc.free(img.data);
    const g = try buildForFunction(alloc, &img.bin, 0x1000, bytes.len, 64);
    defer freeGraph(alloc, &g);
    try std.testing.expectEqual(@as(usize, 2), g.blocks.len);
    try std.testing.expectEqualSlices(u64, &.{0x2000}, g.blocks[0].calls);
    try std.testing.expectEqualSlices(u64, &.{0x1028}, g.blocks[0].ext_succ);
    try std.testing.expectEqualStrings("b.ne", g.blocks[0].term);
    // fallthrough block at 0x100c is a successor of the b.ne block... the
    // fallthrough of b.ne is its own block here (leader after transfer).
    try std.testing.expectEqualSlices(u64, &.{0x100c}, g.blocks[0].succ);
    try std.testing.expectEqualStrings("ret", g.blocks[1].term);
}
