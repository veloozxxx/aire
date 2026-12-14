//! Native decompiler: aire's own x86/x86_64 lifter over Capstone output.
//!
//! Capstone supplies the decode; this module
//! lifts the common integer instruction subset into pseudo-C basic blocks:
//! labels + goto/conditional-goto for control flow, registers kept as named
//! `uint64_t` variables, loads/stores as casts through the operand size,
//! direct calls resolved to symbol names with System V argument registers
//! (`rdi rsi rdx rcx r8 r9`) when they were written earlier in the body.
//!
//! What it does not do: structured if/while recovery, type inference,
//! floating point / SIMD semantics, or evaluation of transforms beyond the
//! block. Anything outside the lifted subset degrades to a comment that
//! carries the original mnemonic and operands, never to invented C.
//! Other architectures report unavailable from core.zig; no fallback engine exists.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const disasm = @import("disasm.zig");
const Insn = disasm.Insn;

pub const NativeError = error{
    UnsupportedArch,
    BadAddress,
    CapstoneFailed,
    OutOfMemory,
    WriteFailed,
    Empty,
};

const W = std.Io.Writer.Allocating;
const MAX_INSNS: usize = 100_000;

const CondMode = enum { cmp, test_and, zero };

/// Flags snapshot from the last flag-setting instruction. `lhs`/`rhs` are
/// C expressions over the register variables as they stood at that point;
/// for `zero` mode only `lhs` is used (the destination lvalue, which the
/// emitted assignment has already updated by the time a jump reads it).
const Pending = struct {
    lhs: []u8,
    rhs: []u8,
    mode: CondMode,
};

const State = struct {
    alloc: Allocator,
    bin: *const Binary,
    lines: std.ArrayList([]const u8) = .empty,
    pending: ?Pending = null,
    need_tmp: bool = false,
    has_value_return: bool = false,
    rax_written: bool = false,
    arg_written: [6]bool = @splat(false),
    x0_written: bool = false,
    aapcs_written: [8]bool = @splat(false),

    fn deinit(self: *State) void {
        for (self.lines.items) |l| self.alloc.free(l);
        self.lines.deinit(self.alloc);
        self.clearPending();
    }

    fn is64(self: *const State) bool {
        return self.bin.is64;
    }

    fn ptrType(self: *const State) []const u8 {
        return if (self.is64()) "uint64_t" else "uint32_t";
    }

    fn ptrSize(self: *const State) usize {
        return if (self.is64()) 8 else 4;
    }

    fn emit(self: *State, comptime fmt: []const u8, args: anytype) !void {
        const s = try std.fmt.allocPrint(self.alloc, fmt, args);
        errdefer self.alloc.free(s);
        try self.lines.append(self.alloc, s);
    }

    fn clearPending(self: *State) void {
        if (self.pending) |p| {
            self.alloc.free(p.lhs);
            self.alloc.free(p.rhs);
            self.pending = null;
        }
    }

    fn setPending(self: *State, p: Pending) void {
        self.clearPending();
        self.pending = p;
    }

    fn markWritten(self: *State, dst_op: []const u8) void {
        const canon = canonicalReg(trim(dst_op)) orelse return;
        if (std.mem.eql(u8, canon, "rax")) self.rax_written = true;
        const args = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
        for (args, 0..) |a, i| {
            if (std.mem.eql(u8, canon, a)) self.arg_written[i] = true;
        }
    }

    fn clearArgWritten(self: *State) void {
        self.arg_written = @splat(false);
    }

    /// Comma-joined System V argument registers written since entry / the
    /// last call. Caller owns the result.
    fn callArgs(self: *State) ![]u8 {
        const args = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.alloc);
        for (args, 0..) |a, i| {
            if (!self.arg_written[i]) continue;
            if (out.items.len > 0) try out.appendSlice(self.alloc, ", ");
            try out.appendSlice(self.alloc, a);
        }
        return out.toOwnedSlice(self.alloc);
    }

    /// Condition expression for a condition-code suffix, from the pending
    /// flags snapshot. Caller owns the result.
    fn condExpr(self: *State, cc: []const u8) ![]u8 {
        const p = self.pending orelse return self.alloc.dupe(u8, "flags");
        return switch (p.mode) {
            .cmp => return cmpCond(self.alloc, p.lhs, p.rhs, cc),
            .test_and => {
                const nonzero = try std.fmt.allocPrint(self.alloc, "((({s}) & ({s})) != 0)", .{ p.lhs, p.rhs });
                if (eqlAny(cc, &.{ "ne", "nz" })) return nonzero;
                if (eqlAny(cc, &.{ "e", "z" })) {
                    defer self.alloc.free(nonzero);
                    return std.fmt.allocPrint(self.alloc, "!({s})", .{nonzero});
                }
                if (std.mem.eql(u8, cc, "s")) {
                    defer self.alloc.free(nonzero);
                    return std.fmt.allocPrint(self.alloc, "((int64_t)(({s}) & ({s})) < 0)", .{ p.lhs, p.rhs });
                }
                if (std.mem.eql(u8, cc, "ns")) {
                    defer self.alloc.free(nonzero);
                    return std.fmt.allocPrint(self.alloc, "((int64_t)(({s}) & ({s})) >= 0)", .{ p.lhs, p.rhs });
                }
                return nonzero;
            },
            .zero => {
                if (eqlAny(cc, &.{ "e", "z" })) {
                    return std.fmt.allocPrint(self.alloc, "(({s}) == 0)", .{p.lhs});
                }
                if (eqlAny(cc, &.{ "ne", "nz" })) {
                    return std.fmt.allocPrint(self.alloc, "(({s}) != 0)", .{p.lhs});
                }
                if (std.mem.eql(u8, cc, "s")) {
                    return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) < 0)", .{p.lhs});
                }
                if (std.mem.eql(u8, cc, "ns")) {
                    return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) >= 0)", .{p.lhs});
                }
                return self.alloc.dupe(u8, "flags");
            },
        };
    }

    fn build(self: *State, insns: []const Insn) !void {
        const arm = self.bin.arch == .aarch64;
        const arm32 = self.bin.arch == .arm;
        var idx_map = std.AutoHashMap(u64, usize).init(self.alloc);
        defer idx_map.deinit();
        for (insns, 0..) |ins, i| try idx_map.put(ins.addr, i);

        var leaders = std.AutoHashMap(u64, void).init(self.alloc);
        defer leaders.deinit();
        if (insns.len == 0) return;
        try leaders.put(insns[0].addr, {});
        var has_indirect = false;
        for (insns, 0..) |ins, i| {
            if (ins.target) |t| {
                if (idx_map.contains(t)) try leaders.put(t, {});
            }
            if ((std.mem.eql(u8, ins.mnemonic, "jmp") or isJcc(ins.mnemonic)) and ins.target == null) {
                has_indirect = true;
            }
            if (arm and std.mem.eql(u8, trim(ins.mnemonic), "br") and ins.target == null) {
                has_indirect = true;
            }
            if (arm32 and std.mem.eql(u8, arm32Base(ins.mnemonic), "bx") and ins.target == null) {
                has_indirect = true;
            }
            if ((isTransfer(ins.mnemonic) or (arm and isArmTransfer(trim(ins.mnemonic))) or (arm32 and isArm32Transfer(ins.mnemonic, ins.operands))) and i + 1 < insns.len) {
                try leaders.put(insns[i + 1].addr, {});
            }
        }

        // Reachable leaders only: a block right after `ret`/`jmp` with no
        // branch into it is padding or data that linear disassembly walked
        // into (export pointers, alignment NOPs). Edges: branch targets of
        // jmp/jcc plus fallthrough from any block not ending in jmp/ret.
        var reachable = std.AutoHashMap(u64, void).init(self.alloc);
        defer reachable.deinit();
        var queue: std.ArrayList(u64) = .empty;
        defer queue.deinit(self.alloc);
        try reachable.put(insns[0].addr, {});
        try queue.append(self.alloc, insns[0].addr);
        var qi: usize = 0;
        while (qi < queue.items.len) : (qi += 1) {
            const baddr = queue.items[qi];
            const start = idx_map.get(baddr) orelse continue;
            var end: usize = start + 1;
            while (end < insns.len and !leaders.contains(insns[end].addr)) end += 1;
            const last = insns[end - 1];
            if (last.target) |t| {
                const is_branch = std.mem.eql(u8, last.mnemonic, "jmp") or isJcc(last.mnemonic) or
                    (arm and isArmBranch(trim(last.mnemonic))) or
                    (arm32 and std.mem.eql(u8, arm32Base(last.mnemonic), "bx"));
                if (is_branch and leaders.contains(t) and !reachable.contains(t)) {
                    try reachable.put(t, {});
                    try queue.append(self.alloc, t);
                }
            }
            const no_fall = std.mem.eql(u8, last.mnemonic, "jmp") or std.mem.eql(u8, last.mnemonic, "ret") or std.mem.eql(u8, last.mnemonic, "retn") or
                (arm and (std.mem.eql(u8, trim(last.mnemonic), "b") or std.mem.eql(u8, trim(last.mnemonic), "ret") or std.mem.eql(u8, trim(last.mnemonic), "br"))) or
                (arm32 and isArm32Transfer(last.mnemonic, last.operands) and !std.mem.eql(u8, arm32Base(last.mnemonic), "b"));
            if (!no_fall and end < insns.len) {
                const nxt = insns[end].addr;
                if (!reachable.contains(nxt)) {
                    try reachable.put(nxt, {});
                    try queue.append(self.alloc, nxt);
                }
            }
        }

        // An indirect jump (jump table, computed goto) can land on any case
        // block, none of which carry a decodable edge. Keep every block in
        // such a function rather than pruning real cases as dead code.
        if (has_indirect) {
            var kit = leaders.keyIterator();
            while (kit.next()) |k| try reachable.put(k.*, {});
        }

        var cur_reachable = true;
        for (insns) |ins| {
            if (leaders.contains(ins.addr)) {
                cur_reachable = reachable.contains(ins.addr);
                if (cur_reachable) try self.emit("L{x}:", .{ins.addr});
                self.clearPending();
            }
            if (!cur_reachable) continue;
            try self.translate(&ins, &idx_map);
        }
    }

    fn translate(self: *State, ins: *const Insn, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        if (self.bin.arch == .aarch64) {
            try self.translateArm(ins, idx_map);
            return;
        }
        if (self.bin.arch == .arm) {
            try self.translateArm32(ins, idx_map);
            return;
        }
        const ops = try splitOperands(self.alloc, ins.operands);
        defer self.alloc.free(ops);
        const m = ins.mnemonic;

        if (std.mem.eql(u8, m, "nop") or std.mem.eql(u8, m, "endbr64") or std.mem.eql(u8, m, "endbr32")) {
            return;
        }
        if (std.mem.eql(u8, m, ".byte")) {
            try self.emit("// undecodable byte 0x{x} at 0x{x}", .{ @as(u8, @intCast(parseHex(ins.operands) orelse 0)), ins.addr });
            return;
        }
        if (std.mem.eql(u8, m, "ret") or std.mem.eql(u8, m, "retn")) {
            if (self.rax_written) {
                try self.emit("return rax;", .{});
                self.has_value_return = true;
            } else {
                try self.emit("return;", .{});
            }
            return;
        }
        if (std.mem.eql(u8, m, "leave") and ops.len == 0) {
            try self.emit("rsp = rbp;", .{});
            try self.emit("rbp = *({s}*)rsp;", .{self.ptrType()});
            try self.emit("rsp += {d};", .{self.ptrSize()});
            return;
        }
        if (std.mem.eql(u8, m, "push") and ops.len == 1) {
            try self.doPush(ins, ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "pop") and ops.len == 1) {
            try self.doPop(ins, ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "call")) {
            try self.doCall(ins, ops);
            return;
        }
        if (std.mem.eql(u8, m, "syscall") or std.mem.eql(u8, m, "sysenter")) {
            const args = try self.callArgs();
            defer self.alloc.free(args);
            try self.emit("rax = syscall({s});", .{args});
            self.rax_written = true;
            self.clearArgWritten();
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "jmp")) {
            try self.doJmp(ins, ops, idx_map);
            return;
        }
        if (isJcc(m)) {
            try self.doJcc(ins, ops, m[1..], idx_map);
            return;
        }
        if (isSetcc(m)) {
            try self.doSetcc(ins, ops, m[3..]);
            return;
        }
        if (isCmov(m)) {
            try self.doCmov(ins, ops, m[4..]);
            return;
        }
        if ((std.mem.eql(u8, m, "cmp") or std.mem.eql(u8, m, "test")) and ops.len == 2) {
            const lhs = try self.exprOf(ops[0], ins, true);
            errdefer self.alloc.free(lhs);
            const rhs = try self.exprOf(ops[1], ins, true);
            errdefer self.alloc.free(rhs);
            self.setPending(.{
                .lhs = lhs,
                .rhs = rhs,
                .mode = if (std.mem.eql(u8, m, "cmp")) .cmp else .test_and,
            });
            return;
        }
        if (eqlAny(m, &.{ "pxor", "xorps", "xorpd" }) and ops.len == 2 and std.mem.eql(u8, trim(ops[0]), trim(ops[1]))) {
            try self.emit("{s} = 0;", .{trim(ops[0])});
            self.markWritten(ops[0]);
            return;
        }
        if (isMovFamily(m) and ops.len == 2) {
            try self.doAssign(ins, ops[0], ops[1], false);
            return;
        }
        if (std.mem.eql(u8, m, "lea") and ops.len == 2) {
            try self.doAssign(ins, ops[0], ops[1], true);
            return;
        }
        if (std.mem.eql(u8, m, "xchg") and ops.len == 2) {
            try self.doXchg(ins, ops[0], ops[1]);
            return;
        }
        if (arithCompound(m)) |op| {
            if (ops.len == 2) {
                try self.doCompound(ins, ops[0], ops[1], op);
                return;
            }
        }
        if (std.mem.eql(u8, m, "imul")) {
            try self.doImul(ins, ops);
            return;
        }
        if (std.mem.eql(u8, m, "inc") and ops.len == 1) {
            try self.doCompound(ins, ops[0], "1", "+=");
            return;
        }
        if (std.mem.eql(u8, m, "dec") and ops.len == 1) {
            try self.doCompound(ins, ops[0], "1", "-=");
            return;
        }
        if ((std.mem.eql(u8, m, "neg") or std.mem.eql(u8, m, "not")) and ops.len == 1) {
            const dst = try self.exprOf(ops[0], ins, true);
            defer self.alloc.free(dst);
            const src = try self.alloc.dupe(u8, dst);
            defer self.alloc.free(src);
            try self.emit("{s} = {s}({s});", .{ dst, if (std.mem.eql(u8, m, "neg")) "-" else "~", src });
            const lhs = try self.alloc.dupe(u8, dst);
            self.setPending(.{ .lhs = lhs, .rhs = try self.alloc.dupe(u8, ""), .mode = .zero });
            self.markWritten(ops[0]);
            return;
        }

        // Everything else stays visible instead of being guessed.
        if (ins.operands.len > 0) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, m, ins.operands });
        } else {
            try self.emit("// 0x{x}: {s}", .{ ins.addr, m });
        }
    }

    /// Fraction of the goto-soup that is safe to restructure: single-edge
    /// loops (while / do-while / while(1), see `loopOnce`) and forward
    /// `if (cond) goto L;` whose label has no other incoming edge, which
    /// becomes `if (!(cond)) { ... }` over the skipped body, and when
    /// that body ends in `goto Lend;` with the else label in between, an
    /// if/else. Any label defined inside the region but targeted from
    /// outside blocks the transform — jumping into a braced block would
    /// change meaning. Rotated loops (entry jumps to the tail condition)
    /// and shared heads stay as goto.
    fn structure(self: *State) !void {
        var guard: usize = self.lines.items.len + 2;
        while (guard > 0) : (guard -= 1) {
            if (try self.loopOnce()) continue;
            if (try self.structureOnce()) continue;
            break;
        }
    }

    /// Splice `fresh` over region [lo, hi), freeing the dropped originals
    /// only after the new list is fully built.
    fn commitRegion(self: *State, lo: usize, hi: usize, fresh: *std.ArrayList([]const u8)) !void {
        var out: std.ArrayList([]const u8) = .empty;
        errdefer out.deinit(self.alloc);
        for (self.lines.items[0..lo]) |l| try out.append(self.alloc, l);
        for (fresh.items) |f| try out.append(self.alloc, f);
        for (self.lines.items[hi..]) |l| try out.append(self.alloc, l);
        for (self.lines.items[lo..hi]) |l| self.alloc.free(l);
        self.lines.deinit(self.alloc);
        self.lines = out;
    }

    fn freshIndented(self: *State, fresh: *std.ArrayList([]const u8), body: []const []const u8) !void {
        for (body) |bl| {
            try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "    {s}", .{bl}));
        }
    }

    /// Loop shapes over the emitted lines, tried before forward-if
    /// structuring so a while header is not first wrapped as an if:
    ///  B: Lhead: if (c) goto Lexit; body; goto Lhead; Lexit:
    ///       -> while (!(c)) { body }
    ///  A: Lhead: body; if (c) goto Lhead;
    ///       -> do { body } while (c);
    ///  C: Lhead: body; goto Lhead;
    ///       -> while (1) { body }
    /// Entry must fall through into the head (a plain goto right before
    /// the head label means the rotated-loop shape whose first check
    /// would be skipped by A/C) and the head needs exactly one incoming
    /// goto (the back edge).
    fn loopOnce(self: *State) !bool {
        const lines = self.lines.items;

        // B: while with the condition at the top.
        for (lines, 0..) |line, h| {
            const head = labelOfLine(line) orelse continue;
            if (h + 1 >= lines.len) continue;
            const parsed = parseIfGoto(lines[h + 1]) orelse continue;
            const e = findLabelLine(lines, parsed.label, h + 2) orelse continue;
            if (e < h + 3) continue; // need at least the trailing goto line
            if (countGotoRefs(self.alloc, lines, parsed.label) != 1) continue;
            const tail = parsePlainGoto(lines[e - 1]) orelse continue;
            if (!std.mem.eql(u8, tail, head)) continue;
            if (countGotoRefs(self.alloc, lines, head) != 1) continue;
            if (try self.externalRefInto(h, e)) continue;

            var fresh: std.ArrayList([]const u8) = .empty;
            errdefer {
                for (fresh.items) |f| self.alloc.free(f);
                fresh.deinit(self.alloc);
            }
            try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "while (!({s})) {{", .{parsed.cond}));
            try self.freshIndented(&fresh, lines[h + 2 .. e - 1]);
            try fresh.append(self.alloc, try self.alloc.dupe(u8, "}"));
            try self.commitRegion(h, e + 1, &fresh);
            fresh.deinit(self.alloc);
            return true;
        }

        // A: do-while, conditional back-edge at the tail.
        for (lines, 0..) |line, t| {
            const parsed = parseIfGoto(line) orelse continue;
            const h = findLabelLine(lines, parsed.label, 0) orelse continue;
            if (h >= t or t == h + 1) continue;
            if (countGotoRefs(self.alloc, lines, parsed.label) != 1) continue;
            if (h > 0 and parsePlainGoto(lines[h - 1]) != null) continue;
            if (try self.externalRefInto(h, t + 1)) continue;

            var fresh: std.ArrayList([]const u8) = .empty;
            errdefer {
                for (fresh.items) |f| self.alloc.free(f);
                fresh.deinit(self.alloc);
            }
            try fresh.append(self.alloc, try self.alloc.dupe(u8, "do {"));
            try self.freshIndented(&fresh, lines[h + 1 .. t]);
            try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "}} while ({s});", .{parsed.cond}));
            try self.commitRegion(h, t + 1, &fresh);
            fresh.deinit(self.alloc);
            return true;
        }

        // C: unconditional infinite loop.
        for (lines, 0..) |line, h| {
            const head = labelOfLine(line) orelse continue;
            if (countGotoRefs(self.alloc, lines, head) != 1) continue;
            if (h > 0 and parsePlainGoto(lines[h - 1]) != null) continue;
            var g: usize = h + 2;
            var found: ?usize = null;
            while (g < lines.len) : (g += 1) {
                if (parsePlainGoto(lines[g])) |target| {
                    if (std.mem.eql(u8, target, head)) {
                        found = g;
                        break;
                    }
                }
            }
            const tail = found orelse continue;
            if (try self.externalRefInto(h, tail + 1)) continue;

            var fresh: std.ArrayList([]const u8) = .empty;
            errdefer {
                for (fresh.items) |f| self.alloc.free(f);
                fresh.deinit(self.alloc);
            }
            try fresh.append(self.alloc, try self.alloc.dupe(u8, "while (1) {"));
            try self.freshIndented(&fresh, lines[h + 1 .. tail]);
            try fresh.append(self.alloc, try self.alloc.dupe(u8, "}"));
            try self.commitRegion(h, tail + 1, &fresh);
            fresh.deinit(self.alloc);
            return true;
        }
        return false;
    }

    fn structureOnce(self: *State) !bool {
        const lines = self.lines.items;
        for (lines, 0..) |line, i| {
            const parsed = parseIfGoto(line) orelse continue;
            const label = parsed.label;
            const j = findLabelLine(lines, label, i + 1) orelse continue;
            if (countGotoRefs(self.alloc, lines, label) != 1) continue;
            if (j == i + 1) continue; // empty body: nothing to gain

            // Label definitions inside (i, j) must not be targeted from
            // outside the region.
            if (try self.externalRefInto(i, j)) continue;

            const body_last = lines[j - 1];
            const end_goto = parsePlainGoto(body_last);
            var else_end: ?usize = null;
            if (end_goto) |elabel| {
                if (countGotoRefs(self.alloc, lines, elabel) == 1) {
                    if (findLabelLine(lines, elabel, j + 1)) |k| {
                        if (!try self.externalRefInto(i, k)) else_end = k;
                    }
                }
            }

            // Build the replacement out of fresh strings first; originals
            // are freed only at commit, so an OOM mid-build leaves
            // self.lines untouched.
            var fresh: std.ArrayList([]const u8) = .empty;
            errdefer {
                for (fresh.items) |f| self.alloc.free(f);
                fresh.deinit(self.alloc);
            }
            var out: std.ArrayList([]const u8) = .empty;
            errdefer out.deinit(self.alloc);
            try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "if (!({s})) {{", .{parsed.cond}));
            const body_hi = if (else_end != null) j - 1 else j;
            for (lines[i + 1 .. body_hi]) |bl| {
                try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "    {s}", .{bl}));
            }
            if (else_end) |k| {
                try fresh.append(self.alloc, try self.alloc.dupe(u8, "} else {"));
                for (lines[j + 1 .. k]) |el| {
                    try fresh.append(self.alloc, try std.fmt.allocPrint(self.alloc, "    {s}", .{el}));
                }
                try fresh.append(self.alloc, try self.alloc.dupe(u8, "}"));
            } else {
                try fresh.append(self.alloc, try self.alloc.dupe(u8, "}"));
            }

            const region_hi = if (else_end) |k| k + 1 else j + 1;
            for (lines[0..i]) |l| try out.append(self.alloc, l);
            for (fresh.items) |f| try out.append(self.alloc, f);
            for (lines[region_hi..]) |l| try out.append(self.alloc, l);

            // Commit: free the dropped originals (the if-line, any
            // consumed labels and the trailing goto), swap the list.
            for (lines[i..region_hi]) |l| self.alloc.free(l);
            self.lines.deinit(self.alloc);
            self.lines = out;
            // Ownership of fresh strings moved into self.lines.
            fresh.deinit(self.alloc);
            return true;
        }
        return false;
    }

    /// True when some label defined inside [i, region_hi) is targeted by
    /// a goto from a line outside that region.
    fn externalRefInto(self: *State, i: usize, region_hi: usize) !bool {
        const lines = self.lines.items;
        for (lines[i + 1 .. region_hi]) |line| {
            const lab = labelOfLine(line) orelse continue;
            const needle = try std.fmt.allocPrint(self.alloc, "goto {s};", .{lab});
            defer self.alloc.free(needle);
            for (lines, 0..) |other, oi| {
                if (oi >= i and oi < region_hi) continue;
                if (std.mem.indexOf(u8, other, needle) != null) return true;
            }
        }
        return false;
    }

    fn doPush(self: *State, ins: *const Insn, src_op: []const u8) !void {
        const src = try self.exprOf(src_op, ins, true);
        defer self.alloc.free(src);
        const sz = self.ptrSize();
        if (canonicalReg(trim(src_op))) |c| {
            if (std.mem.eql(u8, c, "rsp")) {
                self.need_tmp = true;
                try self.emit("_tmp = rsp;", .{});
                try self.emit("rsp -= {d};", .{sz});
                try self.emit("*({s}*)rsp = _tmp;", .{self.ptrType()});
                return;
            }
        }
        try self.emit("rsp -= {d};", .{sz});
        try self.emit("*({s}*)rsp = {s};", .{ self.ptrType(), src });
    }

    fn doPop(self: *State, ins: *const Insn, dst_op: []const u8) !void {
        const sz = self.ptrSize();
        if (canonicalReg(trim(dst_op))) |c| {
            if (std.mem.eql(u8, c, "rsp")) {
                self.need_tmp = true;
                try self.emit("_tmp = *({s}*)rsp;", .{self.ptrType()});
                try self.emit("rsp = _tmp;", .{});
                return;
            }
        }
        const dst = try self.exprOf(dst_op, ins, true);
        defer self.alloc.free(dst);
        try self.emit("{s} = *({s}*)rsp;", .{ dst, self.ptrType() });
        try self.emit("rsp += {d};", .{sz});
        self.markWritten(dst_op);
    }

    fn doCall(self: *State, ins: *const Insn, ops: []const []const u8) !void {
        const callee: []u8 = blk: {
            if (ins.target) |t| break :blk try self.nameForTarget(t);
            if (ops.len > 0) {
                if (memAbs(ops[0], ins)) |a| {
                    if (try self.importNameAt(a)) |n| break :blk n;
                }
                const e = try self.exprOf(ops[0], ins, true);
                defer self.alloc.free(e);
                break :blk try std.fmt.allocPrint(self.alloc, "({s})", .{e});
            }
            break :blk try self.alloc.dupe(u8, "call_indirect");
        };
        defer self.alloc.free(callee);
        const args = try self.callArgs();
        defer self.alloc.free(args);
        try self.emit("rax = {s}({s});", .{ callee, args });
        self.rax_written = true;
        self.clearArgWritten();
        self.clearPending();
    }

    fn doJmp(self: *State, ins: *const Insn, ops: []const []const u8, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        if (ins.target) |t| {
            if (idx_map.contains(t)) {
                try self.emit("goto L{x};", .{t});
            } else {
                try self.emit("// jmp 0x{x} (outside this function)", .{t});
            }
            return;
        }
        if (ops.len > 0) {
            const e = try self.exprOf(ops[0], ins, false);
            defer self.alloc.free(e);
            try self.emit("goto *({s});", .{e});
            return;
        }
        try self.emit("// jmp at 0x{x} (target unknown)", .{ins.addr});
    }

    fn doJcc(self: *State, ins: *const Insn, ops: []const []const u8, cc: []const u8, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        if (!knownCc(cc)) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
            return;
        }
        const target: ?u64 = ins.target orelse (if (ops.len > 0) parseAddr(ops[0]) else null);
        const cond = try self.condExpr(cc);
        defer self.alloc.free(cond);
        self.clearPending();
        const t = target orelse {
            try self.emit("// conditional jump at 0x{x} (target unknown)", .{ins.addr});
            return;
        };
        if (idx_map.contains(t)) {
            try self.emit("if ({s}) goto L{x};", .{ cond, t });
        } else {
            try self.emit("// if ({s}) jmp 0x{x} (outside this function)", .{ cond, t });
        }
    }

    fn doSetcc(self: *State, ins: *const Insn, ops: []const []const u8, cc: []const u8) !void {
        if (ops.len != 1 or !knownCc(cc)) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
            return;
        }
        const cond = try self.condExpr(cc);
        defer self.alloc.free(cond);
        const dst = try self.exprOf(ops[0], ins, true);
        defer self.alloc.free(dst);
        try self.emit("{s} = ({s});", .{ dst, cond });
        self.markWritten(ops[0]);
    }

    fn doCmov(self: *State, ins: *const Insn, ops: []const []const u8, cc: []const u8) !void {
        if (ops.len != 2 or !knownCc(cc)) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
            return;
        }
        const cond = try self.condExpr(cc);
        defer self.alloc.free(cond);
        const dst = try self.exprOf(ops[0], ins, true);
        defer self.alloc.free(dst);
        const src = try self.exprOf(ops[1], ins, true);
        defer self.alloc.free(src);
        try self.emit("if ({s}) {s} = {s};", .{ cond, dst, src });
        self.markWritten(ops[0]);
    }

    fn doAssign(self: *State, ins: *const Insn, dst_op: []const u8, src_op: []const u8, address_of: bool) !void {
        if (!isMem(dst_op) and canonicalReg(trim(dst_op)) == null and !isVectorReg(trim(dst_op))) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
            return;
        }
        const dst = try self.exprOf(dst_op, ins, true);
        defer self.alloc.free(dst);
        const src = try self.exprOf(src_op, ins, !address_of);
        defer self.alloc.free(src);
        try self.emit("{s} = {s};", .{ dst, src });
        self.markWritten(dst_op);
    }

    fn doCompound(self: *State, ins: *const Insn, dst_op: []const u8, src_op: []const u8, op: []const u8) !void {
        const dst = try self.exprOf(dst_op, ins, true);
        defer self.alloc.free(dst);
        const src = try self.exprOf(src_op, ins, true);
        defer self.alloc.free(src);
        try self.emit("{s} {s} {s};", .{ dst, op, src });
        const lhs = try self.alloc.dupe(u8, dst);
        self.setPending(.{ .lhs = lhs, .rhs = try self.alloc.dupe(u8, ""), .mode = .zero });
        self.markWritten(dst_op);
    }

    fn doXchg(self: *State, ins: *const Insn, a_op: []const u8, b_op: []const u8) !void {
        self.need_tmp = true;
        const a = try self.exprOf(a_op, ins, true);
        defer self.alloc.free(a);
        const b = try self.exprOf(b_op, ins, true);
        defer self.alloc.free(b);
        try self.emit("_tmp = {s};", .{a});
        try self.emit("{s} = {s};", .{ a, b });
        try self.emit("{s} = _tmp;", .{b});
        self.markWritten(a_op);
        self.markWritten(b_op);
    }

    fn doImul(self: *State, ins: *const Insn, ops: []const []const u8) !void {
        if (ops.len == 2) {
            const dst = try self.exprOf(ops[0], ins, true);
            defer self.alloc.free(dst);
            const src = try self.exprOf(ops[1], ins, true);
            defer self.alloc.free(src);
            try self.emit("{s} *= {s};", .{ dst, src });
            self.markWritten(ops[0]);
            return;
        }
        if (ops.len == 3) {
            const dst = try self.exprOf(ops[0], ins, true);
            defer self.alloc.free(dst);
            const a = try self.exprOf(ops[1], ins, true);
            defer self.alloc.free(a);
            const b = try self.exprOf(ops[2], ins, true);
            defer self.alloc.free(b);
            try self.emit("{s} = ({s}) * ({s});", .{ dst, a, b });
            self.markWritten(ops[0]);
            return;
        }
        if (ops.len == 1) {
            const src = try self.exprOf(ops[0], ins, true);
            defer self.alloc.free(src);
            try self.emit("rax = rax * ({s});", .{src});
            self.rax_written = true;
            return;
        }
        try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
    }

    /// Operand text to a C expression. With `deref`, a memory operand
    /// becomes a load through a cast of its declared size; without, it is
    /// the bare address expression (for `lea` and jump targets).
    fn exprOf(self: *State, op: []const u8, ins: *const Insn, deref: bool) ![]u8 {
        const t = trim(op);
        if (isMem(t)) {
            const mm = try parseMem(self.alloc, t, ins);
            defer self.alloc.free(mm.expr);
            if (!deref) return self.alloc.dupe(u8, mm.expr);
            return std.fmt.allocPrint(self.alloc, "*({s}*)({s})", .{ mm.ctype, mm.expr });
        }
        if (canonicalReg(t)) |c| return self.alloc.dupe(u8, c);
        return rewriteExpr(self.alloc, t, ins);
    }

    fn nameForTarget(self: *State, target: u64) ![]u8 {
        for (self.bin.functions) |f| {
            if (f.addr == target and f.name.len > 0) return sanitizeName(self.alloc, f.name);
        }
        for (self.bin.exports) |e| {
            if (e.va == target and e.name != null and e.name.?.len > 0) {
                return sanitizeName(self.alloc, e.name.?);
            }
        }
        return std.fmt.allocPrint(self.alloc, "sub_{x}", .{target});
    }

    fn importNameAt(self: *State, va: u64) !?[]u8 {
        for (self.bin.imports) |mod| {
            for (mod.symbols) |s| {
                if (s.iat_va == va and s.name != null and s.name.?.len > 0) {
                    const n = try sanitizeName(self.alloc, s.name.?);
                    return n;
                }
            }
        }
        // ELF undefined imports have no IAT VA in the model, but their
        // JUMP_SLOT relocation sits exactly on the GOT slot a call loads.
        for (self.bin.relocs) |r| {
            if (r.addr == va and r.symbol != null and r.symbol.?.len > 0) {
                const n = try sanitizeName(self.alloc, r.symbol.?);
                return n;
            }
        }
        return null;
    }

    // ---- AArch64 subset -----------------------------------------------------
    // Registers keep Capstone names (x0..x30/w0..w30/sp); fp/lr normalize to
    // x29/x30, wzr/xzr writes are dropped. AAPCS argument registers x0..x7
    // are tracked like SysV rdi..r9 on the x86 path.

    fn armRegName(self: *State, s_in: []const u8) ![]u8 {
        const s = trim(s_in);
        if (std.mem.eql(u8, s, "fp")) return self.alloc.dupe(u8, "x29");
        if (std.mem.eql(u8, s, "lr")) return self.alloc.dupe(u8, "x30");
        return self.alloc.dupe(u8, s);
    }

    fn armVal(self: *State, op: []const u8) ![]u8 {
        const t = trim(op);
        if (t.len > 0 and t[0] == '#') return self.alloc.dupe(u8, trim(t[1..]));
        return self.armRegName(t);
    }

    fn armMarkWritten(self: *State, dst_op: []const u8) void {
        const t = trim(dst_op);
        var n: ?usize = null;
        if (std.mem.eql(u8, t, "fp")) n = 29;
        if (std.mem.eql(u8, t, "lr")) n = 30;
        if (n == null and t.len >= 2 and (t[0] == 'x' or t[0] == 'w')) {
            n = std.fmt.parseInt(usize, t[1..], 10) catch null;
        }
        const num = n orelse return;
        if (num == 0) self.x0_written = true;
        if (num < 8) self.aapcs_written[num] = true;
    }

    fn armCallArgs(self: *State) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.alloc);
        for (self.aapcs_written, 0..) |w, i| {
            if (!w) continue;
            if (out.items.len > 0) try out.appendSlice(self.alloc, ", ");
            try out.print(self.alloc, "x{d}", .{i});
        }
        return out.toOwnedSlice(self.alloc);
    }

    fn armCondExpr(self: *State, cc: []const u8) ![]u8 {
        const p = self.pending orelse return self.alloc.dupe(u8, "flags");
        if (p.mode == .zero) {
            if (eqlAny(cc, &.{ "eq", "cs", "hs", "cc", "lo" })) {
                return std.fmt.allocPrint(self.alloc, "(({s}) == 0)", .{p.lhs});
            }
            if (eqlAny(cc, &.{ "ne", "hi", "ls" })) {
                return std.fmt.allocPrint(self.alloc, "(({s}) != 0)", .{p.lhs});
            }
            return self.alloc.dupe(u8, "flags");
        }
        const l = p.lhs;
        const r = p.rhs;
        if (std.mem.eql(u8, cc, "eq")) return std.fmt.allocPrint(self.alloc, "(({s}) == ({s}))", .{ l, r });
        if (std.mem.eql(u8, cc, "ne")) return std.fmt.allocPrint(self.alloc, "(({s}) != ({s}))", .{ l, r });
        if (eqlAny(cc, &.{ "cs", "hs", "hi" })) {
            const op: []const u8 = if (std.mem.eql(u8, cc, "hi")) ">" else ">=";
            return std.fmt.allocPrint(self.alloc, "(({s}) {s} ({s}))", .{ l, op, r });
        }
        if (eqlAny(cc, &.{ "cc", "lo", "ls" })) {
            const op: []const u8 = if (std.mem.eql(u8, cc, "ls")) "<=" else "<";
            return std.fmt.allocPrint(self.alloc, "(({s}) {s} ({s}))", .{ l, op, r });
        }
        if (std.mem.eql(u8, cc, "mi")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s} - {s}) < 0)", .{ l, r });
        if (std.mem.eql(u8, cc, "pl")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s} - {s}) >= 0)", .{ l, r });
        if (std.mem.eql(u8, cc, "ge")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) >= (int64_t)({s}))", .{ l, r });
        if (std.mem.eql(u8, cc, "lt")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) < (int64_t)({s}))", .{ l, r });
        if (std.mem.eql(u8, cc, "gt")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) > (int64_t)({s}))", .{ l, r });
        if (std.mem.eql(u8, cc, "le")) return std.fmt.allocPrint(self.alloc, "((int64_t)({s}) <= (int64_t)({s}))", .{ l, r });
        return self.alloc.dupe(u8, "flags");
    }

    const ArmMem = struct {
        expr: []u8,
        wb_reg: ?[]u8 = null,
        wb_delta: ?[]u8 = null,
        wb_pre: bool = false,
    };

    fn armMemFree(self: *State, m: *ArmMem) void {
        self.alloc.free(m.expr);
        if (m.wb_reg) |r| self.alloc.free(r);
        if (m.wb_delta) |d| self.alloc.free(d);
    }

    fn armParseMem(self: *State, op_in: []const u8) !ArmMem {
        const op = trim(op_in);
        const lb = std.mem.indexOfScalar(u8, op, '[') orelse {
            // literal form: ldr x0, #0xADDR
            return .{ .expr = try self.armVal(op) };
        };
        const rb = std.mem.indexOfScalarPos(u8, op, lb + 1, ']') orelse op.len;
        const inside = op[lb + 1 .. rb];
        const suffix = trim(op[@min(rb + 1, op.len)..]);
        const parts = try splitOperands(self.alloc, inside);
        defer self.alloc.free(parts);
        if (parts.len == 0) return .{ .expr = try self.alloc.dupe(u8, "0") };
        const base = try self.armRegName(parts[0]);
        errdefer self.alloc.free(base);
        var expr = try self.alloc.dupe(u8, base);
        errdefer self.alloc.free(expr);
        var imm_text: ?[]const u8 = null;
        var pi: usize = 1;
        while (pi < parts.len) : (pi += 1) {
            const part = trim(parts[pi]);
            if (part.len > 0 and part[0] == '#') {
                imm_text = trim(part[1..]);
                if (std.mem.eql(u8, suffix, "!")) {
                    // pre-index: base moves first, expr stays the bare base
                } else if (imm_text.?[0] == '-') {
                    const joined = try std.fmt.allocPrint(self.alloc, "{s} - {s}", .{ expr, imm_text.?[1..] });
                    self.alloc.free(expr);
                    expr = joined;
                } else {
                    const joined = try std.fmt.allocPrint(self.alloc, "{s} + {s}", .{ expr, imm_text.? });
                    self.alloc.free(expr);
                    expr = joined;
                }
            } else if (pi + 1 < parts.len and trim(parts[pi + 1]).len > 0 and trim(parts[pi + 1])[0] != '#') {
                const reg = try self.armRegName(part);
                defer self.alloc.free(reg);
                const joined = try std.fmt.allocPrint(self.alloc, "{s} + {s}", .{ expr, reg });
                self.alloc.free(expr);
                expr = joined;
            } else {
                // register offset, possibly followed by a shift part
                const reg = try self.armRegName(part);
                defer self.alloc.free(reg);
                var joined = try std.fmt.allocPrint(self.alloc, "{s} + {s}", .{ expr, reg });
                if (pi + 1 < parts.len) {
                    const sh = trim(parts[pi + 1]);
                    if (std.mem.startsWith(u8, sh, "lsl")) {
                        const n = trim(sh[3..]);
                        const n2 = if (n.len > 0 and n[0] == '#') trim(n[1..]) else n;
                        const j2 = try std.fmt.allocPrint(self.alloc, "({s} << {s})", .{ joined, n2 });
                        self.alloc.free(joined);
                        joined = j2;
                        pi += 1;
                    } else if (std.mem.startsWith(u8, sh, "uxtw") or std.mem.startsWith(u8, sh, "sxtw") or std.mem.startsWith(u8, sh, "uxtx") or std.mem.startsWith(u8, sh, "sxtx")) {
                        // extension shift: approximate with the plain register
                        pi += 1;
                    }
                }
                self.alloc.free(expr);
                expr = joined;
            }
        }
        var m = ArmMem{ .expr = expr };
        if (std.mem.eql(u8, suffix, "!") and imm_text != null) {
            m.wb_reg = base;
            m.wb_delta = try self.alloc.dupe(u8, imm_text.?);
            m.wb_pre = true;
        } else if (std.mem.startsWith(u8, suffix, ",")) {
            const d = trim(suffix[1..]);
            if (d.len > 0 and d[0] == '#') {
                m.wb_reg = base;
                m.wb_delta = try self.alloc.dupe(u8, trim(d[1..]));
            }
        }
        if (m.wb_reg == null or (m.wb_reg != null and !std.mem.eql(u8, m.wb_reg.?, base))) {
            if (m.wb_reg == null) m.wb_reg = base else {
                self.alloc.free(base);
            }
        }
        return m;
    }

    fn armEmitWbPre(self: *State, m: *const ArmMem) !void {
        if (m.wb_pre and m.wb_reg != null and m.wb_delta != null) {
            try self.emit("{s} += {s};", .{ m.wb_reg.?, m.wb_delta.? });
        }
    }
    fn armEmitWbPost(self: *State, m: *const ArmMem) !void {
        if (!m.wb_pre and m.wb_reg != null and m.wb_delta != null) {
            try self.emit("{s} += {s};", .{ m.wb_reg.?, m.wb_delta.? });
        }
    }

    fn armRegWidth(reg: []const u8) u8 {
        const t = trim(reg);
        if (t.len > 0 and t[0] == 'w') return 4;
        return 8;
    }

    fn armLoadType(m: []const u8, reg: []const u8) []const u8 {
        if (std.mem.containsAtLeast(u8, m, 1, "sb")) return "int8_t";
        if (std.mem.containsAtLeast(u8, m, 1, "sh")) return "int16_t";
        if (std.mem.containsAtLeast(u8, m, 1, "sw")) return "int32_t";
        if (std.mem.endsWith(u8, m, "b")) return "uint8_t";
        if (std.mem.endsWith(u8, m, "h")) return "uint16_t";
        return if (armRegWidth(reg) == 4) "uint32_t" else "uint64_t";
    }

    fn armGoto(self: *State, ins: *const Insn, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        if (ins.target) |t| {
            if (idx_map.contains(t)) try self.emit("goto L{x};", .{t}) else
                try self.emit("// branch to 0x{x} (outside this function)", .{t});
        } else {
            try self.emit("// branch at 0x{x} (target unknown)", .{ins.addr});
        }
    }

    fn armShiftWrap(self: *State, val: []u8, ops: []const []const u8, at: usize) ![]u8 {
        if (at >= ops.len) return val;
        const sh = trim(ops[at]);
        const kind: ?[]const u8 = blk: {
            if (std.mem.startsWith(u8, sh, "lsl")) break :blk "<<";
            if (std.mem.startsWith(u8, sh, "lsr")) break :blk ">>";
            if (std.mem.startsWith(u8, sh, "asr")) break :blk ">>";
            break :blk null;
        };
        const k = kind orelse return val;
        var rest = trim(sh[3..]);
        if (rest.len > 0 and rest[0] == '#') rest = trim(rest[1..]);
        const out = try std.fmt.allocPrint(self.alloc, "({s} {s} {s})", .{ val, k, rest });
        self.alloc.free(val);
        return out;
    }

    fn translateArm(self: *State, ins: *const Insn, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        const ops = try splitOperands(self.alloc, ins.operands);
        defer self.alloc.free(ops);
        const m = trim(ins.mnemonic);

        if (eqlAny(m, &.{ "nop", "hint", "paciasp", "autiasp", "bti", "bti_c", "bti_j", "bti_jc", "yield", "wfe", "wfi", "sev", "sevl", "dmb", "dsb", "isb" })) return;

        if (std.mem.eql(u8, m, "ret")) {
            if (self.x0_written) {
                try self.emit("return x0;", .{});
                self.has_value_return = true;
            } else try self.emit("return;", .{});
            return;
        }
        if (std.mem.eql(u8, m, "br") and ops.len > 0) {
            const r = try self.armRegName(ops[0]);
            defer self.alloc.free(r);
            try self.emit("goto *({s});", .{r});
            return;
        }
        if (std.mem.eql(u8, m, "blr") and ops.len > 0) {
            const r = try self.armRegName(ops[0]);
            defer self.alloc.free(r);
            const args = try self.armCallArgs();
            defer self.alloc.free(args);
            try self.emit("x0 = ({s})({s});", .{ r, args });
            self.x0_written = true;
            self.aapcs_written = @splat(false);
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "bl")) {
            const callee = blk: {
                if (ins.target) |t| break :blk try self.nameForTarget(t);
                break :blk try self.alloc.dupe(u8, "call_indirect");
            };
            defer self.alloc.free(callee);
            const args = try self.armCallArgs();
            defer self.alloc.free(args);
            try self.emit("x0 = {s}({s});", .{ callee, args });
            self.x0_written = true;
            self.aapcs_written = @splat(false);
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "b")) {
            try self.armGoto(ins, idx_map);
            return;
        }
        if (std.mem.startsWith(u8, m, "b.")) {
            const cond = try self.armCondExpr(m[2..]);
            defer self.alloc.free(cond);
            self.clearPending();
            if (ins.target) |t| {
                if (idx_map.contains(t)) try self.emit("if ({s}) goto L{x};", .{ cond, t }) else
                    try self.emit("// if ({s}) branch 0x{x} (outside this function)", .{ cond, t });
            } else try self.emit("// conditional branch at 0x{x} (target unknown)", .{ins.addr});
            return;
        }
        if (std.mem.eql(u8, m, "cbz") or std.mem.eql(u8, m, "cbnz")) {
            if (ops.len >= 1) {
                const r = try self.armRegName(ops[0]);
                defer self.alloc.free(r);
                const is_zero = std.mem.eql(u8, m, "cbz");
                if (ins.target) |t| {
                    if (idx_map.contains(t)) {
                        if (is_zero) try self.emit("if (({s}) == 0) goto L{x};", .{ r, t }) else
                            try self.emit("if (({s}) != 0) goto L{x};", .{ r, t });
                    }
                }
            }
            return;
        }
        if (std.mem.eql(u8, m, "tbz") or std.mem.eql(u8, m, "tbnz")) {
            if (ops.len >= 2) {
                const r = try self.armRegName(ops[0]);
                defer self.alloc.free(r);
                const bit = try self.armVal(ops[1]);
                defer self.alloc.free(bit);
                if (ins.target) |t| {
                    if (idx_map.contains(t)) {
                        if (std.mem.eql(u8, m, "tbz")) try self.emit("if ((({s} >> {s}) & 1) == 0) goto L{x};", .{ r, bit, t }) else
                            try self.emit("if ((({s} >> {s}) & 1) != 0) goto L{x};", .{ r, bit, t });
                    }
                }
            }
            return;
        }
        if (std.mem.eql(u8, m, "svc")) {
            const args = try self.armCallArgs();
            defer self.alloc.free(args);
            try self.emit("x0 = syscall({s});", .{args});
            self.x0_written = true;
            self.aapcs_written = @splat(false);
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "stp") or std.mem.eql(u8, m, "ldp")) {
            if (ops.len < 3) return;
            var mem = try self.armParseMem(ops[2]);
            defer self.armMemFree(&mem);
            try self.armEmitWbPre(&mem);
            const sz = armRegWidth(ops[0]);
            const ty: []const u8 = if (sz == 4) "uint32_t" else "uint64_t";
            if (std.mem.eql(u8, m, "stp")) {
                const a = try self.armRegName(ops[0]);
                defer self.alloc.free(a);
                const b = try self.armRegName(ops[1]);
                defer self.alloc.free(b);
                try self.emit("*({s}*)({s}) = {s};", .{ ty, mem.expr, a });
                try self.emit("*({s}*)(({s}) + {d}) = {s};", .{ ty, mem.expr, sz, b });
            } else {
                const a = try self.armRegName(ops[0]);
                defer self.alloc.free(a);
                const b = try self.armRegName(ops[1]);
                defer self.alloc.free(b);
                if (!std.mem.eql(u8, a, "wzr") and !std.mem.eql(u8, a, "xzr")) try self.emit("{s} = *({s}*)({s});", .{ a, ty, mem.expr });
                if (!std.mem.eql(u8, b, "wzr") and !std.mem.eql(u8, b, "xzr")) try self.emit("{s} = *({s}*)(({s}) + {d});", .{ b, ty, mem.expr, sz });
                self.armMarkWritten(ops[0]);
                self.armMarkWritten(ops[1]);
            }
            try self.armEmitWbPost(&mem);
            return;
        }
        const is_store = eqlAny(m, &.{ "str", "stur", "strb", "sturb", "strh", "sturh", "stxr", "stlxr" });
        const is_load = eqlAny(m, &.{ "ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsb", "ldursb", "ldrsh", "ldursh", "ldrsw", "ldursw", "ldxr", "ldaxr", "ldar", "ldrsw" });
        if ((is_store or is_load) and ops.len >= 2) {
            var mem = try self.armParseMem(ops[1]);
            defer self.armMemFree(&mem);
            try self.armEmitWbPre(&mem);
            if (is_store) {
                const v = try self.armRegName(ops[0]);
                defer self.alloc.free(v);
                const ty = armLoadType(m, ops[0]);
                try self.emit("*({s}*)({s}) = {s};", .{ ty, mem.expr, v });
            } else {
                const d = try self.armRegName(ops[0]);
                defer self.alloc.free(d);
                const ty = armLoadType(m, ops[0]);
                if (!std.mem.eql(u8, d, "wzr") and !std.mem.eql(u8, d, "xzr")) {
                    try self.emit("{s} = *({s}*)({s});", .{ d, ty, mem.expr });
                }
                self.armMarkWritten(ops[0]);
            }
            try self.armEmitWbPost(&mem);
            return;
        }
        if (std.mem.eql(u8, m, "cmp") or std.mem.eql(u8, m, "cmn") or std.mem.eql(u8, m, "tst")) {
            if (ops.len >= 2) {
                const l = try self.armVal(ops[0]);
                const r0 = try self.armVal(ops[1]);
                const r = if (std.mem.eql(u8, m, "cmn")) try std.fmt.allocPrint(self.alloc, "-( {s} )", .{r0}) else r0;
                if (std.mem.eql(u8, m, "cmn")) self.alloc.free(r0);
                self.setPending(.{ .lhs = l, .rhs = r, .mode = if (std.mem.eql(u8, m, "tst")) .test_and else .cmp });
            }
            return;
        }
        if (eqlAny(m, &.{ "add", "adds", "sub", "subs" }) and ops.len >= 3) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const src = try self.armVal(ops[1]);
            defer self.alloc.free(src);
            var arg = try self.armVal(ops[2]);
            arg = try self.armShiftWrap(arg, ops, 3);
            defer self.alloc.free(arg);
            const opstr: []const u8 = if (std.mem.startsWith(u8, m, "sub")) "-" else "+";
            if (!std.mem.eql(u8, dst, "wzr") and !std.mem.eql(u8, dst, "xzr")) {
                try self.emit("{s} = {s} {s} {s};", .{ dst, src, opstr, arg });
            }
            self.armMarkWritten(ops[0]);
            return;
        }
        if (eqlAny(m, &.{ "mov", "movz" }) and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            var v = try self.armVal(ops[1]);
            v = try self.armShiftWrap(v, ops, 2);
            defer self.alloc.free(v);
            if (!std.mem.eql(u8, dst, "wzr") and !std.mem.eql(u8, dst, "xzr")) try self.emit("{s} = {s};", .{ dst, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "movn") and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = ~{s};", .{ dst, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "movk") and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            var shift: usize = 0;
            if (ops.len >= 3) {
                const shs = try self.armVal(ops[2]);
                defer self.alloc.free(shs);
                if (std.mem.startsWith(u8, trim(ops[2]), "lsl")) {
                    const bare = std.mem.trim(u8, trim(ops[2])[3..], " #");
                    shift = std.fmt.parseInt(usize, bare, 0) catch 0;
                }
            }
            const mask: u64 = @as(u64, 0xffff) << @intCast(shift);
            try self.emit("{s} = ({s} & ~0x{x}) | (({s}) << {d});", .{ dst, dst, mask, v, shift });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((eqlAny(m, &.{ "and", "ands", "orr", "eor", "bic", "orn" })) and ops.len >= 3) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            var b = try self.armVal(ops[2]);
            b = try self.armShiftWrap(b, ops, 3);
            defer self.alloc.free(b);
            const opstr: []const u8 = if (std.mem.startsWith(u8, m, "and") or std.mem.eql(u8, m, "bic")) "&" else if (std.mem.eql(u8, m, "orr") or std.mem.eql(u8, m, "orn")) "|" else "^";
            if (std.mem.eql(u8, m, "bic")) {
                try self.emit("{s} = {s} & ~({s});", .{ dst, a, b });
            } else if (std.mem.eql(u8, m, "orn")) {
                try self.emit("{s} = {s} | ~({s});", .{ dst, a, b });
            } else {
                try self.emit("{s} = {s} {s} {s};", .{ dst, a, opstr, b });
            }
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "mvn") and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = ~{s};", .{ dst, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((std.mem.eql(u8, m, "neg") or std.mem.eql(u8, m, "negs")) and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = -({s});", .{ dst, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "mul") and ops.len >= 3) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const b = try self.armVal(ops[2]);
            defer self.alloc.free(b);
            try self.emit("{s} = {s} * {s};", .{ dst, a, b });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((std.mem.eql(u8, m, "madd") or std.mem.eql(u8, m, "msub")) and ops.len >= 4) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const b = try self.armVal(ops[2]);
            defer self.alloc.free(b);
            const acc = try self.armVal(ops[3]);
            defer self.alloc.free(acc);
            if (std.mem.eql(u8, m, "madd")) try self.emit("{s} = {s} * {s} + {s};", .{ dst, a, b, acc }) else
                try self.emit("{s} = {s} - {s} * {s};", .{ dst, acc, a, b });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((std.mem.eql(u8, m, "udiv") or std.mem.eql(u8, m, "sdiv")) and ops.len >= 3) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const b = try self.armVal(ops[2]);
            defer self.alloc.free(b);
            if (std.mem.eql(u8, m, "udiv")) try self.emit("{s} = {s} / {s};", .{ dst, a, b }) else
                try self.emit("{s} = (int64_t){s} / (int64_t){s};", .{ dst, a, b });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (eqlAny(m, &.{ "sxtb", "sxth", "sxtw", "uxtb", "uxth" }) and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            const ty: []const u8 = if (std.mem.containsAtLeast(u8, m, 1, "b")) "int8_t" else if (std.mem.containsAtLeast(u8, m, 1, "h")) "int16_t" else "int32_t";
            try self.emit("{s} = ({s})({s});", .{ dst, ty, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "csel") and ops.len >= 4) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const b = try self.armVal(ops[2]);
            defer self.alloc.free(b);
            const cond = try self.armCondExpr(trim(ops[3]));
            defer self.alloc.free(cond);
            self.clearPending();
            if (!std.mem.eql(u8, cond, "flags")) try self.emit("{s} = ({s}) ? {s} : {s};", .{ dst, cond, a, b });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "cset") and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const cond = try self.armCondExpr(trim(ops[1]));
            defer self.alloc.free(cond);
            self.clearPending();
            if (!std.mem.eql(u8, cond, "flags")) try self.emit("{s} = ({s}) ? 1 : 0;", .{ dst, cond });
            self.armMarkWritten(ops[0]);
            return;
        }
        if (eqlAny(m, &.{ "cinc", "cneg", "cinv" }) and ops.len >= 3) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const cond = try self.armCondExpr(trim(ops[2]));
            defer self.alloc.free(cond);
            self.clearPending();
            if (!std.mem.eql(u8, cond, "flags")) {
                if (std.mem.eql(u8, m, "cinc")) try self.emit("{s} = ({s}) ? {s} + 1 : {s};", .{ dst, cond, a, a }) else if (std.mem.eql(u8, m, "cneg")) try self.emit("{s} = ({s}) ? -({s}) : {s};", .{ dst, cond, a, a }) else
                    try self.emit("{s} = ({s}) ? ~({s}) : {s};", .{ dst, cond, a, a });
            }
            self.armMarkWritten(ops[0]);
            return;
        }
        if (std.mem.eql(u8, m, "extr") and ops.len >= 4) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.armVal(ops[1]);
            defer self.alloc.free(a);
            const b = try self.armVal(ops[2]);
            defer self.alloc.free(b);
            const n = try self.armVal(ops[3]);
            defer self.alloc.free(n);
            const width: u64 = if (trim(ops[0])[0] == 'w') 32 else 64;
            try self.emit("{s} = (({s} >> {s}) | ({s} << ({d} - {s})));", .{ dst, a, n, b, width, n });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((std.mem.eql(u8, m, "adr") or std.mem.eql(u8, m, "adrp")) and ops.len >= 2) {
            const dst = try self.armRegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.armVal(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = {s};", .{ dst, v });
            self.armMarkWritten(ops[0]);
            return;
        }
        if ((std.mem.startsWith(u8, m, "fcvt") or std.mem.startsWith(u8, m, "fmul") or std.mem.startsWith(u8, m, "fadd") or std.mem.startsWith(u8, m, "fdiv") or std.mem.startsWith(u8, m, "fcmp")) and ops.len > 0) {
            try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, m, ins.operands });
            return;
        }
        try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, m, ins.operands });
    }


    // ---- ARM32 (A32) subset --------------------------------------------------
    // Condition suffixes are stripped from the mnemonic (eq/ne/cs/...) and
    // re-emitted as `if (cond)` around branches and simple assignments.
    // Registers keep Capstone names (r0..r12/sp/lr/pc); fp normalizes to r11.

    fn arm32Split(m_in: []const u8) struct { base: []const u8, cond: ?[]const u8 } {
        const m = trim(m_in);
        const conds = [_][]const u8{ "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le" };
        for (conds) |c| {
            if (m.len > c.len + 1 and std.mem.endsWith(u8, m, c)) {
                const base = m[0 .. m.len - c.len];
                if (base.len >= 2) return .{ .base = base, .cond = c };
            }
        }
        return .{ .base = m, .cond = null };
    }

    fn arm32Base(m_in: []const u8) []const u8 {
        var b = arm32Split(m_in).base;
        const dp = [_][]const u8{ "add", "sub", "adc", "sbc", "rsb", "and", "orr", "eor", "mov", "mvn", "bic", "mul", "mla", "cmp" };
        if (b.len > 2 and b[b.len - 1] == 's') {
            const stem = b[0 .. b.len - 1];
            for (dp) |d| {
                if (std.mem.eql(u8, stem, d)) {
                    b = stem;
                    break;
                }
            }
        }
        return b;
    }

    fn arm32RegName(self: *State, s_in: []const u8) ![]u8 {
        const s = trim(s_in);
        if (std.mem.eql(u8, s, "fp")) return self.alloc.dupe(u8, "r11");
        return self.alloc.dupe(u8, s);
    }

    fn arm32Val(self: *State, op: []const u8) ![]u8 {
        const t = trim(op);
        if (t.len > 0 and t[0] == '#') return self.alloc.dupe(u8, trim(t[1..]));
        return self.arm32RegName(t);
    }

    fn arm32MarkWritten(self: *State, dst_op: []const u8) void {
        const t = trim(dst_op);
        var name = t;
        if (std.mem.eql(u8, name, "fp")) name = "r11";
        if (name.len >= 2 and name[0] == 'r') {
            const n = std.fmt.parseInt(usize, name[1..], 10) catch return;
            if (n == 0) self.x0_written = true;
            if (n < 4) self.aapcs_written[n] = true;
        }
    }

    fn arm32CallArgs(self: *State) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.alloc);
        for (self.aapcs_written[0..4], 0..) |w, i| {
            if (!w) continue;
            if (out.items.len > 0) try out.appendSlice(self.alloc, ", ");
            try out.print(self.alloc, "r{d}", .{i});
        }
        return out.toOwnedSlice(self.alloc);
    }

    fn arm32WrapLast(self: *State, cond: ?[]const u8) !void {
        if (cond == null) return;
        const c = try self.armCondExpr(cond.?);
        defer self.alloc.free(c);
        if (std.mem.eql(u8, c, "flags")) return;
        self.clearPending();
        const last = self.lines.items[self.lines.items.len - 1];
        const wrapped = try std.fmt.allocPrint(self.alloc, "if ({s}) {s}", .{ c, last });
        self.alloc.free(last);
        self.lines.items[self.lines.items.len - 1] = wrapped;
    }

    fn arm32ParseMem(self: *State, op_in: []const u8) !ArmMem {
        const op = trim(op_in);
        const lb = std.mem.indexOfScalar(u8, op, '[') orelse return .{ .expr = try self.arm32Val(op) };
        const rb = std.mem.indexOfScalarPos(u8, op, lb + 1, ']') orelse op.len;
        const inside = op[lb + 1 .. rb];
        const suffix = trim(op[@min(rb + 1, op.len)..]);
        const parts = try splitOperands(self.alloc, inside);
        defer self.alloc.free(parts);
        if (parts.len == 0) return .{ .expr = try self.alloc.dupe(u8, "0") };
        const base = try self.arm32RegName(parts[0]);
        errdefer self.alloc.free(base);
        var expr = try self.alloc.dupe(u8, base);
        errdefer self.alloc.free(expr);
        var imm_text: ?[]const u8 = null;
        var pi: usize = 1;
        while (pi < parts.len) : (pi += 1) {
            const part = trim(parts[pi]);
            if (part.len > 0 and part[0] == '#') {
                imm_text = trim(part[1..]);
                if (std.mem.eql(u8, suffix, "!")) {
                    // pre-index: base moves first
                } else if (imm_text.?[0] == '-') {
                    const joined = try std.fmt.allocPrint(self.alloc, "{s} - {s}", .{ expr, imm_text.?[1..] });
                    self.alloc.free(expr);
                    expr = joined;
                } else {
                    const joined = try std.fmt.allocPrint(self.alloc, "{s} + {s}", .{ expr, imm_text.? });
                    self.alloc.free(expr);
                    expr = joined;
                }
            } else {
                const reg = try self.arm32RegName(part);
                defer self.alloc.free(reg);
                var joined = try std.fmt.allocPrint(self.alloc, "{s} + {s}", .{ expr, reg });
                if (pi + 1 < parts.len) {
                    const sh = trim(parts[pi + 1]);
                    if (std.mem.startsWith(u8, sh, "lsl")) {
                        const n2 = trim(sh[3..]);
                        const nn = if (n2.len > 0 and n2[0] == '#') trim(n2[1..]) else n2;
                        const j2 = try std.fmt.allocPrint(self.alloc, "({s} << {s})", .{ joined, nn });
                        self.alloc.free(joined);
                        joined = j2;
                        pi += 1;
                    } else if (std.mem.startsWith(u8, sh, "lsl") == false and sh.len > 0 and (sh[0] == 'l' or sh[0] == 'r' or sh[0] == 'a')) {
                        pi += 1;
                    }
                }
                self.alloc.free(expr);
                expr = joined;
            }
        }
        var m = ArmMem{ .expr = expr };
        if (std.mem.eql(u8, suffix, "!") and imm_text != null) {
            m.wb_reg = base;
            m.wb_delta = try self.alloc.dupe(u8, imm_text.?);
            m.wb_pre = true;
        } else if (std.mem.startsWith(u8, suffix, ",")) {
            const d = trim(suffix[1..]);
            if (d.len > 0 and d[0] == '#') {
                m.wb_reg = base;
                m.wb_delta = try self.alloc.dupe(u8, trim(d[1..]));
            }
        }
        if (m.wb_reg == null) {
            m.wb_reg = base;
        } else if (!std.mem.eql(u8, m.wb_reg.?, base)) {
            self.alloc.free(base);
        }
        return m;
    }

    fn arm32RegList(self: *State, operands: []const u8) ![][]const u8 {
        const lb = std.mem.indexOfScalar(u8, operands, '{') orelse return self.alloc.alloc([]const u8, 0);
        const rb = std.mem.indexOfScalarPos(u8, operands, lb + 1, '}') orelse operands.len;
        const inside = operands[lb + 1 .. rb];
        var out: std.ArrayList([]const u8) = .empty;
        errdefer out.deinit(self.alloc);
        var it = std.mem.tokenizeScalar(u8, inside, ',');
        while (it.next()) |tok| {
            const t = std.mem.trim(u8, tok, " \t");
            if (t.len == 0) continue;
            // ranges like r4-r6 expand
            if (std.mem.indexOfScalar(u8, t, '-')) |dash| {
                const a = try self.arm32RegName(std.mem.trim(u8, t[0..dash], " "));
                defer self.alloc.free(a);
                const b = try self.arm32RegName(std.mem.trim(u8, t[dash + 1 ..], " "));
                defer self.alloc.free(b);
                const na = std.fmt.parseInt(usize, a[1..], 10) catch 0;
                const nb = std.fmt.parseInt(usize, b[1..], 10) catch na;
                var k = na;
                while (k <= nb) : (k += 1) {
                    try out.append(self.alloc, try std.fmt.allocPrint(self.alloc, "r{d}", .{k}));
                }
            } else {
                try out.append(self.alloc, try self.arm32RegName(t));
            }
        }
        return out.toOwnedSlice(self.alloc);
    }

    fn translateArm32(self: *State, ins: *const Insn, idx_map: *const std.AutoHashMap(u64, usize)) !void {
        const ops = try splitOperands(self.alloc, ins.operands);
        defer self.alloc.free(ops);
        const split = arm32Split(ins.mnemonic);
        const m = arm32Base(ins.mnemonic);
        const cond = split.cond;

        if (std.mem.eql(u8, m, "nop")) return;

        if (std.mem.eql(u8, m, "push") or std.mem.eql(u8, m, "stmdb")) {
            const regs = try self.arm32RegList(ins.operands);
            defer {
                for (regs) |r| self.alloc.free(r);
                self.alloc.free(regs);
            }
            if (regs.len == 0) return;
            try self.emit("sp -= {d};", .{regs.len * 4});
            for (regs, 0..) |r, i| {
                try self.emit("*({s}*)((sp + {d})) = {s};", .{ self.ptrType(), i * 4, r });
            }
            try self.arm32WrapLast(cond);
            return;
        }
        if (std.mem.eql(u8, m, "pop") or std.mem.eql(u8, m, "ldmia") or std.mem.eql(u8, m, "ldm")) {
            const regs = try self.arm32RegList(ins.operands);
            defer {
                for (regs) |r| self.alloc.free(r);
                self.alloc.free(regs);
            }
            if (regs.len == 0) return;
            var has_pc = false;
            for (regs, 0..) |r, i| {
                if (std.mem.eql(u8, r, "pc")) {
                    has_pc = true;
                    continue;
                }
                try self.emit("{s} = *({s}*)((sp + {d}));", .{ r, self.ptrType(), i * 4 });
                self.arm32MarkWritten(r);
            }
            try self.emit("sp += {d};", .{regs.len * 4});
            if (has_pc) {
                if (self.x0_written) {
                    try self.emit("return r0;", .{});
                    self.has_value_return = true;
                } else try self.emit("return;", .{});
            }
            return;
        }
        if (std.mem.eql(u8, m, "bx")) {
            if (ops.len > 0 and std.mem.eql(u8, trim(ops[0]), "lr")) {
                if (self.x0_written) {
                    try self.emit("return r0;", .{});
                    self.has_value_return = true;
                } else try self.emit("return;", .{});
                return;
            }
            if (ins.target) |t| {
                if (idx_map.contains(t)) try self.emit("goto L{x};", .{t}) else
                    try self.emit("// branch to 0x{x} (outside this function)", .{t});
            } else if (ops.len > 0) {
                const r = try self.arm32RegName(ops[0]);
                defer self.alloc.free(r);
                try self.emit("goto *({s});", .{r});
            }
            return;
        }
        if (std.mem.eql(u8, m, "bl") or std.mem.eql(u8, m, "blx")) {
            const callee = blk: {
                if (ins.target) |t| break :blk try self.nameForTarget(t);
                break :blk try self.alloc.dupe(u8, "call_indirect");
            };
            defer self.alloc.free(callee);
            const args = try self.arm32CallArgs();
            defer self.alloc.free(args);
            try self.emit("r0 = {s}({s});", .{ callee, args });
            self.x0_written = true;
            self.aapcs_written = @splat(false);
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "b")) {
            if (cond) |c| {
                const cexpr = try self.armCondExpr(c);
                defer self.alloc.free(cexpr);
                self.clearPending();
                if (ins.target) |t| {
                    if (idx_map.contains(t)) try self.emit("if ({s}) goto L{x};", .{ cexpr, t }) else
                        try self.emit("// if ({s}) branch 0x{x} (outside this function)", .{ cexpr, t });
                }
            } else if (ins.target) |t| {
                if (idx_map.contains(t)) try self.emit("goto L{x};", .{t}) else
                    try self.emit("// branch to 0x{x} (outside this function)", .{t});
            }
            return;
        }
        if (std.mem.eql(u8, m, "svc")) {
            const args = try self.arm32CallArgs();
            defer self.alloc.free(args);
            try self.emit("r0 = syscall({s});", .{args});
            self.x0_written = true;
            self.aapcs_written = @splat(false);
            self.clearPending();
            return;
        }
        if (std.mem.eql(u8, m, "mov") and ops.len >= 2 and std.mem.eql(u8, trim(ops[0]), "pc")) {
            if (std.mem.eql(u8, trim(ops[1]), "lr")) {
                if (self.x0_written) {
                    try self.emit("return r0;", .{});
                    self.has_value_return = true;
                } else try self.emit("return;", .{});
                return;
            }
        }
        const is_store = eqlAny(m, &.{ "str", "strb", "strh", "strd" });
        const is_load = eqlAny(m, &.{ "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd" });
        if ((is_store or is_load) and ops.len >= 2) {
            var mem = try self.arm32ParseMem(ops[1]);
            defer self.armMemFree(&mem);
            try self.armEmitWbPre(&mem);
            const ty: []const u8 = blk: {
                if (std.mem.containsAtLeast(u8, m, 1, "sb")) break :blk "int8_t";
                if (std.mem.containsAtLeast(u8, m, 1, "sh")) break :blk "int16_t";
                if (std.mem.endsWith(u8, m, "b")) break :blk "uint8_t";
                if (std.mem.endsWith(u8, m, "h")) break :blk "uint16_t";
                break :blk self.ptrType();
            };
            if (is_store) {
                const v = try self.arm32RegName(ops[0]);
                defer self.alloc.free(v);
                try self.emit("*({s}*)({s}) = {s};", .{ ty, mem.expr, v });
            } else {
                const dreg = try self.arm32RegName(ops[0]);
                defer self.alloc.free(dreg);
                try self.emit("{s} = *({s}*)({s});", .{ dreg, ty, mem.expr });
                self.arm32MarkWritten(ops[0]);
            }
            try self.armEmitWbPost(&mem);
            try self.arm32WrapLast(cond);
            return;
        }
        if (eqlAny(m, &.{ "cmp", "cmn", "tst", "teq" }) and ops.len >= 2) {
            const l = try self.arm32Val(ops[0]);
            const r0 = try self.arm32Val(ops[1]);
            const r = if (std.mem.eql(u8, m, "cmn")) try std.fmt.allocPrint(self.alloc, "-( {s} )", .{r0}) else r0;
            if (std.mem.eql(u8, m, "cmn")) self.alloc.free(r0);
            self.setPending(.{ .lhs = l, .rhs = r, .mode = if (std.mem.eql(u8, m, "tst") or std.mem.eql(u8, m, "teq")) .test_and else .cmp });
            return;
        }
        if ((std.mem.eql(u8, m, "mov") or std.mem.eql(u8, m, "movw")) and ops.len >= 2) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            var v = try self.arm32Val(ops[1]);
            v = try self.armShiftWrap(v, ops, 2);
            defer self.alloc.free(v);
            try self.emit("{s} = {s};", .{ dst, v });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if (std.mem.eql(u8, m, "movt") and ops.len >= 2) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.arm32Val(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = ({s} & ~0xffff) | (({s}) << 16);", .{ dst, dst, v });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if (std.mem.eql(u8, m, "mvn") and ops.len >= 2) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            const v = try self.arm32Val(ops[1]);
            defer self.alloc.free(v);
            try self.emit("{s} = ~{s};", .{ dst, v });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if (eqlAny(m, &.{ "add", "sub", "adc", "sbc", "rsb", "and", "orr", "eor", "bic" }) and ops.len >= 2) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            var src: []u8 = undefined;
            var arg: []u8 = undefined;
            var arg_at: usize = 2;
            if (ops.len >= 3) {
                src = try self.arm32Val(ops[1]);
                arg = try self.arm32Val(ops[2]);
            } else {
                src = try self.alloc.dupe(u8, dst);
                arg = try self.arm32Val(ops[1]);
                arg_at = 2;
            }
            defer self.alloc.free(src);
            arg = try self.armShiftWrap(arg, ops, arg_at);
            defer self.alloc.free(arg);
            const rsb = std.mem.eql(u8, m, "rsb");
            const lhs: []const u8 = if (rsb) arg else src;
            const rhs: []const u8 = if (rsb) src else arg;
            const opstr: []const u8 = if (std.mem.startsWith(u8, m, "add") or std.mem.eql(u8, m, "adc")) "+" else if (std.mem.startsWith(u8, m, "sub") or std.mem.eql(u8, m, "sbc") or rsb) "-" else if (std.mem.startsWith(u8, m, "and") or std.mem.eql(u8, m, "bic")) "&" else if (std.mem.startsWith(u8, m, "orr")) "|" else "^";
            if (std.mem.eql(u8, m, "bic")) {
                try self.emit("{s} = {s} & ~({s});", .{ dst, lhs, rhs });
            } else {
                try self.emit("{s} = {s} {s} {s};", .{ dst, lhs, opstr, rhs });
            }
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if (std.mem.eql(u8, m, "mul") and ops.len >= 3) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.arm32Val(ops[1]);
            defer self.alloc.free(a);
            const b = try self.arm32Val(ops[2]);
            defer self.alloc.free(b);
            try self.emit("{s} = {s} * {s};", .{ dst, a, b });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if (std.mem.eql(u8, m, "mla") and ops.len >= 4) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.arm32Val(ops[1]);
            defer self.alloc.free(a);
            const b = try self.arm32Val(ops[2]);
            defer self.alloc.free(b);
            const acc = try self.arm32Val(ops[3]);
            defer self.alloc.free(acc);
            try self.emit("{s} = {s} * {s} + {s};", .{ dst, a, b, acc });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        if ((std.mem.eql(u8, m, "sdiv") or std.mem.eql(u8, m, "udiv")) and ops.len >= 3) {
            const dst = try self.arm32RegName(ops[0]);
            defer self.alloc.free(dst);
            const a = try self.arm32Val(ops[1]);
            defer self.alloc.free(a);
            const b = try self.arm32Val(ops[2]);
            defer self.alloc.free(b);
            if (std.mem.eql(u8, m, "udiv")) try self.emit("{s} = {s} / {s};", .{ dst, a, b }) else
                try self.emit("{s} = (int32_t){s} / (int32_t){s};", .{ dst, a, b });
            self.arm32MarkWritten(ops[0]);
            try self.arm32WrapLast(cond);
            return;
        }
        try self.emit("// 0x{x}: {s} {s}", .{ ins.addr, ins.mnemonic, ins.operands });
    }

};

fn arm32BaseFree(m_in: []const u8) []const u8 {
    const m = trim(m_in);
    const conds = [_][]const u8{ "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le" };
    var b: []const u8 = m;
    for (conds) |c| {
        if (m.len > c.len + 1 and std.mem.endsWith(u8, m, c)) {
            b = m[0 .. m.len - c.len];
            break;
        }
    }
    const dp = [_][]const u8{ "add", "sub", "adc", "sbc", "rsb", "and", "orr", "eor", "mov", "mvn", "bic", "mul", "mla", "cmp" };
    if (b.len > 2 and b[b.len - 1] == 's') {
        const stem = b[0 .. b.len - 1];
        for (dp) |d| {
            if (std.mem.eql(u8, stem, d)) {
                b = stem;
                break;
            }
        }
    }
    return b;
}

fn isArm32Transfer(m_in: []const u8, operands: []const u8) bool {
    const b = arm32BaseFree(m_in);
    if (std.mem.eql(u8, b, "b") or std.mem.eql(u8, b, "bx")) return true;
    if ((std.mem.eql(u8, b, "pop") or std.mem.startsWith(u8, b, "ldm")) and std.mem.indexOf(u8, operands, "pc") != null) return true;
    if (std.mem.eql(u8, b, "mov") and std.mem.startsWith(u8, std.mem.trim(u8, operands, " "), "pc,")) return true;
    return false;
}
fn isArmCondBranch(m: []const u8) bool {
    return std.mem.startsWith(u8, m, "b.");
}
fn isArmTransfer(m: []const u8) bool {
    return std.mem.eql(u8, m, "b") or isArmCondBranch(m) or std.mem.eql(u8, m, "cbz") or
        std.mem.eql(u8, m, "cbnz") or std.mem.eql(u8, m, "tbz") or std.mem.eql(u8, m, "tbnz") or
        std.mem.eql(u8, m, "ret") or std.mem.eql(u8, m, "br");
}
fn isArmBranch(m: []const u8) bool {
    return std.mem.eql(u8, m, "b") or isArmCondBranch(m) or std.mem.eql(u8, m, "cbz") or
        std.mem.eql(u8, m, "cbnz") or std.mem.eql(u8, m, "tbz") or std.mem.eql(u8, m, "tbnz");
}

pub fn decompile(
    alloc: Allocator,
    bin: *const Binary,
    addr: u64,
    func_size: u64,
    name_hint: []const u8,
) NativeError![]u8 {
    if (bin.arch != .x86 and bin.arch != .x86_64 and bin.arch != .aarch64 and bin.arch != .arm) return error.UnsupportedArch;
    const insns = disasm.disasmFunction(alloc, bin, addr, func_size, MAX_INSNS) catch |e| switch (e) {
        error.UnsupportedArch => return error.UnsupportedArch,
        error.BadAddress => return error.BadAddress,
        error.CapstoneFailed => return error.CapstoneFailed,
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer freeInsns(alloc, insns);
    if (insns.len == 0) return error.Empty;

    var st = State{ .alloc = alloc, .bin = bin };
    defer st.deinit();
    try st.build(insns);
    if (bin.arch != .aarch64 and bin.arch != .arm) try st.structure();

    const name = try sanitizeName(alloc, if (name_hint.len > 0) name_hint else blk: {
        var buf: [32]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "sub_{x}", .{addr}) catch "sub_0";
        break :blk s;
    });
    defer alloc.free(name);

    var w = W.init(alloc);
    errdefer w.deinit();
    if (bin.arch == .aarch64) {
        try w.writer.writeAll("// aire native decompile: AArch64 lifter over Capstone (heuristic subset, see VERIFICATION.md)\n");
    } else if (bin.arch == .arm) {
        try w.writer.writeAll("// aire native decompile: ARM32 (A32) lifter over Capstone (heuristic subset, see VERIFICATION.md)\n");
    } else {
        try w.writer.writeAll("// aire native decompile: x86 lifter over Capstone (heuristic, see VERIFICATION.md)\n");
    }
    try w.writer.print("{s} {s}()\n{{\n", .{ if (st.has_value_return) "uint64_t" else "void", name });
    if (st.need_tmp) {
        try w.writer.print("    {s} _tmp;\n", .{st.ptrType()});
    }
    for (st.lines.items) |l| {
        try w.writer.writeAll("    ");
        try w.writer.writeAll(l);
        try w.writer.writeAll("\n");
    }
    try w.writer.writeAll("}\n");
    return w.toOwnedSlice();
}

fn freeInsns(alloc: Allocator, insns: []Insn) void {
    for (insns) |ins| {
        alloc.free(ins.mnemonic);
        alloc.free(ins.operands);
        alloc.free(ins.bytes_hex);
    }
    alloc.free(insns);
}

// ---------------------------------------------------------------------------
// Text helpers over Capstone's Intel-syntax operand strings.

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

fn eqlAny(s: []const u8, list: []const []const u8) bool {
    for (list) |x| {
        if (std.mem.eql(u8, s, x)) return true;
    }
    return false;
}

fn isMem(op: []const u8) bool {
    return std.mem.indexOfScalar(u8, op, '[') != null;
}

fn isJcc(m: []const u8) bool {
    return m.len > 1 and m[0] == 'j' and !std.mem.eql(u8, m, "jmp");
}

fn isSetcc(m: []const u8) bool {
    return m.len >= 4 and std.mem.startsWith(u8, m, "set");
}

fn isCmov(m: []const u8) bool {
    return m.len >= 5 and std.mem.startsWith(u8, m, "cmov");
}

fn isTransfer(m: []const u8) bool {
    return std.mem.eql(u8, m, "jmp") or std.mem.eql(u8, m, "ret") or std.mem.eql(u8, m, "retn") or
        isJcc(m) or std.mem.startsWith(u8, m, "loop");
}

fn knownCc(cc: []const u8) bool {
    return eqlAny(cc, &.{
        "e", "z", "ne", "nz", "a", "ae", "b", "be", "g", "ge", "l", "le", "s", "ns",
        "nb", "nc", "na", "nae", "ng", "nl", "c",
    });
}

fn isMovFamily(m: []const u8) bool {
    return eqlAny(m, &.{ "mov", "movabs", "movzx", "movsx", "movsxd", "movups", "movaps", "movdqa", "movdqu", "movntdqa", "movsd", "movss", "movlps", "movhps" });
}

fn isVectorReg(t: []const u8) bool {
    const prefixes = [_][]const u8{ "xmm", "ymm", "zmm", "mm" };
    for (prefixes) |pre| {
        if (!std.mem.startsWith(u8, t, pre)) continue;
        const rest = t[pre.len..];
        if (rest.len == 0) return false;
        for (rest) |c| {
            if (!std.ascii.isDigit(c)) return false;
        }
        return true;
    }
    return false;
}

fn arithCompound(m: []const u8) ?[]const u8 {
    const table = [_][2][]const u8{
        .{ "add", "+=" },  .{ "sub", "-=" }, .{ "and", "&=" }, .{ "or", "|=" },
        .{ "xor", "^=" },  .{ "adc", "+=" }, .{ "sbb", "-=" }, .{ "shl", "<<=" },
        .{ "shr", ">>=" }, .{ "sar", ">>=" },
    };
    for (table) |row| {
        if (std.mem.eql(u8, m, row[0])) return row[1];
    }
    return null;
}

/// Canonical 64-bit register name for a GP register token, or null.
/// Sub-registers collapse onto the full register (`eax`/`ax`/`al` -> `rax`,
/// `r8d` -> `r8`): exact for the zero-extending forms, approximate for
/// partial-register writes, which is acceptable in pseudo-C.
fn canonicalReg(t: []const u8) ?[]const u8 {
    const table = [_][2][]const u8{
        .{ "rax", "rax" }, .{ "eax", "rax" }, .{ "ax", "rax" }, .{ "al", "rax" }, .{ "ah", "rax" },
        .{ "rbx", "rbx" }, .{ "ebx", "rbx" }, .{ "bx", "rbx" }, .{ "bl", "rbx" }, .{ "bh", "rbx" },
        .{ "rcx", "rcx" }, .{ "ecx", "rcx" }, .{ "cx", "rcx" }, .{ "cl", "rcx" }, .{ "ch", "rcx" },
        .{ "rdx", "rdx" }, .{ "edx", "rdx" }, .{ "dx", "rdx" }, .{ "dl", "rdx" }, .{ "dh", "rdx" },
        .{ "rsi", "rsi" }, .{ "esi", "rsi" }, .{ "si", "rsi" },  .{ "sil", "rsi" },
        .{ "rdi", "rdi" }, .{ "edi", "rdi" }, .{ "di", "rdi" },  .{ "dil", "rdi" },
        .{ "rbp", "rbp" }, .{ "ebp", "rbp" }, .{ "bp", "rbp" },  .{ "bpl", "rbp" },
        .{ "rsp", "rsp" }, .{ "esp", "rsp" }, .{ "sp", "rsp" },  .{ "spl", "rsp" },
    };
    for (table) |row| {
        if (std.mem.eql(u8, t, row[0])) return row[1];
    }
    if (t.len >= 2 and t[0] == 'r') {
        var i: usize = 1;
        while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
        if (i >= 2) {
            const rest = t[i..];
            if (rest.len == 0 or (rest.len == 1 and (rest[0] == 'd' or rest[0] == 'w' or rest[0] == 'b'))) {
                return t[0..i];
            }
        }
    }
    return null;
}

fn splitOperands(alloc: Allocator, s: []const u8) ![][]const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    const t = trim(s);
    if (t.len == 0) return out.toOwnedSlice(alloc);
    var depth: i32 = 0;
    var start: usize = 0;
    for (t, 0..) |c, i| {
        switch (c) {
            '[', '(' => depth += 1,
            ']', ')' => {
                if (depth > 0) depth -= 1;
            },
            ',' => {
                if (depth == 0) {
                    try out.append(alloc, trim(t[start..i]));
                    start = i + 1;
                }
            },
            else => {},
        }
    }
    try out.append(alloc, trim(t[start..]));
    return out.toOwnedSlice(alloc);
}

const MemParse = struct { ctype: []const u8, expr: []u8 };

fn parseMem(alloc: Allocator, op: []const u8, ins: *const Insn) !MemParse {
    const lb = std.mem.indexOfScalar(u8, op, '[') orelse return .{ .ctype = "uint64_t", .expr = try alloc.dupe(u8, op) };
    const rb = std.mem.indexOfScalarPos(u8, op, lb + 1, ']') orelse op.len;
    const prefix = op[0..lb];
    const ctype: []const u8 = blk: {
        if (std.mem.indexOf(u8, prefix, "byte") != null) break :blk "uint8_t";
        if (std.mem.indexOf(u8, prefix, "word") != null and std.mem.indexOf(u8, prefix, "dword") == null and std.mem.indexOf(u8, prefix, "qword") == null and std.mem.indexOf(u8, prefix, "xmmword") == null) break :blk "uint16_t";
        if (std.mem.indexOf(u8, prefix, "dword") != null) break :blk "uint32_t";
        if (std.mem.indexOf(u8, prefix, "xmmword") != null) break :blk "__int128";
        if (std.mem.indexOf(u8, prefix, "xmmword") != null) break :blk "__int128";
        break :blk "uint64_t";
    };
    const inside = trim(op[lb + 1 .. rb]);
    // A bare `rip +/- imm` folds to one absolute address; anything wider
    // (base+index forms) goes through the general rewrite.
    if (memAbs(op, ins)) |abs| {
        const expr = try std.fmt.allocPrint(alloc, "0x{x}", .{abs});
        return .{ .ctype = ctype, .expr = expr };
    }
    return .{ .ctype = ctype, .expr = try rewriteExpr(alloc, inside, ins) };
}

/// Rewrite an address expression: `rip`/`eip` become the hex of the next
/// instruction address (so `rip + 0x8` stays readable C), GP registers
/// canonicalise, segment overrides and colons drop out.
fn rewriteExpr(alloc: Allocator, s: []const u8, ins: *const Insn) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    const next = ins.addr +% ins.size;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (std.ascii.isAlphabetic(c) or c == '_') {
            var j = i + 1;
            while (j < s.len and (std.ascii.isAlphanumeric(s[j]) or s[j] == '_')) j += 1;
            const ident = s[i..j];
            if (eqlAny(ident, &.{ "cs", "ds", "es", "fs", "gs", "ss" })) {
                // segment override: drop it (and the colon, skipped below)
            } else if (std.mem.eql(u8, ident, "rip") or std.mem.eql(u8, ident, "eip")) {
                const hex = try std.fmt.allocPrint(alloc, "0x{x}", .{next});
                defer alloc.free(hex);
                try out.appendSlice(alloc, hex);
            } else if (canonicalReg(ident)) |canon| {
                try out.appendSlice(alloc, canon);
            } else {
                try out.appendSlice(alloc, ident);
            }
            i = j;
        } else if (std.ascii.isDigit(c)) {
            var j = i + 1;
            while (j < s.len and std.ascii.isAlphanumeric(s[j])) j += 1;
            try out.appendSlice(alloc, s[i..j]);
            i = j;
        } else if (c == ':') {
            i += 1;
        } else {
            try out.append(alloc, c);
            i += 1;
        }
    }
    return out.toOwnedSlice(alloc);
}

/// Absolute address of a `rip +/- imm` memory operand, when it has that
/// exact shape. Used to match indirect calls against the import table (IAT).
fn memAbs(op: []const u8, ins: *const Insn) ?u64 {
    const lb = std.mem.indexOfScalar(u8, op, '[') orelse return null;
    const rb = std.mem.indexOfScalarPos(u8, op, lb + 1, ']') orelse return null;
    const inside = trim(op[lb + 1 .. rb]);
    var rest: []const u8 = undefined;
    if (std.mem.startsWith(u8, inside, "rip")) {
        rest = trim(inside[3..]);
    } else if (std.mem.startsWith(u8, inside, "eip")) {
        rest = trim(inside[3..]);
    } else return null;
    const next = ins.addr +% ins.size;
    if (rest.len == 0) return next;
    if (rest[0] != '+' and rest[0] != '-') return null;
    const imm = std.fmt.parseInt(i64, trim(rest[1..]), 0) catch return null;
    const u: u64 = @bitCast(imm);
    return if (rest[0] == '+') next +% u else next -% u;
}

fn parseAddr(op: []const u8) ?u64 {
    const t = trim(op);
    const v = std.fmt.parseInt(u64, t, 0) catch return null;
    return v;
}

fn parseHex(op: []const u8) ?u64 {
    return parseAddr(op);
}

fn cmpCond(alloc: Allocator, lhs: []const u8, rhs: []const u8, cc: []const u8) ![]u8 {
    if (eqlAny(cc, &.{ "e", "z" })) return std.fmt.allocPrint(alloc, "(({s}) == ({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "ne", "nz" })) return std.fmt.allocPrint(alloc, "(({s}) != ({s}))", .{ lhs, rhs });
    if (std.mem.eql(u8, cc, "a")) return std.fmt.allocPrint(alloc, "((uint64_t)({s}) > (uint64_t)({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "ae", "nb", "nc" })) return std.fmt.allocPrint(alloc, "((uint64_t)({s}) >= (uint64_t)({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "b", "c", "nae" })) return std.fmt.allocPrint(alloc, "((uint64_t)({s}) < (uint64_t)({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "be", "na" })) return std.fmt.allocPrint(alloc, "((uint64_t)({s}) <= (uint64_t)({s}))", .{ lhs, rhs });
    if (std.mem.eql(u8, cc, "g")) return std.fmt.allocPrint(alloc, "(({s}) > ({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "ge", "nl" })) return std.fmt.allocPrint(alloc, "(({s}) >= ({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "l", "nge" })) return std.fmt.allocPrint(alloc, "(({s}) < ({s}))", .{ lhs, rhs });
    if (eqlAny(cc, &.{ "le", "ng" })) return std.fmt.allocPrint(alloc, "(({s}) <= ({s}))", .{ lhs, rhs });
    if (std.mem.eql(u8, cc, "s")) return std.fmt.allocPrint(alloc, "((int64_t)(({s}) - ({s})) < 0)", .{ lhs, rhs });
    if (std.mem.eql(u8, cc, "ns")) return std.fmt.allocPrint(alloc, "((int64_t)(({s}) - ({s})) >= 0)", .{ lhs, rhs });
    // Overflow/parity conditions are not recoverable from the two operands
    // alone; name the flags instead of inventing a value.
    return alloc.dupe(u8, "flags");
}

const IfGoto = struct { cond: []const u8, label: []const u8 };

/// `L<hex>` label token validity (the lifter emits `L{addr:x}`).
fn isLabelToken(t: []const u8) bool {
    if (t.len < 2 or t[0] != 'L') return false;
    for (t[1..]) |c| {
        if (std.fmt.charToDigit(c, 16)) |_| {} else |_| return false;
    }
    return true;
}

/// Parse an emitted `if (<cond>) goto L<hex>;` line (indent tolerated).
fn parseIfGoto(line: []const u8) ?IfGoto {
    const t = trim(line);
    if (!std.mem.startsWith(u8, t, "if (") or !std.mem.endsWith(u8, t, ";")) return null;
    const arrow = std.mem.lastIndexOf(u8, t, ") goto L") orelse return null;
    const label = t[arrow + 7 .. t.len - 1];
    if (!isLabelToken(label)) return null;
    return .{ .cond = t[4..arrow], .label = label };
}

/// Parse an emitted unconditional `goto L<hex>;` line (indent tolerated).
fn parsePlainGoto(line: []const u8) ?[]const u8 {
    const t = trim(line);
    if (!std.mem.startsWith(u8, t, "goto L") or !std.mem.endsWith(u8, t, ";")) return null;
    const label = t[5 .. t.len - 1];
    if (!isLabelToken(label)) return null;
    return label;
}

/// The `L<hex>` token of a label-definition line, or null.
fn labelOfLine(line: []const u8) ?[]const u8 {
    const t = trim(line);
    if (!std.mem.endsWith(u8, t, ":")) return null;
    const lab = t[0 .. t.len - 1];
    if (!isLabelToken(lab)) return null;
    return lab;
}

fn findLabelLine(lines: []const []const u8, label: []const u8, start: usize) ?usize {
    for (lines[start..], start..) |line, idx| {
        if (labelOfLine(line)) |lab| {
            if (std.mem.eql(u8, lab, label)) return idx;
        }
    }
    return null;
}

fn countGotoRefs(alloc: Allocator, lines: []const []const u8, label: []const u8) usize {
    const needle = std.fmt.allocPrint(alloc, "goto {s};", .{label}) catch return std.math.maxInt(usize);
    defer alloc.free(needle);
    var n: usize = 0;
    for (lines) |line| {
        if (std.mem.indexOf(u8, line, needle) != null) n += 1;
    }
    return n;
}

fn sanitizeName(alloc: Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    if (raw.len == 0) return alloc.dupe(u8, "sub_0");
    if (std.ascii.isDigit(raw[0])) try out.append(alloc, '_');
    for (raw) |c| {
        try out.append(alloc, if (std.ascii.isAlphanumeric(c) or c == '_') c else '_');
    }
    return out.toOwnedSlice(alloc);
}

// ---------------------------------------------------------------------------
// Tests. Synthetic bytes only.

fn makeBin(
    data: []const u8,
    maps: []const model.Map,
    arch: model.Arch,
    funcs: []const model.FuncSym,
) Binary {
    return .{
        .path = "t",
        .data = data,
        .format = .elf,
        .arch = arch,
        .is64 = arch.bits() == 64,
        .load_base = 0,
        .entrypoint = 0,
        .sha256 = @splat(0),
        .maps = maps,
        .sections = &.{},
        .imports = &.{},
        .exports = &.{},
        .functions = funcs,
    };
}

fn expectContains(code: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, code, needle) == null) {
        std.debug.print("MISSING '{s}' in decompile output:\n{s}\n", .{ needle, code });
    }
    try std.testing.expect(std.mem.indexOf(u8, code, needle) != null);
}

test "native decompile: prologue, named call, xor, return rax" {
    const alloc = std.testing.allocator;
    // push rbp; mov rbp,rsp; call 0x1020; xor eax,eax; pop rbp; ret
    const bytes = [_]u8{ 0x55, 0x48, 0x89, 0xe5, 0xe8, 0x17, 0x00, 0x00, 0x00, 0x31, 0xc0, 0x5d, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const funcs = [_]model.FuncSym{.{ .name = "helper", .addr = 0x1020, .size = 4 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &funcs);
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "aire_entry");
    defer alloc.free(code);
    try expectContains(code, "aire_entry()");
    try expectContains(code, "rsp -= 8;");
    try expectContains(code, "rbp = rsp;");
    try expectContains(code, "rax = helper();");
    try expectContains(code, "rax ^= rax;");
    try expectContains(code, "rbp = *(uint64_t*)rsp;");
    try expectContains(code, "return rax;");
}

test "native decompile: rip-relative load resolves the address" {
    const alloc = std.testing.allocator;
    // mov rax, [rip + 8]; ret
    const bytes = [_]u8{ 0x48, 0x8b, 0x05, 0x08, 0x00, 0x00, 0x00, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x2000, .mem_size = 0x20, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &.{});
    const code = try decompile(alloc, &bin, 0x2000, bytes.len, "");
    defer alloc.free(code);
    try expectContains(code, "sub_2000()");
    try expectContains(code, "rax = *(uint64_t*)(0x200f);");
    try expectContains(code, "return rax;");
}

test "native decompile: test + jne becomes a conditional goto to a block" {
    const alloc = std.testing.allocator;
    // test edi,edi; jne +4; xor eax,eax; ret; nop; xor eax,eax; ret
    const bytes = [_]u8{ 0x85, 0xff, 0x75, 0x04, 0x31, 0xc0, 0xc3, 0x90, 0x31, 0xc0, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x3000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &.{});
    const code = try decompile(alloc, &bin, 0x3000, bytes.len, "check");
    defer alloc.free(code);
    try expectContains(code, "(rdi) & (rdi)");
    // Structured: the single-ref forward conditional becomes a braced if
    // over the skipped body, no goto/label left for L3008.
    try expectContains(code, "if (!(");
    try expectContains(code, "        rax ^= rax;");
    try std.testing.expect(std.mem.indexOf(u8, code, "goto L3008;") == null);
    try expectContains(code, "rax ^= rax;");
}

test "native decompile: diamond becomes if/else, shared label stays goto" {
    const alloc = std.testing.allocator;
    // Diamond: test edi,edi; je else; mov eax,1; jmp join; else: xor eax,eax; nop*3; join: ret
    const bytes = [_]u8{
        0x85, 0xff, // test edi, edi        @1000
        0x74, 0x07, // je +7 -> 0x100b      @1002
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 @1004
        0xeb, 0x05, // jmp +5 -> 0x1010     @1009
        0x31, 0xc0, // xor eax, eax (else)  @100b
        0x90, 0x90, 0x90, // nop padding    @100d..100f
        0xc3, // ret (join)                @1010
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &.{});
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "diamond");
    defer alloc.free(code);
    try expectContains(code, "} else {");
    try expectContains(code, "rax = 1;");
    try std.testing.expect(std.mem.indexOf(u8, code, "goto L100b;") == null);
    try std.testing.expect(std.mem.indexOf(u8, code, "goto L1010;") == null);

    // Shared target: two conditional gotos to L200c must stay gotos.
    const bytes2 = [_]u8{
        0x85, 0xff, // test edi, edi   @2000
        0x75, 0x08, // jne +8 -> 0x200c @2002
        0x31, 0xc0, // xor eax, eax    @2004
        0x85, 0xff, // test edi, edi   @2006
        0x75, 0x02, // jne +2 -> 0x200c @2008
        0x31, 0xc0, // xor eax, eax    @200a
        0xc3, // ret                   @200c
    };
    const maps2 = [_]model.Map{.{ .va = 0x2000, .mem_size = bytes2.len, .file_off = 0, .file_size = bytes2.len, .rights = 5 }};
    const bin2 = makeBin(&bytes2, &maps2, .x86_64, &.{});
    const code2 = try decompile(alloc, &bin2, 0x2000, bytes2.len, "shared");
    defer alloc.free(code2);
    try expectContains(code2, "goto L200c;");
    try std.testing.expect(std.mem.indexOf(u8, code2, "if (!(") == null);
}

test "native decompile: do-while, while and while(1) structure; shared head stays goto" {
    const alloc = std.testing.allocator;
    // do-while: mov eax,0; L: inc eax; cmp eax,3; jne L; ret
    {
        const bytes = [_]u8{
            0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0        @1000
            0xff, 0xc0, // inc eax (L1005)                   @1005
            0x83, 0xf8, 0x03, // cmp eax, 3                  @1007
            0x75, 0xf9, // jne -7 -> 0x1005                  @100a
            0xc3, // ret                                     @100c
        };
        const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
        const bin = makeBin(&bytes, &maps, .x86_64, &.{});
        const code = try decompile(alloc, &bin, 0x1000, bytes.len, "dowhile");
        defer alloc.free(code);
        try expectContains(code, "do {");
        try expectContains(code, "} while (");
        try std.testing.expect(std.mem.indexOf(u8, code, "goto L1005;") == null);
    }
    // while: mov eax,0; L: cmp eax,3; jae exit; inc eax; jmp L; exit: ret (padded)
    {
        const bytes = [_]u8{
            0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0        @2000
            0x83, 0xf8, 0x03, // cmp eax, 3 (L2005)         @2005
            0x73, 0x07, // jae +7 -> 0x2011                 @2008
            0xff, 0xc0, // inc eax                          @200a
            0xeb, 0xf7, // jmp -9 -> 0x2005                 @200c
            0x90, 0x90, 0x90, // nop padding                @200e..2010
            0xc3, // ret (exit)                             @2011
        };
        const maps = [_]model.Map{.{ .va = 0x2000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
        const bin = makeBin(&bytes, &maps, .x86_64, &.{});
        const code = try decompile(alloc, &bin, 0x2000, bytes.len, "whilef");
        defer alloc.free(code);
        try expectContains(code, "while (!(");
        try expectContains(code, "rax += 1;");
        try std.testing.expect(std.mem.indexOf(u8, code, "goto L2005;") == null);
    }
    // while(1): L: inc eax; jmp L
    {
        const bytes = [_]u8{
            0xff, 0xc0, // inc eax (L3000) @3000
            0xeb, 0xfc, // jmp -4 -> 0x3000 @3002
            0xc3, // ret (unreachable)    @3004
        };
        const maps = [_]model.Map{.{ .va = 0x3000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
        const bin = makeBin(&bytes, &maps, .x86_64, &.{});
        const code = try decompile(alloc, &bin, 0x3000, bytes.len, "spin");
        defer alloc.free(code);
        try expectContains(code, "while (1) {");
        try std.testing.expect(std.mem.indexOf(u8, code, "goto L3000;") == null);
    }
    // Shared head (two back-edges) must stay goto.
    {
        const bytes = [_]u8{
            0xff, 0xc0, // inc eax (L4000)        @4000
            0x83, 0xf8, 0x03, // cmp eax, 3       @4002
            0x75, 0xf9, // jne -7 -> 0x4000       @4005
            0x31, 0xc0, // xor eax, eax           @4007
            0x83, 0xf8, 0x01, // cmp eax, 1       @4009
            0x75, 0xf2, // jne -14 -> 0x4000      @400c
            0xc3, // ret                          @400e
        };
        const maps = [_]model.Map{.{ .va = 0x4000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
        const bin = makeBin(&bytes, &maps, .x86_64, &.{});
        const code = try decompile(alloc, &bin, 0x4000, bytes.len, "shared_head");
        defer alloc.free(code);
        try expectContains(code, "goto L4000;");
        try std.testing.expect(std.mem.indexOf(u8, code, "do {") == null);
        try std.testing.expect(std.mem.indexOf(u8, code, "while (") == null);
    }
}

test "native decompile rejects architectures without a lifter" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .armthumb, &.{});
    try std.testing.expectError(error.UnsupportedArch, decompile(alloc, &bin, 0x1000, bytes.len, ""));
}

test "native decompile: movups copies and pxor zeroing lift to assignments" {
    const alloc = std.testing.allocator;
    // pxor xmm0,xmm0; movups xmm0,[rax]; movups [rax+0x10],xmm0; ret
    const bytes = [_]u8{ 0x66, 0x0f, 0xef, 0xc0, 0x0f, 0x10, 0x00, 0x0f, 0x11, 0x40, 0x10, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &.{});
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "vcp");
    defer alloc.free(code);
    try expectContains(code, "xmm0 = 0;");
    try expectContains(code, "xmm0 = *(__int128*)(rax);");
    try expectContains(code, "*(__int128*)(rax + 0x10) = xmm0;");
}

test "native decompile: indirect jmp keeps jump-table case blocks" {
    const alloc = std.testing.allocator;
    // mov rax,[rax*4]; add rax,rcx; jmp rax; xor eax,eax; ret; nop; xor eax,eax; ret
    // The two case blocks are reachable only through the indirect jump;
    // pruning them as dead would lose real code (Rust/LLVM jump tables).
    const bytes = [_]u8{ 0x48, 0x8b, 0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x48, 0x01, 0xc8, 0xff, 0xe0, 0x31, 0xc0, 0xc3, 0x90, 0x31, 0xc0, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .x86_64, &.{});
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "dispatch");
    defer alloc.free(code);
    try expectContains(code, "goto *(rax);");
    try expectContains(code, "L1010:");
}

test "native decompile: aarch64 prologue, mov, cmp/b.eq, epilogue" {
    const alloc = std.testing.allocator;
    // sub sp,sp,#0x20; stp x29,x30,[sp,#0x10]; mov w0,#1; cmp w0,#0;
    // b.eq +8 (to add); nop; add w0,w0,#1; add sp,sp,#0x20; ret
    const bytes = [_]u8{
        0xff, 0x83, 0x00, 0xd1, // 1000 sub sp, sp, #0x20
        0xfd, 0x7b, 0x01, 0xa9, // 1004 stp x29, x30, [sp, #0x10]
        0x20, 0x00, 0x80, 0x52, // 1008 mov w0, #1
        0x1f, 0x00, 0x00, 0x71, // 100c cmp w0, #0
        0x40, 0x00, 0x00, 0x54, // 1010 b.eq +8 -> 1018
        0x1f, 0x20, 0x03, 0xd5, // 1014 nop
        0x00, 0x04, 0x00, 0x11, // 1018 add w0, w0, #1
        0xff, 0x83, 0x00, 0x91, // 101c add sp, sp, #0x20
        0xc0, 0x03, 0x5f, 0xd6, // 1020 ret
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .aarch64, &.{});
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "armfn");
    defer alloc.free(code);
    try expectContains(code, "AArch64 lifter");
    try expectContains(code, "w0 = 1;");
    try expectContains(code, "if (((w0) == (0))) goto L1018;");
    try expectContains(code, "w0 = w0 + 1;");
    try expectContains(code, "return x0;");
    try expectContains(code, "*(uint64_t*)(sp + 0x10) = x29;");
}

test "native decompile: aarch64 call tracks AAPCS args" {
    const alloc = std.testing.allocator;
    // mov w0,#5; bl +8 (outside body); ret  -- helper bytes via known encodings
    const bytes = [_]u8{
        0x20, 0x00, 0xa0, 0x52, // mov w0, #5
        0x03, 0x00, 0x00, 0x94, // bl +12 -> 0x1010 (outside, sub_1010)
        0xc0, 0x03, 0x5f, 0xd6, // ret
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .aarch64, &.{});
    const code = try decompile(alloc, &bin, 0x1000, bytes.len, "armcall");
    defer alloc.free(code);
    try expectContains(code, "x0 = sub_1010(x0);");
    try expectContains(code, "return x0;");
}

test "native decompile: A32 push/mov/mul/add/pop-pc lifecycle" {
    const alloc = std.testing.allocator;
    // helper() from an arm-linux-musleabihf build:
    // push {fp, lr}; mov fp, sp; sub sp, sp, #4; str r0, [sp]; ldr r0, [sp];
    // movw r1, #3; mul r0, r0, r1; add r0, r0, #1; mov sp, fp; pop {fp, pc}
    const bytes = [_]u8{
        0x00, 0x48, 0x2d, 0xe9, // push {fp, lr}
        0x0d, 0xb0, 0xa0, 0xe1, // mov fp, sp
        0x04, 0xd0, 0x4d, 0xe2, // sub sp, sp, #4
        0x00, 0x00, 0x8d, 0xe5, // str r0, [sp]
        0x00, 0x00, 0x9d, 0xe5, // ldr r0, [sp]
        0x03, 0x10, 0x00, 0xe3, // movw r1, #3
        0x90, 0x01, 0x00, 0xe0, // mul r0, r0, r1
        0x01, 0x00, 0x80, 0xe2, // add r0, r0, #1
        0x0b, 0xd0, 0xa0, 0xe1, // mov sp, fp
        0x00, 0x88, 0xbd, 0xe8, // pop {fp, pc}
    };
    const maps = [_]model.Map{.{ .va = 0x8000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .arm, &.{});
    const code = try decompile(alloc, &bin, 0x8000, bytes.len, "helper");
    defer alloc.free(code);
    try expectContains(code, "ARM32 (A32) lifter");
    try expectContains(code, "r11 = sp;");
    try expectContains(code, "r1 = 3;");
    try expectContains(code, "r0 = r0 * r1;");
    try expectContains(code, "r0 = r0 + 1;");
    try expectContains(code, "return r0;");
}
