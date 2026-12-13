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
//! Other architectures stay on the rizin path in core.zig.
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
            if (isTransfer(ins.mnemonic) and i + 1 < insns.len) {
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
                const is_branch = std.mem.eql(u8, last.mnemonic, "jmp") or isJcc(last.mnemonic);
                if (is_branch and leaders.contains(t) and !reachable.contains(t)) {
                    try reachable.put(t, {});
                    try queue.append(self.alloc, t);
                }
            }
            const no_fall = std.mem.eql(u8, last.mnemonic, "jmp") or std.mem.eql(u8, last.mnemonic, "ret") or std.mem.eql(u8, last.mnemonic, "retn");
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
};

pub fn decompile(
    alloc: Allocator,
    bin: *const Binary,
    addr: u64,
    func_size: u64,
    name_hint: []const u8,
) NativeError![]u8 {
    if (bin.arch != .x86 and bin.arch != .x86_64) return error.UnsupportedArch;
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
    try st.structure();

    const name = try sanitizeName(alloc, if (name_hint.len > 0) name_hint else blk: {
        var buf: [32]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "sub_{x}", .{addr}) catch "sub_0";
        break :blk s;
    });
    defer alloc.free(name);

    var w = W.init(alloc);
    errdefer w.deinit();
    try w.writer.writeAll("// aire native decompile: x86 lifter over Capstone (heuristic, see VERIFICATION.md)\n");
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

test "native decompile rejects non-x86 architectures" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = makeBin(&bytes, &maps, .aarch64, &.{});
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
