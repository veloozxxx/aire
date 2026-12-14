//! aire dbg — a small native Linux x86_64 debugger in the GDB shape.
//! ptrace(2) tracer: fork+TRACEME+exec (or attach), software int3
//! breakpoints, single-step, register/memory access, and live disassembly
//! through the same capstone shim the static front-end uses. Symbolic
//! addresses come from the aire model (functions/exports), rebased by the
//! PIE slide read from /proc/<pid>/maps at run start.
//!
//! Deliberately out of scope: threads (single traced task), hardware
//! watchpoints, DWARF variable evaluation, reverse execution. `print`
//! evaluates registers, numbers, symbols and one dereference (`*addr`).
const std = @import("std");
const model = @import("model.zig");
const fmt_mod = @import("fmt.zig");
const core = @import("core.zig");
const Binary = model.Binary;

const Allocator = std.mem.Allocator;

// ---- libc surface (linux x86_64) -------------------------------------------
extern fn fork() c_int;
extern fn _exit(status: c_int) noreturn;
extern fn execvp(file: [*:0]const u8, argv: [*]?[*:0]const u8) c_int;
extern fn waitpid(pid: c_int, status: *c_int, options: c_int) c_int;
extern fn kill(pid: c_int, sig: c_int) c_int;
extern fn ptrace(request: c_ulong, pid: c_int, addr: ?*anyopaque, data: ?*anyopaque) c_long;
extern fn raise(sig: c_int) c_int;

const PTRACE_TRACEME: c_ulong = 0;
const PTRACE_PEEKTEXT: c_ulong = 1;
const PTRACE_PEEKDATA: c_ulong = 2;
const PTRACE_POKETEXT: c_ulong = 4;
const PTRACE_POKEDATA: c_ulong = 5;
const PTRACE_CONT: c_ulong = 7;
const PTRACE_PEEKUSER: c_ulong = 3;
const PTRACE_POKEUSER: c_ulong = 6;
/// offsetof(struct user, u_debugreg) on x86_64 Linux (sys/user.h).
const DR_OFF: usize = 848;
const PTRACE_SINGLESTEP: c_ulong = 9;
const PTRACE_GETREGS: c_ulong = 12;
const PTRACE_SETREGS: c_ulong = 13;
const PTRACE_ATTACH: c_ulong = 16;
const PTRACE_DETACH: c_ulong = 17;
const PTRACE_SETOPTIONS: c_ulong = 0x4200;
const PTRACE_O_TRACESYSGOOD: c_ulong = 1;
const PTRACE_O_TRACEFORK: c_ulong = 1 << 1;
const PTRACE_O_TRACEVFORK: c_ulong = 1 << 2;
const PTRACE_O_TRACECLONE: c_ulong = 1 << 3;
const PTRACE_O_TRACEEXEC: c_ulong = 1 << 4;
const PTRACE_GETEVENTMSG: c_ulong = 0x4201;
const PTRACE_EVENT_FORK: c_int = 1;
const PTRACE_EVENT_VFORK: c_int = 2;
const PTRACE_EVENT_CLONE: c_int = 3;
const PTRACE_EVENT_EXEC: c_int = 4;
const __WALL: c_int = 0x40000000;
const PTRACE_INTERRUPT: c_ulong = 0x4207;
const PTRACE_SEIZE: c_ulong = 0x4206;
const SYS_TGKILL: c_ulong = 234; // x86_64
extern fn getpid() c_int;
extern fn sched_yield() c_int;
extern fn syscall(number: c_ulong, ...) c_long;

const SIGKILL: c_int = 9;
const SIGTRAP: c_int = 5;
const SIGSTOP: c_int = 19;
const SIGSEGV: c_int = 11;

// struct user_regs_struct, x86_64 (27 u64 fields, kernel order).
pub const Regs = extern struct {
    r15: u64, r14: u64, r13: u64, r12: u64, rbp: u64, rbx: u64,
    r11: u64, r10: u64, r9: u64, r8: u64, rax: u64, rcx: u64,
    rdx: u64, rsi: u64, rdi: u64, orig_rax: u64, rip: u64,
    cs: u64, eflags: u64, rsp: u64, ss: u64, fs_base: u64,
    gs_base: u64, ds: u64, es: u64, fs: u64, gs: u64,
};

pub const reg_names = [_][]const u8{
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
    "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
    "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs",
};

fn regIndex(name: []const u8) ?usize {
    const n = std.mem.trim(u8, name, "$ ");
    inline for (reg_names, 0..) |rn, i| {
        if (std.mem.eql(u8, n, rn)) return i;
    }
    // common aliases
    if (std.mem.eql(u8, n, "pc")) return regField(Regs, "rip");
    if (std.mem.eql(u8, n, "sp")) return regField(Regs, "rsp");
    if (std.mem.eql(u8, n, "fp") or std.mem.eql(u8, n, "bp")) return regField(Regs, "rbp");
    return null;
}
fn regField(comptime T: type, comptime f: []const u8) usize {
    inline for (@typeInfo(T).@"struct".field_names, 0..) |fld, i| {
        if (std.mem.eql(u8, fld, f)) return i;
    }
    unreachable;
}
fn regsGet(r: *const Regs, idx: usize) u64 {
    const fields = @as(*const [27]u64, @ptrCast(r));
    return fields[idx];
}
fn regsSet(r: *Regs, idx: usize, v: u64) void {
    const fields = @as(*[27]u64, @ptrCast(r));
    fields[idx] = v;
}

fn errnoIs(rc: c_long) bool {
    return @intFromEnum(std.c.errno(rc)) != 0;
}

/// NUL-terminated copy for execvp (std.cstrFromSlice is gone in 0.17).
fn zCopy(a: Allocator, s: []const u8) ![*:0]const u8 {
    const buf = try a.alloc(u8, s.len + 1);
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return @ptrCast(buf.ptr);
}

// ---- capstone live disassembly (x86_64 only) --------------------------------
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

pub const LiveInsn = struct {
    addr: u64,
    size: u16,
    mnemonic: []const u8,
    operands: []const u8,
};

fn cstrSlice(buf: []const u8) []const u8 {
    var end: usize = 0;
    while (end < buf.len and buf[end] != 0) end += 1;
    return buf[0..end];
}

fn disasmLive(alloc: Allocator, code: []const u8, addr: u64, max_insns: usize) ![]LiveInsn {
    const handle = aire_cs_open(3, 1 << 3) orelse return error.CapstoneFailed; // CS_ARCH_X86, CS_MODE_64
    defer aire_cs_close(handle);
    const cap = @min(max_insns, 256);
    const chunk = try alloc.alloc(cs_insn, cap);
    defer alloc.free(chunk);
    const n_signed = aire_cs_disasm(handle, code.ptr, code.len, addr, chunk.ptr, cap);
    if (n_signed <= 0) return error.CapstoneFailed;
    const n: usize = @intCast(n_signed);
    var out: std.ArrayList(LiveInsn) = .empty;
    errdefer out.deinit(alloc);
    for (chunk[0..n]) |ins| {
        try out.append(alloc, .{
            .addr = ins.address,
            .size = ins.size,
            .mnemonic = try alloc.dupe(u8, cstrSlice(&ins.mnemonic)),
            .operands = try alloc.dupe(u8, cstrSlice(&ins.op_str)),
        });
    }
    return out.toOwnedSlice(alloc);
}

// ---- breakpoints ------------------------------------------------------------
pub const Bp = struct {
    id: u32,
    /// Address as the user wrote it (linked VA / symbol-resolved VA).
    linked: u64,
    /// Runtime address (linked + slide), patched on insert.
    addr: u64,
    saved: u64 = 0, // original aligned word at addr
    enabled: bool = true,
    installed: bool = false,
    temp: bool = false,
};

/// Byte-patch the low byte of an aligned word with 0xCC, keep the rest.
/// Pure helper so the patch/restore pair is unit-testable without ptrace.
pub fn wordWithInt3(word: u64, byte_off: usize) u64 {
    const shift: u6 = @intCast((byte_off % 8) * 8);
    const mask: u64 = @as(u64, 0xff) << shift;
    return (word & ~mask) | (@as(u64, 0xcc) << shift);
}
pub fn wordRestored(patched: u64, saved: u64, byte_off: usize) u64 {
    _ = patched;
    _ = byte_off;
    return saved;
}

const DbgError = error{ NotRunning, Dead, BadExpr, NoSymbol, Io, OutOfMemory };

fn tidListContains(list: *const std.ArrayList(c_int), tid: c_int) bool {
    for (list.items) |t| {
        if (t == tid) return true;
    }
    return false;
}
fn tidListRemove(list: *std.ArrayList(c_int), tid: c_int) void {
    for (list.items, 0..) |t, i| {
        if (t == tid) {
            _ = list.swapRemove(i);
            return;
        }
    }
}

pub const WpKind = enum { write, read, access };

pub const WpSpec = struct { kind: WpKind, len: u8 };

/// DR7 value for the given slot specs (max 4): local-enable bits at 2*i,
/// RW type at 16+4*i (01=write, 11=read/access), LEN at 18+4*i
/// (1->00, 2->01, 8->10, 4->11). Pure helper, unit-tested.
pub fn dr7ForSpecs(specs: []const WpSpec) u64 {
    // Bit 10 is reserved, reads as 1, and the kernel rejects DR7 writes
    // without it (observed live: POKEUSER DR7 -> EINVAL at watch time).
    var dr7: u64 = 1 << 10;
    const n = @min(specs.len, 4);
    for (specs[0..n], 0..) |sp, i| {
        dr7 |= @as(u64, 1) << @intCast(i * 2);
        const ty: u64 = switch (sp.kind) {
            .write => 1,
            .read, .access => 3,
        };
        dr7 |= ty << @intCast(16 + i * 4);
        const len_bits: u64 = switch (sp.len) {
            1 => 0,
            2 => 1,
            8 => 2,
            else => 3,
        };
        dr7 |= len_bits << @intCast(18 + i * 4);
    }
    return dr7;
}

pub const Wp = struct {
    id: u32,
    linked: u64,
    addr: u64,
    kind: WpKind,
    len: u8 = 8,
    enabled: bool = true,
    last: u64 = 0,
};

pub const Session = struct {
    alloc: Allocator,
    io: std.Io,
    bin: ?Binary = null,
    pid: c_int = 0,
    started: bool = false,
    dead: bool = false,
    exit_code: c_int = 0,
    slide: u64 = 0,
    bps: std.ArrayList(Bp) = .empty,
    wps: std.ArrayList(Wp) = .empty,
    dwarf_vars: std.ArrayList(DwarfVar) = .empty,
    dwarf_loaded: bool = false,
    dwarf_sizes: std.AutoHashMap(u64, u8) = undefined,
    dwarf_sizes_ready: bool = false,
    dwarf_addrs: ?[]const u64 = null,
    dwarf_lines: []LineRow = &.{},
    dwarf_lines_loaded: bool = false,
    next_bp: u32 = 1,
    /// Inferior argv[0] (the file path as given); args after it are the program's.
    prog: []const u8 = "",
    prog_args: []const []const u8 = &.{},
    last_status: c_int = 0,
    /// All traced threads (main pid first). int3 patches are process-wide,
    /// so breakpoints are shared; registers/memory go through `current_tid`.
    tids: std.ArrayList(c_int) = .empty,
    current_tid: c_int = 0,
    last_tid: c_int = 0,

    fn curPid(self: *Session) c_int {
        return if (self.current_tid != 0) self.current_tid else self.pid;
    }
    fn addTid(self: *Session, tid: c_int) void {
        if (tid == 0 or tidListContains(&self.tids, tid)) return;
        self.tids.append(self.alloc, tid) catch {};
    }
    fn removeTid(self: *Session, tid: c_int) void {
        tidListRemove(&self.tids, tid);
        if (self.current_tid == tid) self.current_tid = self.pid;
    }

    fn out(self: *Session, buf: []const u8) void {
        std.Io.File.writeStreamingAll(.stdout(), self.io, buf) catch {};
    }
    fn printf(self: *Session, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.allocPrint(self.alloc, fmt, args) catch return;
        self.out(s);
    }

    // -- ptrace primitives -----------------------------------------------------
    fn peekWord(self: *Session, addr: u64) ?u64 {
        const aligned = addr & ~@as(u64, 7);
        // ptrace returns -1 on error AND as data; errno disambiguates.
        const v = ptrace(PTRACE_PEEKDATA, self.curPid(), @ptrFromInt(@as(usize, @intCast(aligned))), null);
        if (v == -1 and errnoIs(v)) return null;
        return @bitCast(@as(i64, @intCast(v)));
    }
    fn pokeWord(self: *Session, addr: u64, v: u64) bool {
        const aligned = addr & ~@as(u64, 7);
        const r = ptrace(PTRACE_POKEDATA, self.curPid(), @ptrFromInt(@as(usize, @intCast(aligned))), @ptrFromInt(@as(usize, @intCast(v))));
        return r == 0;
    }
    fn readMem(self: *Session, addr: u64, buf: []u8) bool {
        var done: usize = 0;
        while (done < buf.len) {
            const cur = addr + done;
            const word = self.peekWord(cur) orelse return false;
            const off: usize = @intCast(cur & 7);
            const chunk = @min(buf.len - done, 8 - off);
            const wb = std.mem.asBytes(&word);
            @memcpy(buf[done .. done + chunk], wb[off .. off + chunk]);
            done += chunk;
        }
        return true;
    }
    fn writeMem(self: *Session, addr: u64, data: []const u8) bool {
        var done: usize = 0;
        while (done < data.len) {
            const cur = addr + done;
            const off: usize = @intCast(cur & 7);
            const chunk = @min(data.len - done, 8 - off);
            if (off == 0 and chunk == 8) {
                var v: u64 = 0;
                @memcpy(std.mem.asBytes(&v), data[done .. done + 8]);
                if (!self.pokeWord(cur, v)) return false;
            } else {
                var word = self.peekWord(cur) orelse return false;
                const wb = std.mem.asBytes(&word);
                @memcpy(wb[off .. off + chunk], data[done .. done + chunk]);
                if (!self.pokeWord(cur, word)) return false;
            }
            done += chunk;
        }
        return true;
    }
    fn getRegsFor(_: *Session, tid: c_int) ?Regs {
        var r: Regs = undefined;
        const res = ptrace(PTRACE_GETREGS, tid, null, @ptrCast(&r));
        if (res != 0) return null;
        return r;
    }
    fn getRegs(self: *Session) ?Regs {
        return self.getRegsFor(self.curPid());
    }
    fn setRegs(self: *Session, r: *const Regs) bool {
        return ptrace(PTRACE_SETREGS, self.curPid(), null, @ptrCast(@constCast(r))) == 0;
    }
    fn waitStop(self: *Session) ?c_int {
        var status: c_int = 0;
        const r = waitpid(-1, &status, __WALL);
        if (r < 0) return null;
        self.last_tid = r;
        self.last_status = status;
        return status;
    }
    fn waitPid(self: *Session, tid: c_int) ?c_int {
        var status: c_int = 0;
        const r = waitpid(tid, &status, __WALL);
        if (r < 0) return null;
        self.last_tid = r;
        self.last_status = status;
        return status;
    }
    fn peekUser(self: *Session, tid: c_int, off: usize) ?u64 {
        _ = self;
        const v = ptrace(PTRACE_PEEKUSER, tid, @ptrFromInt(@as(usize, @intCast(off))), null);
        if (v == -1 and errnoIs(v)) return null;
        return @bitCast(@as(i64, @intCast(v)));
    }
    fn pokeUser(self: *Session, tid: c_int, off: usize, val: u64) bool {
        _ = self;
        return ptrace(PTRACE_POKEUSER, tid, @ptrFromInt(@as(usize, @intCast(off))), @ptrFromInt(@as(usize, @intCast(val)))) == 0;
    }

    fn enabledWps(self: *Session, slots_out: *[4]*Wp) usize {
        var n: usize = 0;
        for (self.wps.items) |*wp| {
            if (!wp.enabled) continue;
            if (n >= 4) break;
            slots_out[n] = wp;
            n += 1;
        }
        return n;
    }

    /// Program DR0-3/DR7 on one thread from the enabled watchpoints (slot
    /// order = list order). Best effort: running threads may refuse the poke.
    fn applyWatchpointsFor(self: *Session, tid: c_int) void {
        var slots: [4]*Wp = undefined;
        const n = self.enabledWps(&slots);
        var specs: [4]WpSpec = undefined;
        for (0..4) |i| {
            const addr: u64 = if (i < n) slots[i].addr else 0;
            _ = self.pokeUser(tid, DR_OFF + i * 8, addr);
            if (i < n) {
                // The kernel rejects DR7 writes whose address is not aligned
                // to the watch length (EINVAL): shrink len to the alignment.
                var eff_len: u64 = slots[i].len;
                while (eff_len > 1 and slots[i].addr % eff_len != 0) eff_len /= 2;
                specs[i] = .{ .kind = slots[i].kind, .len = @intCast(eff_len) };
            }
        }
        _ = self.pokeUser(tid, DR_OFF + 7 * 8, dr7ForSpecs(specs[0..n]));
    }

    fn applyWatchpointsAll(self: *Session) void {
        if (self.tids.items.len > 0) {
            for (self.tids.items) |tid| self.applyWatchpointsFor(tid);
        } else if (self.pid > 0) {
            self.applyWatchpointsFor(self.pid);
        }
    }

    fn readWpValue(self: *Session, wp: *Wp) u64 {
        var buf: [8]u8 = @splat(0);
        if (!self.started or self.dead) return wp.last;
        if (!self.readMem(wp.addr, buf[0..wp.len])) return wp.last;
        return std.mem.readInt(u64, &buf, .little);
    }

    fn stoppedSig(status: c_int) ?c_int {
        if ((status & 0x7f) == 0x7f) return (status >> 8) & 0xff;
        return null;
    }

    fn refreshSlide(self: *Session) void {
        self.slide = 0;
        const path = std.fmt.allocPrint(self.alloc, "/proc/{d}/maps", .{self.pid}) catch return;
        const data = blk: {
            var f = std.Io.Dir.openFileAbsolute(self.io, path, .{}) catch return;
            defer f.close(self.io);
            var rbuf: [8192]u8 = undefined;
            var fr = f.readerStreaming(self.io, &rbuf);
            break :blk fr.interface.allocRemaining(self.alloc, .limited(1 << 20)) catch return;
        };
        defer self.alloc.free(data);
        // find first mapping whose pathname ends with the program path (or any
        // executable mapping of the main binary); slide = start - file_offset
        // for the mapping at offset 0, minus linked base.
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            // "<start>-<end> <perms> <off> <dev> <inode> <pathname>"
            const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
            const range = line[0..sp1];
            const fields = std.mem.tokenizeScalar(u8, line[sp1..], ' ');
            var it = fields;
            const perms = it.next() orelse continue;
            const off_s = it.next() orelse continue;
            const pathname = std.mem.trim(u8, it.rest(), " ");
            if (pathname.len == 0) continue;
            if (!std.mem.endsWith(u8, pathname, self.prog) and
                !std.mem.endsWith(u8, pathname, std.fs.path.basename(self.prog))) continue;
            if (perms.len < 3 or perms[2] != 'x') continue;
            const dash = std.mem.indexOfScalar(u8, range, '-') orelse continue;
            const start = std.fmt.parseInt(u64, range[0..dash], 16) catch continue;
            const off = std.fmt.parseInt(u64, off_s, 16) catch 0;
            const linked_base: u64 = blk: {
                if (self.bin) |*b| break :blk b.load_base;
                break :blk 0;
            };
            const base_at_off0 = start -% off;
            self.slide = base_at_off0 -% linked_base;
            for (self.bps.items) |*bp| bp.addr = bp.linked +% self.slide;
            return;
        }
    }

    fn toRuntime(self: *Session, linked: u64) u64 {
        return linked +% self.slide;
    }
    fn toLinked(self: *Session, runtime: u64) u64 {
        return runtime -% self.slide;
    }

    // -- breakpoints -----------------------------------------------------------
    fn bpInsert(self: *Session, bp: *Bp) bool {
        if (bp.installed) return true;
        const word = self.peekWord(bp.addr) orelse return false;
        bp.saved = word;
        const off: usize = @intCast(bp.addr & 7);
        if (!self.pokeWord(bp.addr, wordWithInt3(word, off))) return false;
        bp.installed = true;
        return true;
    }
    fn bpRemove(self: *Session, bp: *Bp) void {
        if (!bp.installed) return;
        _ = self.pokeWord(bp.addr, bp.saved);
        bp.installed = false;
    }
    fn reinstallAll(self: *Session) void {
        for (self.bps.items) |*bp| {
            if (bp.enabled and !bp.temp) _ = self.bpInsert(bp);
        }
    }
    fn bpAt(self: *Session, runtime: u64) ?*Bp {
        for (self.bps.items) |*bp| {
            if (bp.addr == runtime and (bp.enabled or bp.temp)) return bp;
        }
        return null;
    }

    // -- expression evaluation ---------------------------------------------------


    // ---- DWARF loclists / rnglists / line -----------------------------------
    // Loclist entries (DW_LLE_*) and range entries (DW_RLE_*) share the
    // same shape; with_expr distinguishes them. addrx resolves through the
    // .debug_addr entries parsed once per file.

    pub const ListEnt = struct { lo: u64, hi: u64, expr: []const u8 = &.{} };

    fn parseListEntries(self: *Session, bytes_in: []const u8, addr_size: usize, addrs: []const u64, with_expr: bool, is_rng: bool) ![]ListEnt {
        var entries: std.ArrayList(ListEnt) = .empty;
        errdefer entries.deinit(self.alloc);
        var pos: usize = 0;
        var base: u64 = 0;
        var guard: usize = 0;
        const rdAddrAt = struct {
            fn f(b: []const u8, p: usize, n: usize) ?u64 {
                if (p + n > b.len or n > 8) return null;
                var v: u64 = 0;
                for (b[p .. p + n], 0..) |byt, i| v |= @as(u64, byt) << @intCast(i * 8);
                return v;
            }
        }.f;
        const addrx = struct {
            fn f(list: []const u64, idx: u64) u64 {
                return if (idx < list.len) list[@intCast(idx)] else 0;
            }
        }.f;
        while (pos < bytes_in.len and guard < 100000) : (guard += 1) {
            const kind = bytes_in[pos];
            pos += 1;
            switch (kind) {
                0x00 => break, // end_of_list
                0x09 => { // GNU view pair: two uleb128, no entry
                    _ = readUleb(bytes_in, &pos) orelse break;
                    _ = readUleb(bytes_in, &pos) orelse break;
                },
                0x01 => { // base_addressx
                    const idx = readUleb(bytes_in, &pos) orelse break;
                    base = addrx(addrs, idx);
                },
                0x02 => { // startx_endx
                    const a = readUleb(bytes_in, &pos) orelse break;
                    const b = readUleb(bytes_in, &pos) orelse break;
                    const e = try self.readListExpr(bytes_in, &pos, with_expr);
                    try entries.append(self.alloc, .{ .lo = addrx(addrs, a), .hi = addrx(addrs, b), .expr = e });
                },
                0x03 => { // startx_length
                    const a = readUleb(bytes_in, &pos) orelse break;
                    const len = readUleb(bytes_in, &pos) orelse break;
                    const e = try self.readListExpr(bytes_in, &pos, with_expr);
                    const lo = addrx(addrs, a);
                    try entries.append(self.alloc, .{ .lo = lo, .hi = lo +% len, .expr = e });
                },
                0x04 => { // offset_pair
                    const o1 = readUleb(bytes_in, &pos) orelse break;
                    const o2 = readUleb(bytes_in, &pos) orelse break;
                    const e = try self.readListExpr(bytes_in, &pos, with_expr);
                    try entries.append(self.alloc, .{ .lo = base +% o1, .hi = base +% o2, .expr = e });
                },
                0x05 => {
                    if (is_rng) { // RLE_base_address
                        base = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                        pos += addr_size;
                    } else { // LLE_default_location
                        const e = try self.readListExpr(bytes_in, &pos, with_expr);
                        try entries.append(self.alloc, .{ .lo = base, .hi = std.math.maxInt(u64), .expr = e });
                    }
                },
                0x06 => {
                    if (is_rng) { // RLE_start_end
                        const lo = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                        pos += addr_size;
                        const hi = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                        pos += addr_size;
                        try entries.append(self.alloc, .{ .lo = lo, .hi = hi });
                    } else { // LLE_base_address
                        base = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                        pos += addr_size;
                    }
                },
                0x07 => {
                    if (is_rng) { // RLE_start_length
                        const lo = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                        pos += addr_size;
                        const len = readUleb(bytes_in, &pos) orelse break;
                        try entries.append(self.alloc, .{ .lo = lo, .hi = lo +% len });
                        continue;
                    }
                    // LLE_start_end
                    const lo = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                    pos += addr_size;
                    const hi = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                    pos += addr_size;
                    const e = try self.readListExpr(bytes_in, &pos, with_expr);
                    try entries.append(self.alloc, .{ .lo = lo, .hi = hi, .expr = e });
                },
                0x08 => { // start_length
                    const lo = rdAddrAt(bytes_in, pos, addr_size) orelse break;
                    pos += addr_size;
                    const len = readUleb(bytes_in, &pos) orelse break;
                    const e = try self.readListExpr(bytes_in, &pos, with_expr);
                    try entries.append(self.alloc, .{ .lo = lo, .hi = lo +% len, .expr = e });
                },
                else => break,
            }
        }
        return entries.toOwnedSlice(self.alloc);
    }

    fn readListExpr(self: *Session, bytes: []const u8, pos: *usize, with_expr: bool) ![]const u8 {
        if (!with_expr) return &.{};
        const n = readUleb(bytes, pos) orelse return &.{};
        if (n > 1_000_000 or pos.* + @as(usize, @intCast(n)) > bytes.len) return &.{};
        const s = bytes[pos.* .. pos.* + @as(usize, @intCast(n))];
        pos.* += @intCast(n);
        return try self.alloc.dupe(u8, s);
    }

    /// .debug_addr entries (after the 8-byte DWARF5 header), capped.
    fn dwarfAddrs(self: *Session) []const u64 {
        if (self.dwarf_addrs) |a| return a;
        var arr: std.ArrayList(u64) = .empty;
        const sec = self.dwarfSection(".debug_addr") orelse {
            self.dwarf_addrs = arr.toOwnedSlice(self.alloc) catch &.{};
            return self.dwarf_addrs.?;
        };
        const bin = &(self.bin orelse return &.{});
        const bytes = bin.data[@intCast(sec.off)..@intCast(sec.off + sec.size)];
        if (bytes.len >= 8) {
            const addr_size: usize = if (bytes[6] == 0) 8 else bytes[6];
            var p: usize = 8;
            while (p + addr_size <= bytes.len and arr.items.len < 100000) : (p += addr_size) {
                var v: u64 = 0;
                for (bytes[p .. p + addr_size], 0..) |b, i| v |= @as(u64, b) << @intCast(i * 8);
                arr.append(self.alloc, v) catch break;
            }
        }
        self.dwarf_addrs = arr.toOwnedSlice(self.alloc) catch &.{};
        return self.dwarf_addrs.?;
    }

    pub const LineRow = struct { addr: u64, file: []const u8, line: u32, seq: u32 = 0 };
    pub const LineFileEnt = struct { name: []const u8, dir: u64 };

    fn lineFullPath(self: *Session, files: []const LineFileEnt, dirs: []const []const u8, version: u16, file_idx: u64) []const u8 {
        const f = blk: {
            if (version >= 5) {
                if (file_idx < files.len) break :blk files[@intCast(file_idx)];
            } else if (file_idx >= 1 and file_idx <= files.len) {
                break :blk files[@intCast(file_idx - 1)];
            }
            break :blk null;
        } orelse return "";
        const fdir: []const u8 = blk: {
            if (version < 5 and f.dir == 0) break :blk "";
            const i = if (version >= 5) f.dir else f.dir - 1;
            break :blk if (i < dirs.len) dirs[@intCast(i)] else "";
        };
        if (fdir.len > 0 and f.name.len > 0 and f.name[0] != '/')
            return std.fmt.allocPrint(self.alloc, "{s}/{s}", .{ fdir, f.name }) catch f.name;
        return f.name;
    }

    fn parseDwarfLines(self: *Session) void {
        if (self.dwarf_lines_loaded) return;
        self.dwarf_lines_loaded = true;
        const bin = &(self.bin orelse return);
        const sec = self.dwarfSection(".debug_line") orelse return;
        const d = bin.data[@intCast(sec.off)..@intCast(sec.off + sec.size)];
        const str_s = self.dwarfSection(".debug_str");
        const line_str_s = self.dwarfSection(".debug_line_str");
        var rows: std.ArrayList(LineRow) = .empty;
        errdefer rows.deinit(self.alloc);
        var cu_pos: usize = 0;
        var cu_guard: usize = 0;
        while (cu_pos + 10 <= d.len and cu_guard < 4096) : (cu_guard += 1) {
            const unit_len: u64 = std.mem.readInt(u32, d[cu_pos..][0..4], .little);
            if (unit_len >= 0xfffffff0 or cu_pos + 4 + unit_len > d.len) break;
            const cu_end = cu_pos + 4 + @as(usize, @intCast(unit_len));
            const version = std.mem.readInt(u16, d[cu_pos + 4 ..][0..2], .little);
            var pos = cu_pos + 6;
            var addr_size: usize = 8;
            if (version >= 5) {
                if (pos + 8 > cu_end) break;
                addr_size = d[pos + 1];
                pos += 2; // addr_size, segment_size
            }
            const header_len: u64 = std.mem.readInt(u32, d[pos..][0..4], .little);
            pos += 4;
            const header_start = pos + @as(usize, @intCast(header_len));
            if (header_start > cu_end or pos + 6 > cu_end) break;
            const min_len = d[pos];
            const max_ops = d[pos + 1];
            _ = max_ops;
            const default_is_stmt = d[pos + 2];
            _ = default_is_stmt;
            const line_base: i8 = @bitCast(d[pos + 3]);
            const line_range = d[pos + 4];
            const opcode_base = d[pos + 5];
            pos += 6;
            if (pos + opcode_base - 1 > cu_end) break;
            pos += opcode_base - 1; // standard opcode lengths
            // directories
            var dirs: std.ArrayList([]const u8) = .empty;
            defer dirs.deinit(self.alloc);
            var files: std.ArrayList(LineFileEnt) = .empty;
            defer files.deinit(self.alloc);
            if (version >= 5) {
                const dir_fmt_count = readUleb(d, &pos) orelse break;
                var dir_forms: std.ArrayList(u64) = .empty;
                defer dir_forms.deinit(self.alloc);
                var fi: u64 = 0;
                while (fi < dir_fmt_count and fi < 16) : (fi += 1) {
                    const content_ty = readUleb(d, &pos) orelse break;
                    const form_ty = readUleb(d, &pos) orelse break;
                    _ = content_ty; // directories have one path field in practice; keep every form in order
                    dir_forms.append(self.alloc, form_ty) catch break;
                }
                const dir_count = readUleb(d, &pos) orelse break;
                var di: u64 = 0;
                while (di < dir_count and di < 10000) : (di += 1) {
                    var found: []const u8 = "";
                    for (dir_forms.items) |fm| {
                        const v = self.dwarfReadFormSimple(&dwarfSecsFor(self, str_s, line_str_s), fm, addr_size, &pos, d) orelse "";
                        if (fm == 0x08 or fm == 0x0e or fm == 0x1f or fm == 0x1a) found = v;
                    }
                    dirs.append(self.alloc, found) catch break;
                }
                const file_fmt_count = readUleb(d, &pos) orelse break;
                var file_forms: std.ArrayList(u64) = .empty;
                defer file_forms.deinit(self.alloc);
                var file_contents: std.ArrayList(u64) = .empty;
                defer file_contents.deinit(self.alloc);
                fi = 0;
                while (fi < file_fmt_count and fi < 16) : (fi += 1) {
                    const content_ty = readUleb(d, &pos) orelse break;
                    const form_ty = readUleb(d, &pos) orelse break;
                    file_forms.append(self.alloc, form_ty) catch break;
                    file_contents.append(self.alloc, content_ty) catch break;
                }
                const file_count = readUleb(d, &pos) orelse break;
                var fidx: u64 = 0;
                while (fidx < file_count and fidx < 100000) : (fidx += 1) {
                    var fname: []const u8 = "";
                    var fdir: u64 = 0;
                    for (file_forms.items, 0..) |fm, fmi| {
                        const v = self.dwarfReadFormSimple(&dwarfSecsFor(self, str_s, line_str_s), fm, addr_size, &pos, d) orelse "";
                        const content = if (fmi < file_contents.items.len) file_contents.items[fmi] else 0;
                        if (content == 1) fname = v; // DW_LNCT_path
                        if (content == 2) fdir = std.fmt.parseInt(u64, v, 10) catch fdir; // DW_LNCT_directory_index
                    }
                    files.append(self.alloc, .{ .name = fname, .dir = fdir }) catch break;
                }
            } else {
                // DWARF4: include directories (NUL strings), then file entries.
                while (pos < cu_end and header_start > pos) {
                    if (d[pos] == 0) {
                        pos += 1;
                        break;
                    }
                    const s = model.cstrAt(d, pos, d.len - pos) orelse break;
                    dirs.append(self.alloc, s) catch break;
                    pos += s.len + 1;
                }
                while (pos < cu_end and header_start > pos) {
                    if (d[pos] == 0) {
                        pos += 1;
                        break;
                    }
                    const s = model.cstrAt(d, pos, d.len - pos) orelse break;
                    pos += s.len + 1;
                    const dir_idx = readUleb(d, &pos) orelse break;
                    _ = readUleb(d, &pos) orelse break;
                    _ = readUleb(d, &pos) orelse break;
                    files.append(self.alloc, .{ .name = s, .dir = dir_idx }) catch break;
                }
            }
            pos = @max(pos, header_start);
            // state machine
            var addr: u64 = 0;
            var file_idx: u64 = if (version >= 5) 0 else 1;
            var line_no: i64 = 1;
            var op_guard: usize = 0;
            while (pos < cu_end and op_guard < 4_000_000) : (op_guard += 1) {
                const op = d[pos];
                pos += 1;
                if (op == 0) {
                    const len = readUleb(d, &pos) orelse break;
                    const ext_start = pos;
                    if (pos >= cu_end) break;
                    const ext = d[pos];
                    pos += 1;
                    switch (ext) {
                        1 => { // end_sequence
                            addr = 0;
                            line_no = 1;
                            file_idx = if (version >= 5) 0 else 1;
                        },
                        2 => { // set_address
                            if (pos + addr_size > cu_end) break;
                            var v: u64 = 0;
                            for (d[pos .. pos + addr_size], 0..) |b, i| v |= @as(u64, b) << @intCast(i * 8);
                            addr = v;
                            pos += addr_size;
                        },
                        else => {},
                    }
                    pos = @max(pos, ext_start + @as(usize, @intCast(len)));
                    continue;
                }
                if (op >= opcode_base) {
                    const adj = op - opcode_base;
                    const adv: u64 = @divTrunc(adj, line_range);
                    addr += adv * min_len;
                    line_no += @as(i64, line_base) + @rem(adj, line_range);
                    // emit row
                    const full = self.lineFullPath(files.items, dirs.items, version, file_idx);
                    rows.append(self.alloc, .{ .addr = addr, .file = full, .line = @intCast(@max(line_no, 0)), .seq = @intCast(rows.items.len) }) catch break;
                    continue;
                }
                switch (op) {
                    1 => { // copy
                        const full = self.lineFullPath(files.items, dirs.items, version, file_idx);
                        rows.append(self.alloc, .{ .addr = addr, .file = full, .line = @intCast(@max(line_no, 0)), .seq = @intCast(rows.items.len) }) catch break;
                    },
                    2 => { // advance_pc
                        const n = readUleb(d, &pos) orelse break;
                        addr += n * min_len;
                    },
                    3 => { // advance_line
                        const n = readSleb(d, &pos) orelse break;
                        line_no += n;
                    },
                    4 => file_idx = readUleb(d, &pos) orelse break,
                    5 => _ = readUleb(d, &pos) orelse break, // set_column
                    6 => {}, // negate_stmt
                    7 => {}, // set_basic_is_stmt
                    8, 9 => {}, // prologue_end / epilogue_begin
                    10 => _ = readUleb(d, &pos) orelse break, // set_isa
                    else => break,
                }
            }
            cu_pos = cu_end;
        }
        std.sort.block(LineRow, rows.items, {}, struct {
            fn lt(_: void, a: LineRow, b: LineRow) bool {
                if (a.addr != b.addr) return a.addr < b.addr;
                return a.seq < b.seq;
            }
        }.lt);
        self.dwarf_lines = rows.toOwnedSlice(self.alloc) catch &.{};
    }

    fn dwarfSecsFor(self: *Session, str_s: ?DwarfSec, line_str_s: ?DwarfSec) DwarfSecs {
        return .{
            .data = if (self.bin) |*b| b.data else &.{},
            .info = .{},
            .abbrev = .{},
            .debug_str = if (str_s) |s| .{ .off = s.off, .size = s.size } else .{},
            .debug_line_str = if (line_str_s) |s| .{ .off = s.off, .size = s.size } else .{},
        };
    }

    fn dwarfReadFormSimple(self: *Session, sec: *const DwarfSecs, form: u64, addr_size: usize, pos: *usize, bytes: []const u8) ?[]const u8 {
        // String-ish forms only; numeric forms return their decimal text alloc'd.
        const v = self.dwarfReadForm(sec, form, addr_size, 0, pos, bytes) orelse return null;
        if (v.str.len > 0) return v.str;
        return std.fmt.allocPrint(self.alloc, "{d}", .{v.u}) catch null;
    }

    fn lineAt(self: *Session, linked_addr: u64) ?LineRow {
        self.parseDwarfLines();
        var best: ?LineRow = null;
        for (self.dwarf_lines) |r| {
            if (r.addr == 0 or r.file.len == 0) continue;
            if (r.addr <= linked_addr) best = r else break;
        }
        if (best != null and best.?.addr == 0) return null;
        return best;
    }

    // ---- DWARF .debug_info (DWARF32, v4/v5) variable resolution -------------
    // Parses compile units lazily on first use. Records every
    // DW_TAG_variable / DW_TAG_formal_parameter DIE with its name, location
    // expression (DW_OP_fbreg / DW_OP_addr / DW_OP_regx), enclosing
    // subprogram range, and type size (DW_AT_byte_size via DW_AT_type).

    const LocKind = enum { none, fbreg, addr, regx };

    pub const LocVal = struct { kind: LocKind, off: i64, reg: u32 };

    fn parseLocExpr(bytes: []const u8, addr_size: usize) LocVal {
        const none: LocVal = .{ .kind = .none, .off = 0, .reg = 0 };
        if (bytes.len == 0) return none;
        var pos: usize = 0;
        // unwrap GNU_entry_value (0xf3, uleb len + inner expr) and nop (0x96)
        while (pos < bytes.len and (bytes[pos] == 0x96 or bytes[pos] == 0xf3)) {
            if (bytes[pos] == 0x96) {
                pos += 1;
                continue;
            }
            pos += 1;
            while (pos < bytes.len) : (pos += 1) {
                const b = bytes[pos];
                if (b & 0x80 == 0) break;
            }
            break;
        }
        if (pos >= bytes.len) return none;
        const op = bytes[pos];
        pos += 1;
        if (op == 0x03) { // DW_OP_addr
            if (pos + addr_size > bytes.len) return none;
            var v: u64 = 0;
            for (bytes[pos .. pos + addr_size], 0..) |b, i| v |= @as(u64, b) << @intCast(i * 8);
            return .{ .kind = .addr, .off = @bitCast(v), .reg = 0 };
        }
        if (op == 0x91) { // DW_OP_fbreg, sleb128
            var result: i64 = 0;
            var shift: u6 = 0;
            var size: u6 = 0;
            while (pos < bytes.len) : (pos += 1) {
                const b = bytes[pos];
                result |= @as(i64, b & 0x7f) << shift;
                shift += 7;
                size += 7;
                if (b & 0x80 == 0) {
                    if (size < 64 and (b & 0x40) != 0) result |= -(@as(i64, 1) << size);
                    break;
                }
            }
            return .{ .kind = .fbreg, .off = result, .reg = 0 };
        }
        if (op >= 0x50 and op <= 0x6f) return .{ .kind = .regx, .off = 0, .reg = op - 0x50 };
        return none;
    }

    pub const DwarfSec = struct { off: u64 = 0, size: u64 = 0 };

    fn dwarfSection(self: *Session, name: []const u8) ?DwarfSec {
        const bin = &(self.bin orelse return null);
        const d = bin.data;
        if (bin.format != .elf or d.len < 64 or d[4] != 2 or d[5] != 1) return null;
        const shoff = model.rd64(d, 0x28, .little) orelse return null;
        const shentsize = model.rd16(d, 0x3a, .little) orelse return null;
        const shnum = model.rd16(d, 0x3c, .little) orelse return null;
        const shstrndx = model.rd16(d, 0x3e, .little) orelse return null;
        if (shoff == 0 or shentsize < 64 or shnum == 0 or shnum > 4096 or shstrndx >= shnum) return null;
        const strsh = shoff + @as(u64, shstrndx) * shentsize;
        const stroff = model.rd64(d, @intCast(strsh + 24), .little) orelse return null;
        const strsize = model.rd64(d, @intCast(strsh + 32), .little) orelse return null;
        if (stroff + strsize > d.len) return null;
        var si: u64 = 0;
        while (si < shnum) : (si += 1) {
            const sh = shoff + si * shentsize;
            const nameoff = model.rd32(d, @intCast(sh), .little) orelse continue;
            if (nameoff >= strsize) continue;
            const sname = model.cstrAt(d, @intCast(stroff + nameoff), @intCast(strsize - nameoff)) orelse continue;
            if (std.mem.eql(u8, sname, name)) {
                const off = model.rd64(d, @intCast(sh + 24), .little) orelse continue;
                const size = model.rd64(d, @intCast(sh + 32), .little) orelse continue;
                if (off + size > d.len) continue;
                return .{ .off = off, .size = size };
            }
        }
        return null;
    }

    fn readUleb(bytes: []const u8, pos: *usize) ?u64 {
        var v: u64 = 0;
        var shift: u6 = 0;
        while (pos.* < bytes.len) : (pos.* += 1) {
            const b = bytes[pos.*];
            v |= @as(u64, b & 0x7f) << shift;
            shift += 7;
            if (b & 0x80 == 0) {
                pos.* += 1;
                return v;
            }
            if (shift >= 64) return null;
        }
        return null;
    }
    fn readSleb(bytes: []const u8, pos: *usize) ?i64 {
        var result: i64 = 0;
        var shift: u6 = 0;
        var size: u6 = 0;
        while (pos.* < bytes.len) : (pos.* += 1) {
            const b = bytes[pos.*];
            result |= @as(i64, b & 0x7f) << shift;
            shift += 7;
            size += 7;
            if (b & 0x80 == 0) {
                pos.* += 1;
                if (size < 64 and (b & 0x40) != 0) result |= -(@as(i64, 1) << size);
                return result;
            }
            if (shift >= 64) return null;
        }
        return null;
    }

    const FormVal = struct { u: u64 = 0, bytes: []const u8 = &.{}, str: []const u8 = &.{}, is_addr: bool = false };

    fn dwarfReadForm(self: *Session, sec: *const DwarfSecs, form: u64, addr_size: usize, implicit: i64, pos: *usize, bytes: []const u8) ?FormVal {
        const need = struct {
            fn f(bytes_in: []const u8, pos_in: *usize, n: usize) ?[]const u8 {
                if (pos_in.* + n > bytes_in.len) return null;
                const s = bytes_in[pos_in.* .. pos_in.* + n];
                pos_in.* += n;
                return s;
            }
        }.f;
        const rdU = struct {
            fn f(s_in: []const u8) u64 {
                var v: u64 = 0;
                for (s_in, 0..) |b, i| v |= @as(u64, b) << @intCast(i * 8);
                return v;
            }
        }.f;
        return switch (form) {
            0x01 => blk: { // addr
                const s = need(bytes, pos, addr_size) orelse return null;
                break :blk .{ .u = rdU(s), .is_addr = true };
            },
            0x03 => blk: {
                const lb = need(bytes, pos, 2) orelse return null;
                const n = rdU(lb);
                break :blk .{ .bytes = need(bytes, pos, @intCast(n)) orelse return null };
            },
            0x04 => blk: {
                const lb = need(bytes, pos, 4) orelse return null;
                const n = rdU(lb);
                if (n > 1_000_000) return null;
                break :blk .{ .bytes = need(bytes, pos, @intCast(n)) orelse return null };
            },
            0x05 => .{ .u = rdU(need(bytes, pos, 2) orelse return null) },
            0x06, 0x0e, 0x17, 0x1f => blk: { // data4/strp/sec_offset/line_strp
                const off = rdU(need(bytes, pos, 4) orelse return null);
                if (form == 0x0e or form == 0x1f) {
                    const base = if (form == 0x0e) sec.debug_str else sec.debug_line_str;
                    if (base.off + off >= sec.data.len) return .{ .u = off };
                    const s = model.cstrAt(sec.data, @intCast(base.off + off), @intCast(sec.data.len - @as(usize, @intCast(base.off + off)))) orelse return .{ .u = off };
                    break :blk .{ .u = off, .str = s };
                }
                break :blk .{ .u = off };
            },
            0x07 => .{ .u = rdU(need(bytes, pos, 8) orelse return null) },
            0x08 => blk: {
                const start = pos.*;
                while (pos.* < bytes.len and bytes[pos.*] != 0) pos.* += 1;
                if (pos.* >= bytes.len) return null;
                const s = bytes[start..pos.*];
                pos.* += 1;
                break :blk .{ .str = s };
            },
            0x09 => blk: {
                const n = readUleb(bytes, pos) orelse return null;
                if (n > 1_000_000) return null;
                break :blk .{ .bytes = need(bytes, pos, @intCast(n)) orelse return null };
            },
            0x0a => blk: {
                const lb = need(bytes, pos, 1) orelse return null;
                break :blk .{ .bytes = need(bytes, pos, @intCast(rdU(lb))) orelse return null };
            },
            0x0b, 0x0c => .{ .u = rdU(need(bytes, pos, 1) orelse return null) },
            0x0d => .{ .u = @bitCast(readSleb(bytes, pos) orelse return null) },
            0x0f, 0x15, 0x1a, 0x1b, 0x22, 0x23 => .{ .u = readUleb(bytes, pos) orelse return null }, // udata/ref_udata/strx/addrx/loclistx/rnglistx (value unused for strx here)
            0x10 => .{ .u = rdU(need(bytes, pos, 4) orelse return null) }, // ref_addr (DWARF32)
            0x11 => .{ .u = rdU(need(bytes, pos, 1) orelse return null) },
            0x12 => .{ .u = rdU(need(bytes, pos, 2) orelse return null) },
            0x13 => .{ .u = rdU(need(bytes, pos, 4) orelse return null) },
            0x14 => .{ .u = rdU(need(bytes, pos, 8) orelse return null) },
            0x16 => blk: { // indirect
                const inner = readUleb(bytes, pos) orelse return null;
                break :blk self.dwarfReadForm(sec, inner, addr_size, 0, pos, bytes) orelse return null;
            },
            0x18 => blk: { // exprloc
                const n = readUleb(bytes, pos) orelse return null;
                if (n > 1_000_000) return null;
                break :blk .{ .bytes = need(bytes, pos, @intCast(n)) orelse return null };
            },
            0x19 => .{ .u = 1 }, // flag_present
            0x1c => .{ .u = rdU(need(bytes, pos, 4) orelse return null) },
            0x1d => .{ .u = rdU(need(bytes, pos, 4) orelse return null) },
            0x1e => blk: {
                _ = need(bytes, pos, 16) orelse return null;
                break :blk .{};
            },
            0x20 => blk: {
                _ = need(bytes, pos, 8) orelse return null;
                break :blk .{};
            },
            0x21 => .{ .u = @bitCast(implicit) }, // implicit_const (value from abbrev)
            0x24 => .{ .u = rdU(need(bytes, pos, 8) orelse return null) },
            0x25, 0x29 => .{ .u = rdU(need(bytes, pos, 1) orelse return null) },
            0x26, 0x2a => .{ .u = rdU(need(bytes, pos, 2) orelse return null) },
            0x27, 0x2b => .{ .u = rdU(need(bytes, pos, 4) orelse return null) },
            0x28, 0x2c => .{ .u = rdU(need(bytes, pos, 8) orelse return null) },
            else => null,
        };
    }

    const DwarfSecs = struct {
        data: []const u8,
        info: DwarfSec,
        abbrev: DwarfSec,
        debug_str: DwarfSec,
        debug_line_str: DwarfSec,
    };

    const DwarfVar = struct {
        name: []const u8,
        kind: LocKind,
        off: i64,
        reg: u32,
        lo: u64,
        hi: u64,
        base_delta: i64 = 0,
        scopes: []const ListEnt = &.{},
        locs: []const ListEnt = &.{},
        size: u8 = 8,
        type_ref: u64 = 0,
    };

    fn parseDwarfVars(self: *Session) void {
        if (self.dwarf_loaded) return;
        self.dwarf_loaded = true;
        if (!self.dwarf_sizes_ready) {
            self.dwarf_sizes = std.AutoHashMap(u64, u8).init(self.alloc);
            self.dwarf_sizes_ready = true;
        }
        const bin = &(self.bin orelse return);
        const info_s = self.dwarfSection(".debug_info") orelse return;
        const abbrev_s = self.dwarfSection(".debug_abbrev") orelse return;
        var sec = DwarfSecs{
            .data = bin.data,
            .info = .{ .off = info_s.off, .size = info_s.size },
            .abbrev = .{ .off = abbrev_s.off, .size = abbrev_s.size },
            .debug_str = .{},
            .debug_line_str = .{},
        };
        if (self.dwarfSection(".debug_str")) |s| sec.debug_str = .{ .off = s.off, .size = s.size };
        if (self.dwarfSection(".debug_line_str")) |s| sec.debug_line_str = .{ .off = s.off, .size = s.size };
        const info = bin.data[@intCast(sec.info.off)..@intCast(sec.info.off + sec.info.size)];
        const abbrev_all = bin.data[@intCast(sec.abbrev.off)..@intCast(sec.abbrev.off + sec.abbrev.size)];

        const Scope = struct { spans: []const ListEnt, delta: i64 = 0 };
        const global_spans = [_]ListEnt{.{ .lo = 0, .hi = 0 }};
        var scopes: std.ArrayList(Scope) = .empty;
        defer scopes.deinit(self.alloc);

        var cu_pos: usize = 0;
        var cu_guard: usize = 0;
        while (cu_pos + 11 <= info.len and cu_guard < 4096) : (cu_guard += 1) {
            const unit_len: u64 = std.mem.readInt(u32, info[cu_pos..][0..4], .little);
            if (unit_len >= 0xfffffff0 or cu_pos + 4 + unit_len > info.len) break;
            const cu_end = cu_pos + 4 + @as(usize, @intCast(unit_len));
            const version = std.mem.readInt(u16, info[cu_pos + 4 ..][0..2], .little);
            var addr_size: usize = 8;
            var abbrev_off: u64 = 0;
            var p = cu_pos + 6;
            if (version >= 5) {
                if (p + 6 > cu_end) break;
                p += 1; // unit_type
                addr_size = info[p];
                p += 1;
                abbrev_off = std.mem.readInt(u32, info[p..][0..4], .little);
                p += 4;
            } else {
                if (p + 5 > cu_end) break;
                abbrev_off = std.mem.readInt(u32, info[p..][0..4], .little);
                p += 4;
                addr_size = info[p];
                p += 1;
            }
            if (addr_size == 0 or addr_size > 8 or abbrev_off >= abbrev_all.len) {
                cu_pos = cu_end;
                continue;
            }
            // abbrev table for this CU: code -> (tag, has_child, attrs)
            const AbbrevAttr = struct { attr: u64, form: u64, implicit: i64 };
            const Abbrev = struct { tag: u64, has_child: bool, attrs: []const AbbrevAttr };
            var table = std.AutoHashMap(u64, Abbrev).init(self.alloc);
            defer table.deinit();
            var ap: usize = @intCast(abbrev_off);
            var ab_guard: usize = 0;
            while (ap < abbrev_all.len and ab_guard < 100_000) : (ab_guard += 1) {
                const code = readUleb(abbrev_all, &ap) orelse break;
                if (code == 0) break;
                const tag = readUleb(abbrev_all, &ap) orelse break;
                if (ap >= abbrev_all.len) break;
                const has_child = abbrev_all[ap] != 0;
                ap += 1;
                var attrs: std.ArrayList(AbbrevAttr) = .empty;
                errdefer attrs.deinit(self.alloc);
                while (ap < abbrev_all.len) {
                    const at = readUleb(abbrev_all, &ap) orelse break;
                    const fm = readUleb(abbrev_all, &ap) orelse break;
                    if (at == 0 and fm == 0) break;
                    const ic: i64 = if (fm == 0x21) (readSleb(abbrev_all, &ap) orelse 0) else 0;
                    attrs.append(self.alloc, .{ .attr = at, .form = fm, .implicit = ic }) catch break;
                }
                const owned = attrs.toOwnedSlice(self.alloc) catch break;
                table.put(code, .{ .tag = tag, .has_child = has_child, .attrs = owned }) catch break;
            }

            scopes.clearRetainingCapacity();
            var cu_loc_base: u64 = 8;
            var cu_rng_base: u64 = 8;
            var depth: usize = 0;
            var pos = p;
            var die_guard: usize = 0;
            while (pos < cu_end and die_guard < 2_000_000) : (die_guard += 1) {
                const die_off = pos;
                const code = readUleb(info, &pos) orelse break;
                if (code == 0) {
                    if (depth > 0) depth -= 1;
                    continue;
                }
                const ab = table.get(code) orelse break;
                var name: ?[]const u8 = null;
                var loc_bytes: []const u8 = &.{};
                var type_ref: u64 = 0;
                var low_pc: u64 = 0;
                var high_pc: u64 = 0;
                var high_absolute = false;
                var byte_size: u64 = 0;
                var frame_delta: i64 = 0;
                var ranges_off: ?u64 = null;
                var loclist_off: ?u64 = null;
                var bad = false;
                for (ab.attrs) |a| {
                    const v = self.dwarfReadForm(&sec, a.form, addr_size, a.implicit, &pos, info) orelse {
                        bad = true;
                        break;
                    };
                    switch (a.attr) {
                        0x03 => name = v.str, // DW_AT_name
                        0x02 => { // DW_AT_location
                            if (a.form == 0x17 or a.form == 0x22) {
                                loclist_off = self.resolveListOffset(".debug_loclists", cu_loc_base, v.u, a.form);
                            } else loc_bytes = v.bytes;
                        },
                        0x55 => ranges_off = self.resolveListOffset(".debug_rnglists", cu_rng_base, v.u, a.form), // DW_AT_ranges
                        0x8c => cu_loc_base = v.u, // DW_AT_loclists_base
                        0x74 => cu_rng_base = v.u, // DW_AT_rnglists_base
                        0x49 => type_ref = v.u, // DW_AT_type
                        0x11 => low_pc = v.u, // DW_AT_low_pc
                        0x12 => {
                            high_pc = v.u;
                            high_absolute = v.is_addr;
                        },
                        0x0b => byte_size = v.u, // DW_AT_byte_size
                        0x40 => { // DW_AT_frame_base: DW_OP_call_frame_cfa (0x9c) -> CFA = rbp+16 at -O0 frames
                            if (v.bytes.len > 0 and v.bytes[0] == 0x9c) frame_delta = 16;
                        },
                        else => {},
                    }
                }
                if (bad) break;
                if (byte_size > 0 and byte_size <= 128) {
                    self.dwarf_sizes.put(@intCast(die_off), @intCast(byte_size)) catch {};
                }
                if (scopes.items.len > depth) scopes.shrinkRetainingCapacity(depth);
                const enclosing: Scope = if (depth > 0 and scopes.items.len >= depth) scopes.items[depth - 1] else .{ .spans = &global_spans, .delta = 0 };
                const own_hi: u64 = if (high_absolute) high_pc else low_pc +% high_pc;
                const own_spans: []const ListEnt = blk: {
                    if (ranges_off) |roff| {
                        const parsed = self.parseListAt(".debug_rnglists", roff, addr_size, false, true);
                        if (parsed.len > 0) break :blk parsed;
                    }
                    const single = self.alloc.alloc(ListEnt, 1) catch break :blk &global_spans;
                    single[0] = .{ .lo = low_pc, .hi = own_hi };
                    break :blk single;
                };
                const own = Scope{ .spans = own_spans, .delta = frame_delta };
                const is_var = ab.tag == 0x34 or ab.tag == 0x05;
                const is_sub = ab.tag == 0x2e;
                if (is_var and name != null) {
                    const loc = parseLocExpr(loc_bytes, addr_size);
                    const scope = if (is_sub) own else enclosing;
                    self.dwarf_vars.append(self.alloc, .{
                        .name = self.alloc.dupe(u8, name.?) catch name.?,
                        .kind = loc.kind,
                        .off = loc.off,
                        .reg = loc.reg,
                        .lo = if (scope.spans.len > 0) scope.spans[0].lo else 0,
                        .hi = if (scope.spans.len > 0) scope.spans[0].hi else 0,
                        .scopes = scope.spans,
                        .locs = if (loclist_off) |loff| self.parseListAt(".debug_loclists", loff, addr_size, true, false) else &.{},
                        .base_delta = if (is_sub) own.delta else enclosing.delta,
                        .type_ref = if (type_ref != 0) @as(u64, @intCast(cu_pos)) + type_ref else 0,
                    }) catch {};
                }
                if (ab.has_child) {
                    const frame = if (is_sub) own else enclosing;
                    while (scopes.items.len < depth) scopes.append(self.alloc, enclosing) catch break;
                    if (scopes.items.len == depth) scopes.append(self.alloc, frame) catch break;
                    depth += 1;
                }
            }
            cu_pos = cu_end;
        }
        // resolve type sizes now that every DIE offset is known
        for (self.dwarf_vars.items) |*v| {
            if (v.type_ref != 0) {
                if (self.dwarf_sizes.get(v.type_ref)) |sz| v.size = sz;
            }
        }
    }

    fn parseListAt(self: *Session, sec_name: []const u8, off: u64, addr_size: usize, with_expr: bool, is_rng: bool) []ListEnt {
        const bin = &(self.bin orelse return &.{});
        const sec = self.dwarfSection(sec_name) orelse return &.{};
        if (off >= sec.size) return &.{};
        const bytes = bin.data[@intCast(sec.off + off)..@intCast(sec.off + sec.size)];
        return self.parseListEntries(bytes, addr_size, self.dwarfAddrs(), with_expr, is_rng) catch &.{};
    }

    fn resolveListOffset(self: *Session, sec_name: []const u8, base: u64, val: u64, form: u64) ?u64 {
        const bin = &(self.bin orelse return null);
        const sec = self.dwarfSection(sec_name) orelse return null;
        const bytes = bin.data[@intCast(sec.off)..@intCast(sec.off + sec.size)];
        if (form == 0x17) return val; // sec_offset: absolute
        // loclistx/rnglistx: u32 offset in the offsets table at `base`
        const slot = base +% val *% 4;
        if (slot + 4 > bytes.len) return null;
        const rel: u64 = std.mem.readInt(u32, bytes[@intCast(slot)..][0..4], .little);
        const cand = base +% rel;
        if (cand < bytes.len and bytes[@intCast(cand)] <= 8) return cand;
        if (rel < bytes.len) return rel;
        return cand;
    }

    fn dwarfVarLocAt(self: *Session, v: *DwarfVar) LocVal {
        if (v.locs.len > 0) {
            var rip_linked: u64 = 0;
            if (self.started and !self.dead) {
                if (self.getRegs()) |r| rip_linked = self.toLinked(r.rip);
            }
            for (v.locs) |e| {
                if (rip_linked >= e.lo and rip_linked < e.hi) {
                    return parseLocExpr(e.expr, 8);
                }
            }
            // fall through to legacy description when no entry covers rip
            if (v.kind != .none) return .{ .kind = v.kind, .off = v.off, .reg = v.reg };
            return .{ .kind = .none, .off = 0, .reg = 0 };
        }
        return .{ .kind = v.kind, .off = v.off, .reg = v.reg };
    }

    fn dwarfFind(self: *Session, name: []const u8) ?*DwarfVar {
        self.parseDwarfVars();
        const rip_linked = blk: {
            if (self.started and !self.dead) {
                if (self.getRegs()) |r| break :blk self.toLinked(r.rip);
            }
            break :blk @as(u64, 0);
        };
        var fallback: ?*DwarfVar = null;
        for (self.dwarf_vars.items) |*v| {
            if (!std.mem.eql(u8, v.name, name)) continue;
            if (fallback == null) fallback = v;
            var in_scope = (v.lo == 0 and v.hi == 0) or (rip_linked >= v.lo and (v.hi == 0 or rip_linked < v.hi));
            if (v.scopes.len > 0) {
                in_scope = false;
                for (v.scopes) |sp| {
                    if ((sp.lo == 0 and sp.hi == 0) or (rip_linked >= sp.lo and rip_linked < sp.hi)) {
                        in_scope = true;
                        break;
                    }
                }
            }
            if (in_scope) return v;
        }
        return fallback;
    }

    /// Linked VA of a variable's storage, for break/watch/eval callers.
    /// fbreg needs a live frame; globals (DW_OP_addr) work pre-run.
    fn dwarfVarLinkedAddr(self: *Session, name: []const u8) ?u64 {
        const v = self.dwarfFind(name) orelse return null;
        const lv = self.dwarfVarLocAt(v);
        return switch (lv.kind) {
            .addr => @bitCast(lv.off),
            .fbreg => blk: {
                if (!self.started or self.dead) break :blk null;
                const r = self.getRegs() orelse break :blk null;
                const runtime: u64 = @bitCast(@as(i64, @bitCast(r.rbp)) +% v.base_delta +% lv.off);
                break :blk self.toLinked(runtime);
            },
            else => null,
        };
    }

    /// Live value of a variable (fbreg/addr read memory, regx reads the reg).
    fn dwarfVarValue(self: *Session, name: []const u8) ?u64 {
        const v = self.dwarfFind(name) orelse return null;
        if (!self.started or self.dead) return null;
        const lv = self.dwarfVarLocAt(v);
        return switch (lv.kind) {
            .addr => blk: {
                var buf: [8]u8 = @splat(0);
                const rt = self.toRuntime(@bitCast(lv.off));
                if (!self.readMem(rt, buf[0..v.size])) break :blk null;
                break :blk std.mem.readInt(u64, &buf, .little);
            },
            .fbreg => blk: {
                const r = self.getRegs() orelse break :blk null;
                const rt: u64 = @bitCast(@as(i64, @bitCast(r.rbp)) +% v.base_delta +% lv.off);
                var buf: [8]u8 = @splat(0);
                if (!self.readMem(rt, buf[0..v.size])) break :blk null;
                break :blk std.mem.readInt(u64, &buf, .little);
            },
            .regx => blk: {
                const names = [_][]const u8{ "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
                if (lv.reg >= names.len) break :blk null;
                const idx = regIndex(names[lv.reg]) orelse break :blk null;
                const r = self.getRegs() orelse break :blk null;
                break :blk regsGet(&r, idx);
            },
            .none => null,
        };
    }

    /// ELF64 (LE) symtab/dynsym lookup straight from the file bytes: the
    /// aire model carries functions/exports, but data symbols (the usual
    /// watchpoint targets) only live in the symbol tables. Returns the
    /// linked VA (st_value) or null. All offsets bounds-checked.
    fn elfSymbolVa(self: *Session, name: []const u8) ?u64 {
        const bin = &(self.bin orelse return null);
        const d = bin.data;
        if (bin.format != .elf or d.len < 64) return null;
        if (!std.mem.eql(u8, d[0..4], "\x7fELF") or d[4] != 2 or d[5] != 1) return null;
        const shoff = model.rd64(d, 0x28, .little) orelse return null;
        const shentsize = model.rd16(d, 0x3a, .little) orelse return null;
        const shnum = model.rd16(d, 0x3c, .little) orelse return null;
        if (shoff == 0 or shentsize < 64 or shnum == 0 or shnum > 4096) return null;
        const rd32at = struct {
            fn f(dd: []const u8, off: u64) ?u32 {
                if (off + 4 > dd.len) return null;
                return model.rd32(dd, @intCast(off), .little);
            }
        }.f;
        const rd64at = struct {
            fn f(dd: []const u8, off: u64) ?u64 {
                if (off + 8 > dd.len) return null;
                return model.rd64(dd, @intCast(off), .little);
            }
        }.f;
        var si: u64 = 0;
        while (si < shnum) : (si += 1) {
            const sh = shoff + si * shentsize;
            const shtype = rd32at(d, sh + 4) orelse continue;
            if (shtype != 2 and shtype != 11) continue; // SYMTAB / DYNSYM
            const symoff = rd64at(d, sh + 24) orelse continue;
            const symsize = rd64at(d, sh + 32) orelse continue;
            const link = rd32at(d, sh + 40) orelse continue;
            const entsize = rd64at(d, sh + 56) orelse continue;
            if (link >= shnum or entsize < 24 or entsize > 4096) continue;
            const strsh = shoff + @as(u64, link) * shentsize;
            const stroff = rd64at(d, strsh + 24) orelse continue;
            const strsize = rd64at(d, strsh + 32) orelse continue;
            if (symoff + symsize > d.len or stroff + strsize > d.len) continue;
            const count = symsize / entsize;
            if (count > 1_000_000) continue;
            var i: u64 = 0;
            while (i < count) : (i += 1) {
                const eo = symoff + i * entsize;
                const nameoff = rd32at(d, eo) orelse continue;
                if (nameoff == 0 or nameoff >= strsize) continue;
                const sname = model.cstrAt(d, @intCast(stroff + nameoff), @intCast(strsize - nameoff)) orelse continue;
                if (std.mem.eql(u8, sname, name)) {
                    const val = rd64at(d, eo + 8) orelse continue;
                    if (val != 0) return val;
                }
            }
        }
        return null;
    }

    fn lookupSymbol(self: *Session, name: []const u8) ?u64 {
        const b = &(self.bin orelse return null);
        for (b.functions) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.addr;
        }
        for (b.exports) |e| {
            if (e.name) |n| {
                if (std.mem.eql(u8, n, name)) return e.va;
            }
        }
        for (b.functions) |f| {
            if (std.mem.startsWith(u8, f.name, name)) return f.addr;
        }
        if (self.elfSymbolVa(name)) |v| return v;
        return self.dwarfVarLinkedAddr(name);
    }

    fn eval(self: *Session, expr_in: []const u8) ?u64 {
        const expr = std.mem.trim(u8, expr_in, " \t");
        if (expr.len == 0) return null;
        if (expr[0] == '*') {
            const a = self.eval(expr[1..]) orelse return null;
            if (!self.started or self.dead) return null;
            var buf: [8]u8 = undefined;
            if (!self.readMem(a, &buf)) return null;
            return std.mem.readInt(u64, &buf, .little);
        }
        if (expr[0] == '$') {
            if (!self.started or self.dead) return null;
            const r = self.getRegs() orelse return null;
            const idx = regIndex(expr[1..]) orelse return null;
            return regsGet(&r, idx);
        }
        if (std.mem.eql(u8, expr, "main")) {
            if (self.lookupSymbol("main")) |a| return a;
            if (self.bin) |*b| return b.entrypoint;
            return null;
        }
        if (std.fmt.parseInt(u64, expr, 0)) |v| return v else |_| {}
        if (std.fmt.parseInt(i64, expr, 0)) |v| return @bitCast(v) else |_| {}
        if (self.lookupSymbol(expr)) |a| return a;
        // $pc / $rip relative offsets like "$pc+0x10" handled by caller splits
        return null;
    }

    /// eval with a single trailing +N / -N term (gdb-style $pc+16, sym+0x20).
    fn evalPlus(self: *Session, expr_in: []const u8) ?u64 {
        const expr = std.mem.trim(u8, expr_in, " \t");
        // find last + or - that is not at position 0 and not part of 0x
        var i: usize = expr.len;
        while (i > 1) {
            i -= 1;
            const c = expr[i];
            if ((c == '+' or c == '-') and expr[i - 1] != 'x' and expr[i - 1] != 'X') {
                const lhs = self.eval(expr[0..i]) orelse return null;
                const rhs = std.fmt.parseInt(u64, std.mem.trim(u8, expr[i + 1 ..], " "), 0) catch return null;
                return if (c == '+') lhs +% rhs else lhs -% rhs;
            }
        }
        return self.eval(expr);
    }

    fn symName(self: *Session, runtime: u64) ?[]const u8 {
        const b = &(self.bin orelse return null);
        const linked = self.toLinked(runtime);
        var best: ?[]const u8 = null;
        var best_addr: u64 = 0;
        for (b.functions) |f| {
            if (linked >= f.addr and (best == null or f.addr >= best_addr)) {
                best = f.name;
                best_addr = f.addr;
            }
        }
        return best;
    }

    fn showInsn(self: *Session, addr: u64, count: usize) void {
        if (!self.started or self.dead) {
            // fall back to static bytes when the inferior is not live
            if (self.bin) |*b| {
                const insns = @import("disasm.zig").disasmRange(self.alloc, b, addr, 64, count) catch {
                    self.printf("0x{x}: (no bytes)\n", .{addr});
                    return;
                };
                defer {
                    for (insns) |ins| {
                        self.alloc.free(ins.mnemonic);
                        self.alloc.free(ins.operands);
                        self.alloc.free(ins.bytes_hex);
                    }
                    self.alloc.free(insns);
                }
                for (insns) |ins| {
                    if (ins.addr == addr) self.printf("=> 0x{x}:\t{s}\t{s}\n", .{ ins.addr, ins.mnemonic, ins.operands }) else
                        self.printf("   0x{x}:\t{s}\t{s}\n", .{ ins.addr, ins.mnemonic, ins.operands });
                }
                return;
            }
            self.printf("0x{x}: (not running)\n", .{addr});
            return;
        }
        var buf: [128]u8 = undefined;
        if (!self.readMem(addr, &buf)) {
            self.printf("0x{x}: (unreadable)\n", .{addr});
            return;
        }
        const insns = disasmLive(self.alloc, &buf, addr, count) catch {
            self.printf("0x{x}: (decode failed)\n", .{addr});
            return;
        };
        defer {
            for (insns) |ins| {
                self.alloc.free(ins.mnemonic);
                self.alloc.free(ins.operands);
            }
            self.alloc.free(insns);
        }
        if (self.getRegs()) |r| {
            for (insns) |ins| {
                const mark = if (ins.addr == r.rip) "=>" else "  ";
                const sym = self.symName(ins.addr);
                if (sym) |s| self.printf("{s} 0x{x} <{s}>:\t{s}\t{s}\n", .{ mark, ins.addr, s, ins.mnemonic, ins.operands }) else
                    self.printf("{s} 0x{x}:\t{s}\t{s}\n", .{ mark, ins.addr, ins.mnemonic, ins.operands });
            }
        } else {
            for (insns) |ins| self.printf("0x{x}:\t{s}\t{s}\n", .{ ins.addr, ins.mnemonic, ins.operands });
        }
    }

    fn printStop(self: *Session, what: []const u8) void {
        if (self.dead) {
            self.printf("[{s} exited with code {d}]\n", .{ what, self.exit_code });
            return;
        }
        if (self.getRegs()) |r| {
            const sym = self.symName(r.rip);
            if (sym) |s| self.printf("Thread 1 \"{s}\" ({s}) at 0x{x} <{s}>\n", .{ self.prog, what, r.rip, s }) else
                self.printf("Thread 1 \"{s}\" ({s}) at 0x{x}\n", .{ self.prog, what, r.rip });
            if (self.lineAt(self.toLinked(r.rip))) |row| {
                self.printf("  {s}:{d}\n", .{ row.file, row.line });
            }
            self.showInsn(r.rip, 3);
        } else {
            self.printf("[{s}]\n", .{what});
        }
    }

    // -- run control -------------------------------------------------------------
    fn startInferior(self: *Session) !void {
        if (self.prog.len == 0) {
            self.out("No program loaded. Use `file <path>`.\n");
            return error.NotRunning;
        }
        if (self.started and !self.dead) {
            self.out("Inferior already running. `kill` first.\n");
            return error.NotRunning;
        }
        // breakpoints survive a (re)start: pending ones get slide-adjusted+inserted after exec
        for (self.bps.items) |*bp| bp.installed = false;
        const pid = fork();
        if (pid < 0) return error.Io;
        if (pid == 0) {
            if (ptrace(PTRACE_TRACEME, 0, null, null) != 0) _exit(127);
            _ = raise(SIGSTOP);
            // build argv: [prog, args..., NULL]
            var argv = std.ArrayList(?[*:0]const u8).empty;
            const a = std.heap.page_allocator;
            argv.append(a, zCopy(a, self.prog) catch _exit(127)) catch _exit(127);
            // prog_args are alloc-owned slices but need NUL copies:
            var owned = std.ArrayList([*:0]const u8).empty;
            for (self.prog_args) |arg| {
                const z = zCopy(a, arg) catch _exit(127);
                owned.append(a, z) catch _exit(127);
                argv.append(a, z) catch _exit(127);
            }
            argv.append(a, null) catch _exit(127);
            _ = execvp(zCopy(a, self.prog) catch _exit(127), argv.items.ptr);
            _exit(127);
        }
        self.pid = pid;
        self.started = true;
        self.dead = false;
        _ = waitpid(self.pid, &self.last_status, 0); // pre-exec SIGSTOP
        _ = ptrace(PTRACE_SETOPTIONS, self.pid, null, @ptrFromInt(@as(usize, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC)));
        _ = ptrace(PTRACE_CONT, self.pid, null, null);
        _ = waitpid(self.pid, &self.last_status, 0); // exec SIGTRAP: now in the new image
        self.tids.clearRetainingCapacity();
        self.addTid(self.pid);
        self.current_tid = self.pid;
        self.refreshSlide();
        for (self.wps.items) |*wp| wp.addr = wp.linked +% self.slide;
        self.reinstallAll();
        self.applyWatchpointsFor(self.pid);
        const r = self.getRegs();
        if (r) |regs| self.showInsn(regs.rip, 3);
    }

    /// Wait for the next stop from ANY traced thread. Clone/fork events and
    /// non-main thread exits are handled inline (child is continued, loop
    /// keeps waiting); the stop that ends the loop belongs to `current_tid`.
    fn waitEvent(self: *Session) enum { stop, exited, signalled } {
        while (true) {
            const status = self.waitStop() orelse {
                self.dead = true;
                return .exited;
            };
            const tid = self.last_tid;
            if ((status & 0x7f) == 0) { // exited
                const code = (status >> 8) & 0xff;
                if (tid == self.pid) {
                    self.dead = true;
                    self.exit_code = code;
                    self.removeTid(tid);
                    self.printf("[Inferior {d} exited with code {d}]\n", .{ self.pid, code });
                    return .exited;
                }
                self.printf("[Thread {d} exited]\n", .{tid});
                self.removeTid(tid);
                continue;
            }
            if ((status & 0x7f) == 0x7f) { // stopped
                const event = (status >> 16) & 0xffff;
                if (event == PTRACE_EVENT_CLONE or event == PTRACE_EVENT_FORK or event == PTRACE_EVENT_VFORK) {
                    var msg: c_ulong = 0;
                    _ = ptrace(PTRACE_GETEVENTMSG, tid, null, @ptrCast(&msg));
                    const new_tid: c_int = @intCast(msg);
                    self.addTid(new_tid);
                    self.printf("[New thread {d}]\n", .{new_tid});
                    _ = ptrace(PTRACE_CONT, new_tid, null, null);
                    continue;
                }
                if (event == PTRACE_EVENT_EXEC) {
                    _ = ptrace(PTRACE_CONT, tid, null, null);
                    continue;
                }
                self.current_tid = tid;
                const sig = (status >> 8) & 0xff;
                if (sig == SIGTRAP) {
                    if (self.getRegs()) |regs0| {
                        var r = regs0;
                        const hit = r.rip -% 1;
                        if (self.bpAt(hit)) |bp| {
                            r.rip = hit;
                            _ = self.setRegs(&r);
                            self.bpRemove(bp);
                            const was_temp = bp.temp;
                            const id = bp.id;
                            if (was_temp) {
                                for (self.bps.items, 0..) |*bb, idx| {
                                    if (bb.id == id) {
                                        _ = self.bps.swapRemove(idx);
                                        break;
                                    }
                                }
                            }
                            self.applyWatchpointsFor(tid);
                            self.printf("Thread {d} breakpoint {d}, ", .{ tid, id });
                            self.printStop("breakpoint hit");
                            return .stop;
                        }
                    }
                    if (self.peekUser(tid, DR_OFF + 6 * 8)) |dr6| {
                        var slots: [4]*Wp = undefined;
                        const n = self.enabledWps(&slots);
                        for (0..n) |slot| {
                            if ((dr6 >> @intCast(slot)) & 1 == 1) {
                                const wp = slots[slot];
                                const newval = self.readWpValue(wp);
                                if (wp.kind == .read) {
                                    self.printf("Hardware watchpoint {d}: read at 0x{x} (value 0x{x})\n", .{ wp.id, wp.addr, newval });
                                } else {
                                    self.printf("Hardware watchpoint {d}: {s} at 0x{x} old=0x{x} new=0x{x}\n", .{ wp.id, @tagName(wp.kind), wp.addr, wp.last, newval });
                                }
                                wp.last = newval;
                                _ = self.pokeUser(tid, DR_OFF + 6 * 8, 0);
                                self.applyWatchpointsFor(tid);
                                self.printStop("watchpoint hit");
                                return .stop;
                            }
                        }
                    }
                    self.applyWatchpointsFor(tid);
                    self.printStop("trap");
                    return .stop;
                }
                if (sig == SIGSTOP) {
                    // clone-child initial stop already continued above; a bare
                    // SIGSTOP on the main thread is an attach stop.
                    self.printStop("stopped");
                    return .stop;
                }
                const names = [_][]const u8{ "", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM" };
                const nm = if (sig >= 0 and @as(usize, @intCast(sig)) < names.len) names[@intCast(sig)] else "signal";
                self.applyWatchpointsFor(tid);
                self.printf("Thread {d} received signal {s} ({d}).\n", .{ tid, nm, sig });
                self.printStop("stopped");
                return .stop;
            }
            // killed by a signal
            const sig = status & 0x7f;
            if (tid == self.pid) {
                self.dead = true;
                self.exit_code = sig;
                self.printf("[Inferior killed by signal {d}]\n", .{sig});
                return .signalled;
            }
            self.printf("[Thread {d} killed by signal {d}]\n", .{ tid, sig });
            self.removeTid(tid);
            continue;
        }
    }

    fn stepOverCurrentBp(self: *Session) bool {
        return self.stepOverTidBp(self.curPid());
    }

    fn stepOverTidBp(self: *Session, me: c_int) bool {
        const r0 = self.getRegsFor(me) orelse return false;
        var r = r0;
        _ = &r;
        const bp = self.bpAt(r.rip) orelse return false;
        self.bpRemove(bp);
        _ = ptrace(PTRACE_SINGLESTEP, me, null, null);
        while (true) {
            const st = self.waitStop() orelse break;
            if (self.last_tid == me) break;
            if ((st & 0x7f) == 0x7f and ((st >> 16) & 0xffff) == 0) {
                _ = ptrace(PTRACE_CONT, self.last_tid, null, null);
            }
            if ((st & 0x7f) == 0) self.removeTid(self.last_tid);
        }
        self.reinstallAll();
        return true;
    }

    fn cont(self: *Session) void {
        if (!self.live()) return;
        if (self.tids.items.len > 0) {
            const snapshot = self.alloc.dupe(c_int, self.tids.items) catch &.{};
            defer if (snapshot.len > 0) self.alloc.free(snapshot);
            for (snapshot) |tid| _ = self.stepOverTidBp(tid);
        } else {
            _ = self.stepOverCurrentBp();
        }
        self.reinstallAll();
        self.applyWatchpointsAll();
        if (self.tids.items.len > 0) {
            for (self.tids.items) |tid| {
                _ = ptrace(PTRACE_CONT, tid, null, @ptrFromInt(@as(usize, 0)));
            }
        } else {
            _ = ptrace(PTRACE_CONT, self.curPid(), null, @ptrFromInt(@as(usize, 0)));
        }
        _ = self.waitEvent();
    }

    fn reinstallAllButCurrent(self: *Session) void {
        // the bp we just hit was already removed; everything else goes back in
        self.reinstallAll();
    }

    fn live(self: *Session) bool {
        if (!self.started or self.dead) {
            self.out("The program is not being run.\n");
            return false;
        }
        return true;
    }

    fn stepi(self: *Session) void {
        if (!self.live()) return;
        if (self.stepOverCurrentBp()) {
            self.printStop("stepped over breakpoint");
            return;
        }
        self.applyWatchpointsFor(self.curPid());
        _ = ptrace(PTRACE_SINGLESTEP, self.curPid(), null, null);
        _ = self.waitEvent();
    }

    fn nexti(self: *Session) void {
        if (!self.live()) return;
        const r = self.getRegs() orelse return;
        var buf: [32]u8 = undefined;
        if (!self.readMem(r.rip, &buf)) {
            self.stepi();
            return;
        }
        const insns = disasmLive(self.alloc, &buf, r.rip, 1) catch {
            self.stepi();
            return;
        };
        defer {
            for (insns) |ins| {
                self.alloc.free(ins.mnemonic);
                self.alloc.free(ins.operands);
            }
            self.alloc.free(insns);
        }
        if (insns.len == 0) {
            self.stepi();
            return;
        }
        const ins = insns[0];
        const is_call = std.mem.eql(u8, ins.mnemonic, "call") or std.mem.startsWith(u8, ins.mnemonic, "call ");
        if (is_call) {
            const after = r.rip + ins.size;
            const bp = Bp{ .id = self.next_bp, .linked = self.toLinked(after), .addr = after, .enabled = true, .temp = true };
            self.next_bp += 1;
            self.bps.append(self.alloc, bp) catch return;
            const bp_ptr = &self.bps.items[self.bps.items.len - 1];
            _ = self.bpInsert(bp_ptr);
            _ = ptrace(PTRACE_CONT, self.pid, null, null);
            _ = self.waitEvent();
            // permanent bps back in if waitEvent removed the temp
            self.reinstallAll();
            return;
        }
        self.stepi();
    }

    fn finish(self: *Session) void {
        if (!self.live()) return;
        const r = self.getRegs() orelse return;
        var retbuf: [8]u8 = undefined;
        if (!self.readMem(r.rsp, &retbuf)) {
            self.out("Cannot read return address.\n");
            return;
        }
        const ret: u64 = std.mem.readInt(u64, &retbuf, .little);
        const bp = Bp{ .id = self.next_bp, .linked = self.toLinked(ret), .addr = ret, .enabled = true, .temp = true };
        self.next_bp += 1;
        self.bps.append(self.alloc, bp) catch return;
        _ = self.bpInsert(&self.bps.items[self.bps.items.len - 1]);
        _ = ptrace(PTRACE_CONT, self.pid, null, null);
        _ = self.waitEvent();
        self.reinstallAll();
    }

    fn killInferior(self: *Session) void {
        if (self.pid > 0 and self.started and !self.dead) {
            for (self.bps.items) |*bp| self.bpRemove(bp);
            _ = kill(self.pid, SIGKILL);
            var st: c_int = 0;
            while (waitpid(-1, &st, __WALL) > 0) {}
        }
        self.tids.clearRetainingCapacity();
        self.current_tid = 0;
        self.dead = true;
        self.started = false;
        self.pid = 0;
        self.out("[Inferior killed]\n");
    }

    // -- commands ---------------------------------------------------------------
    fn loadFile(self: *Session, path: []const u8) void {
        var bin = fmt_mod.openFile(self.io, self.alloc, path) catch |err| {
            self.printf("Cannot open {s}: {s}\n", .{ path, @errorName(err) });
            return;
        };
        core.applySidecar(self.alloc, self.io, &bin) catch {};
        self.bin = bin;
        self.prog = self.alloc.dupe(u8, path) catch path;
        self.bps.clearRetainingCapacity();
        self.wps.clearRetainingCapacity();
        self.dwarf_vars.clearRetainingCapacity();
        self.dwarf_loaded = false;
        self.next_bp = 1;
        self.printf("Reading symbols from {s}...\n", .{path});
        self.printf("aire dbg: {s}: {s} {s}, entry 0x{x}\n", .{ path, @tagName(bin.format), bin.arch.name(), bin.entrypoint });
    }

    fn listThreads(self: *Session) void {
        if (!self.started or self.dead) {
            self.out("The program is not being run.\n");
            return;
        }
        self.printf("{s:>3} {s:>8}  {s}\n", .{ "Id", "Thread", "State" });
        for (self.tids.items, 0..) |tid, i| {
            const mark: []const u8 = if (tid == self.curPid()) "*" else " ";
            const id: usize = i + 1;
            if (self.getRegsFor(tid)) |r| {
                if (self.symName(r.rip)) |sym|
                    self.printf("{s}{d:<3} {d:<8} at 0x{x} <{s}>\n", .{ mark, id, tid, r.rip, sym })
                else
                    self.printf("{s}{d:<3} {d:<8} at 0x{x}\n", .{ mark, id, tid, r.rip });
            } else {
                self.printf("{s}{d:<3} {d:<8} running\n", .{ mark, id, tid });
            }
        }
    }

    fn switchThread(self: *Session, rest: []const u8) void {
        const text = std.mem.trim(u8, rest, " \t");
        if (text.len == 0 or std.mem.eql(u8, text, "info")) {
            self.listThreads();
            return;
        }
        // accept gdb-style ids (index in `info threads`) or raw tids
        const want = std.fmt.parseInt(c_int, text, 0) catch {
            self.printf("Bad thread id \"{s}\".\n", .{text});
            return;
        };
        var tid: c_int = want;
        if (want > 0 and @as(usize, @intCast(want)) <= self.tids.items.len and !tidListContains(&self.tids, want)) {
            tid = self.tids.items[@intCast(want - 1)];
        }
        if (!tidListContains(&self.tids, tid)) {
            self.printf("No thread {d}.\n", .{want});
            return;
        }
        if (tid == self.curPid()) {
            self.printf("Already on thread {d}.\n", .{tid});
            return;
        }
        // The thread is already traced (clone-followed), so ATTACH is wrong:
        // ask the kernel to interrupt it, poll briefly, then tgkill SIGSTOP.
        // Convert seize-mode: detach (attach-mode tracees cannot be seized
        // or interrupted), seize with the same trace options, then interrupt.
        _ = ptrace(PTRACE_DETACH, tid, null, @ptrFromInt(@as(usize, 0)));
        _ = ptrace(PTRACE_SEIZE, tid, null, @ptrFromInt(@as(usize, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC)));
        _ = ptrace(PTRACE_INTERRUPT, tid, null, null);
        var stopped = false;
        var tries: usize = 0;
        while (tries < 200 and !stopped) : (tries += 1) {
            var st: c_int = 0;
            const r = waitpid(tid, &st, __WALL | 1); // WNOHANG
            if (r == tid) {
                stopped = true;
                self.last_tid = tid;
                self.last_status = st;
            } else {
                var ts = std.c.timespec{ .sec = 0, .nsec = 1000000 };
                _ = std.c.nanosleep(&ts, null);
            }
        }
        if (!stopped) {
            _ = syscall(SYS_TGKILL, self.pid, tid, SIGSTOP);
            var tries2: usize = 0;
            while (tries2 < 200 and !stopped) : (tries2 += 1) {
                var st: c_int = 0;
                const r = waitpid(tid, &st, __WALL | 1);
                if (r == tid) {
                    stopped = true;
                    self.last_tid = tid;
                    self.last_status = st;
                } else {
                    var ts = std.c.timespec{ .sec = 0, .nsec = 1000000 };
                    _ = std.c.nanosleep(&ts, null);
                }
            }
            if (!stopped) {
                self.printf("Cannot stop thread {d}; staying on thread {d}.\n", .{ tid, self.curPid() });
                _ = ptrace(PTRACE_CONT, tid, null, null);
                return;
            }
        }
        self.current_tid = tid;
        self.printf("Switched to thread {d}.\n", .{tid});
        self.printStop("thread switched");
    }

    fn wpById(self: *Session, id_s: []const u8) ?*Wp {
        const id = std.fmt.parseInt(u32, std.mem.trim(u8, id_s, " "), 10) catch return null;
        for (self.wps.items) |*wp| {
            if (wp.id == id) return wp;
        }
        return null;
    }

    fn cmdWatch(self: *Session, rest_in: []const u8, kind: WpKind) void {
        var rest = std.mem.trim(u8, rest_in, " \t");
        if (std.mem.startsWith(u8, rest, "*(")) {
            if (std.mem.indexOfScalar(u8, rest, ')')) |close| {
                rest = std.mem.trim(u8, rest[close + 1 ..], " \t");
            }
        }
        var kw: WpKind = kind;
        var expr = rest;
        var toks = std.mem.tokenizeScalar(u8, rest, ' ');
        if (toks.next()) |f| {
            if (std.mem.eql(u8, f, "write")) kw = .write else if (std.mem.eql(u8, f, "read")) kw = .read else if (std.mem.eql(u8, f, "access")) kw = .access;
            if (std.mem.eql(u8, f, "write") or std.mem.eql(u8, f, "read") or std.mem.eql(u8, f, "access")) {
                expr = std.mem.trim(u8, rest[f.len..], " \t");
            }
        }
        if (expr.len == 0) {
            self.out("Argument required (address or symbol).\n");
            return;
        }
        var enabled_count: usize = 0;
        for (self.wps.items) |wp| {
            if (wp.enabled) enabled_count += 1;
        }
        if (enabled_count >= 4) {
            self.out("Only 4 hardware watchpoints supported (DR0-DR3).\n");
            return;
        }
        const linked = self.evalPlus(expr) orelse {
            self.printf("Cannot watch \"{s}\".\n", .{expr});
            return;
        };
        const runtime = if (expr.len > 0 and expr[0] == '$') linked else self.toRuntime(linked);
        var wlen: u8 = 8;
        if (self.dwarfFind(expr)) |dv| {
            if (dv.size > 0) wlen = dv.size;
        }
        const wp = Wp{ .id = self.next_bp, .linked = linked, .addr = runtime, .kind = kw, .len = wlen };
        self.next_bp += 1;
        self.wps.append(self.alloc, wp) catch return;
        const stored = &self.wps.items[self.wps.items.len - 1];
        if (self.started and !self.dead) {
            stored.last = self.readWpValue(stored);
            self.applyWatchpointsFor(self.curPid());
        }
        self.printf("Hardware watchpoint {d}: {s} at 0x{x} (len {d})\n", .{ stored.id, @tagName(kw), stored.addr, stored.len });
    }

    fn cmdBreak(self: *Session, rest: []const u8, temp: bool) void {
        const text = std.mem.trim(u8, rest, " \t");
        if (text.len == 0) {
            self.out("Argument required (address or symbol).\n");
            return;
        }
        // optional leading '*' (gdb: break *0xaddr)
        const no_star = if (text[0] == '*') std.mem.trim(u8, text[1..], " ") else text;
        const addr = self.evalPlus(no_star) orelse {
            self.printf("Function \"{s}\" not defined.\n", .{text});
            return;
        };
        const runtime = if (self.started and !self.dead) self.toRuntime(addr) else addr;
        const bp = Bp{ .id = self.next_bp, .linked = addr, .addr = runtime, .enabled = true, .temp = temp };
        self.next_bp += 1;
        self.bps.append(self.alloc, bp) catch return;
        const bp_ptr = &self.bps.items[self.bps.items.len - 1];
        if (self.started and !self.dead) _ = self.bpInsert(bp_ptr);
        self.printf("Breakpoint {d} at 0x{x}\n", .{ bp_ptr.id, bp_ptr.addr });
    }

    fn listWatchpoints(self: *Session) void {
        if (self.wps.items.len == 0) return;
        self.out("Hardware watchpoints:\n");
        self.printf("{s:>3} {s:>4} {s:>8}  {s}\n", .{ "Num", "Enb", "Addr", "What" });
        for (self.wps.items) |wp| {
            const enb: []const u8 = if (wp.enabled) "y" else "n";
            if (self.symName(wp.addr)) |sym|
                self.printf("{d:>3} {s:>4} 0x{x:<8} {s} watch at {s} (len 8)\n", .{ wp.id, enb, wp.addr, @tagName(wp.kind), sym })
            else
                self.printf("{d:>3} {s:>4} 0x{x:<8} {s} watch at *0x{x} (len 8)\n", .{ wp.id, enb, wp.addr, @tagName(wp.kind), wp.linked });
        }
    }

    fn listBps(self: *Session) void {
        self.printf("{s:>3} {s:>4} {s:>8}  {s}\n", .{ "Num", "Enb", "Addr", "What" });
        for (self.bps.items) |bp| {
            const enb: []const u8 = if (bp.temp) "n/a" else if (bp.enabled) "y" else "n";
            if (self.symName(bp.addr)) |s|
                self.printf("{d:>3} {s:>4} 0x{x:<8} {s} at 0x{x}\n", .{ bp.id, enb, bp.addr, s, bp.linked })
            else
                self.printf("{d:>3} {s:>4} 0x{x:<8} *0x{x}\n", .{ bp.id, enb, bp.addr, bp.linked });
        }
        self.listWatchpoints();
    }

    fn bpById(self: *Session, id_s: []const u8) ?*Bp {
        const id = std.fmt.parseInt(u32, std.mem.trim(u8, id_s, " "), 10) catch return null;
        for (self.bps.items) |*bp| {
            if (bp.id == id) return bp;
        }
        return null;
    }

    fn cmdPrintRegs(self: *Session) void {
        if (!self.live()) return;
        const r = self.getRegs() orelse {
            self.out("Cannot read registers.\n");
            return;
        };
        inline for (reg_names, 0..) |name, i| {
            if (i % 4 == 0 and i != 0) self.out("\n");
            self.printf("{s:<10}0x{x:<18}", .{ name, regsGet(&r, i) });
        }
        self.out("\n");
    }

    fn cmdExamine(self: *Session, rest: []const u8) void {
        // x[/<n><fmt>] <addr>
        var text = std.mem.trim(u8, rest, " \t");
        var count: usize = 4;
        var unit: usize = 4; // bytes per element: b=1 h=2 w=4 g=8
        if (text.len > 0 and text[0] == '/') {
            text = text[1..];
            var idx: usize = 0;
            var num: usize = 0;
            var has_num = false;
            while (idx < text.len and text[idx] >= '0' and text[idx] <= '9') : (idx += 1) {
                num = num * 10 + (text[idx] - '0');
                has_num = true;
            }
            if (has_num) count = num;
            // up to two letters: a format letter (x/i/d/u/o/t/c/s, ignored
            // except that hex is the default) and a size letter (b/h/w/g).
            var letters: usize = 0;
            while (idx < text.len and letters < 2) : (letters += 1) {
                switch (text[idx]) {
                    'b' => unit = 1,
                    'h' => unit = 2,
                    'w' => unit = 4,
                    'g' => unit = 8,
                    'x', 'i', 'd', 'u', 'o', 't', 'c', 's' => {},
                    else => break,
                }
                idx += 1;
            }
            text = std.mem.trim(u8, text[idx..], " \t");
        }
        count = @min(count, 256);
        const addr0 = self.evalPlus(text) orelse {
            self.out("Bad address.\n");
            return;
        };
        const addr = if (self.started and !self.dead and !(text.len > 0 and text[0] == '$')) self.toRuntime(addr0) else addr0;
        if (!self.started or self.dead) {
            // static examine from the file image
            if (self.bin) |*b| {
                const bytes = b.bytesAt(addr, count * unit) orelse {
                    self.printf("0x{x}: (no bytes in file)\n", .{addr});
                    return;
                };
                var i: usize = 0;
                while (i < bytes.len) : (i += unit) {
                    const end = @min(i + unit, bytes.len);
                    var v: u64 = 0;
                    for (bytes[i..end], 0..) |byte, k| v |= @as(u64, byte) << @intCast(k * 8);
                    self.printf("0x{x}:\t0x{x}\n", .{ addr + i, v });
                }
                return;
            }
            self.out("The program is not being run.\n");
            return;
        }
        const total = count * unit;
        const buf = self.alloc.alloc(u8, total) catch return;
        defer self.alloc.free(buf);
        if (!self.readMem(addr, buf)) {
            self.printf("Cannot read memory at 0x{x}.\n", .{addr});
            return;
        }
        var i: usize = 0;
        while (i < buf.len) : (i += unit) {
            var v: u64 = 0;
            for (buf[i .. i + unit], 0..) |byte, k| v |= @as(u64, byte) << @intCast(k * 8);
            self.printf("0x{x}:\t0x{x}\n", .{ addr + i, v });
        }
    }

    fn cmdSetReg(self: *Session, rest: []const u8) void {
        if (!self.live()) return;
        // forms: $reg = expr | $reg expr
        var text = rest;
        const eq = std.mem.indexOfScalar(u8, text, '=');
        var name_s: []const u8 = undefined;
        var val_s: []const u8 = undefined;
        if (eq) |e| {
            name_s = std.mem.trim(u8, text[0..e], " \t");
            val_s = std.mem.trim(u8, text[e + 1 ..], " \t");
        } else {
            const sp = std.mem.indexOfScalar(u8, text, ' ') orelse {
                self.out("Usage: set $reg = value\n");
                return;
            };
            name_s = std.mem.trim(u8, text[0..sp], " \t");
            val_s = std.mem.trim(u8, text[sp..], " \t");
        }
        const idx = regIndex(name_s) orelse {
            self.printf("No register \"{s}\".\n", .{name_s});
            return;
        };
        const v = self.evalPlus(val_s) orelse {
            self.printf("Bad value \"{s}\".\n", .{val_s});
            return;
        };
        var r = self.getRegs() orelse return;
        regsSet(&r, idx, v);
        _ = self.setRegs(&r);
        self.printf("{s} = 0x{x}\n", .{reg_names[idx], v});
    }

    fn cmdPrint(self: *Session, rest: []const u8) void {
        const text = std.mem.trim(u8, rest, " \t");
        if (text.len == 0) {
            if (self.live()) self.cmdPrintRegs();
            return;
        }
        var it = std.mem.tokenizeScalar(u8, text, ' ');
        while (it.next()) |tok| {
            if (self.dwarfVarValue(tok)) |dv| {
                self.printf("$1 = 0x{x} ({d})\n", .{ dv, @as(i64, @bitCast(dv)) });
            } else if (self.evalPlus(tok)) |v| {
                self.printf("$1 = 0x{x} ({d})\n", .{ v, @as(i64, @bitCast(v)) });
            } else {
                self.printf("No symbol \"{s}\" in current context.\n", .{tok});
            }
        }
    }

    fn cmdXrefCfgCallgraph(self: *Session, op: core.Op, rest: []const u8) void {
        const text = std.mem.trim(u8, rest, " \t");
        const addr = self.evalPlus(text) orelse {
            // default: current rip (linked)
            if (self.started and !self.dead) {
                if (self.getRegs()) |r| {
                    self.runStaticOp(op, self.toLinked(r.rip));
                    return;
                }
            }
            self.out("Argument required (address or symbol).\n");
            return;
        };
        self.runStaticOp(op, addr);
    }

    fn runStaticOp(self: *Session, op: core.Op, addr: u64) void {
        if (self.bin) |*b| {
            var p = core.Params{};
            p.addr = addr;
            p.limit = 64;
            p.max_insns = 64;
            const txt = (core.runOpText(self.io, self.alloc, b, op, p, null) catch {
                self.printf("aire: {s} failed at 0x{x}\n", .{ @tagName(op), addr });
                return;
            });
            self.out(txt);
            if (!std.mem.endsWith(u8, txt, "\n")) self.out("\n");
        } else {
            self.out("No file loaded.\n");
        }
    }

    fn cmdListFuncs(self: *Session, rest: []const u8) void {
        const b = &(self.bin orelse {
            self.out("No file loaded.\n");
            return;
        });
        const filter = std.mem.trim(u8, rest, " \t");
        var shown: usize = 0;
        for (b.functions) |f| {
            if (filter.len > 0 and std.mem.indexOf(u8, f.name, filter) == null) continue;
            self.printf("0x{x}  {s}  (size 0x{x})\n", .{ f.addr, f.name, f.size });
            shown += 1;
            if (shown >= 200) break;
        }
        if (shown == 0) self.out("(no functions)\n");
    }

    fn cmdAttach(self: *Session, rest: []const u8) void {
        const text = std.mem.trim(u8, rest, " \t");
        const pid: c_int = @intCast(std.fmt.parseInt(u32, text, 0) catch {
            self.out("Usage: attach <pid>\n");
            return;
        });
        if (ptrace(PTRACE_ATTACH, pid, null, null) != 0) {
            self.printf("attach: cannot trace {d} ({s})\n", .{ pid, @tagName(errnoErr()) });
            return;
        }
        self.pid = pid;
        self.started = true;
        self.dead = false;
        _ = self.waitPid(pid);
        _ = ptrace(PTRACE_SETOPTIONS, pid, null, @ptrFromInt(@as(usize, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC)));
        self.tids.clearRetainingCapacity();
        self.addTid(pid);
        self.current_tid = pid;
        self.refreshSlide();
        self.prog = std.fmt.allocPrint(self.alloc, "{d}", .{pid}) catch self.prog;
        self.out("Attached.\n");
        self.printStop("attached");
    }
    fn errnoErr() std.c.E {
        return std.c.errno(@as(c_long, -1));
    }

    fn cmdJump(self: *Session, rest: []const u8) void {
        if (!self.live()) return;
        const addr = self.evalPlus(std.mem.trim(u8, rest, " \t")) orelse {
            self.out("Bad address.\n");
            return;
        };
        // user gives linked VA for symbols/numbers; $reg/$pc forms are runtime already.
        const trimmed = std.mem.trim(u8, rest, " \t");
        const runtime = if (trimmed.len > 0 and trimmed[0] == '$') addr else self.toRuntime(addr);
        var r = self.getRegs() orelse return;
        r.rip = runtime;
        _ = self.setRegs(&r);
        self.printf("Jump to 0x{x}.\n", .{runtime});
        self.showInsn(runtime, 3);
    }

    fn help(self: *Session) void {
        self.out(
            \\Running:    run [args...], continue (c), stepi (si), nexti (ni), finish, jump <addr>, kill, quit (q)
            \\Break:      break (b) <addr|symbol>, tbreak <..>, delete <n>, disable <n>, enable <n>, info breakpoints
            \\Watch:      watch|rwatch|awatch <addr|symbol> [write|read|access] (DR0-DR3, max 4 enabled)
            \\Inspect:    print (p) <expr>, info registers, x/<n><fmt> <addr> (examine), disas <addr> [n]
            \\Registers:  set $rip = <expr>, set $rax <expr>
            \\Static:     file <path>, info functions [filter], xrefs_to <addr>, cfg <addr>, decompile <addr>
            \\Threads:    info threads, thread <id|tid> (switch; breakpoints shared)
            \\Process:    attach <pid>, detach, kill
            \\Session:    help, quit
            \\
        );
    }

    /// Execute one command line. Returns false when the session should end.
    pub fn exec(self: *Session, raw: []const u8) bool {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) return true;
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        const cmd = it.next() orelse return true;
        const rest = line[it.index..];

        if (std.mem.eql(u8, cmd, "quit") or std.mem.eql(u8, cmd, "q")) return false;
        if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "h")) {
            self.help();
            return true;
        }
        if (std.mem.eql(u8, cmd, "file")) {
            const p = std.mem.trim(u8, rest, " \t");
            if (p.len == 0) {
                if (self.bin) |*b| self.printf("Current file: {s}\n", .{b.path}) else self.out("No file loaded.\n");
            } else {
                self.killInferiorSilent();
                self.loadFile(p);
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "run") or std.mem.eql(u8, cmd, "r")) {
            // collect inferior args from rest
            var args: std.ArrayList([]const u8) = .empty;
            var ait = std.mem.tokenizeScalar(u8, rest, ' ');
            while (ait.next()) |a| args.append(self.alloc, a) catch {};
            if (args.items.len > 0) self.prog_args = args.items;
            if (self.started and !self.dead) self.killInferiorSilent();
            // breakpoints set before launch are pending: keep them, re-insert after exec stop
            self.startInferior() catch return true;
            self.reinstallAll();
            // now actually continue to first bp / exit
            _ = ptrace(PTRACE_CONT, self.pid, null, null);
            _ = self.waitEvent();
            self.reinstallAll();
            return true;
        }
        if (std.mem.eql(u8, cmd, "continue") or std.mem.eql(u8, cmd, "c")) {
            self.cont();
            return true;
        }
        if (std.mem.eql(u8, cmd, "stepi") or std.mem.eql(u8, cmd, "si") or std.mem.eql(u8, cmd, "s")) {
            self.stepi();
            return true;
        }
        if (std.mem.eql(u8, cmd, "nexti") or std.mem.eql(u8, cmd, "ni") or std.mem.eql(u8, cmd, "n")) {
            self.nexti();
            return true;
        }
        if (std.mem.eql(u8, cmd, "finish")) {
            self.finish();
            return true;
        }
        if (std.mem.eql(u8, cmd, "jump") or std.mem.eql(u8, cmd, "j")) {
            self.cmdJump(rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "watch")) {
            self.cmdWatch(rest, .write);
            return true;
        }
        if (std.mem.eql(u8, cmd, "rwatch")) {
            self.cmdWatch(rest, .read);
            return true;
        }
        if (std.mem.eql(u8, cmd, "awatch")) {
            self.cmdWatch(rest, .access);
            return true;
        }
        if (std.mem.eql(u8, cmd, "break") or std.mem.eql(u8, cmd, "b")) {
            self.cmdBreak(rest, false);
            return true;
        }
        if (std.mem.eql(u8, cmd, "tbreak")) {
            self.cmdBreak(rest, true);
            return true;
        }
        if (std.mem.eql(u8, cmd, "delete") or std.mem.eql(u8, cmd, "d")) {
            const t = std.mem.trim(u8, rest, " \t");
            if (t.len == 0) {
                for (self.bps.items) |*bp| self.bpRemove(bp);
                self.bps.clearRetainingCapacity();
                self.wps.clearRetainingCapacity();
                self.applyWatchpointsAll();
                self.out("Deleted all breakpoints.\n");
            } else if (self.wpById(t)) |wp| {
                const wid = wp.id;
                for (self.wps.items, 0..) |*ww, idx| {
                    if (ww.id == wid) {
                        _ = self.wps.swapRemove(idx);
                        break;
                    }
                }
                self.applyWatchpointsAll();
                self.printf("Deleted watchpoint {d}.\n", .{wid});
            } else if (self.bpById(t)) |bp| {
                self.bpRemove(bp);
                self.printf("Deleted breakpoint {d}.\n", .{bp.id});
                // swap-remove by id
                for (self.bps.items, 0..) |*b, idx| {
                    if (b.id == bp.id) {
                        _ = self.bps.swapRemove(idx);
                        break;
                    }
                }
            } else {
                self.printf("No breakpoint number {s}.\n", .{t});
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "disable")) {
            if (self.wpById(rest)) |wp| {
                wp.enabled = false;
                self.applyWatchpointsAll();
                self.printf("Disabled watchpoint {d}.\n", .{wp.id});
            } else if (self.bpById(rest)) |bp| {
                bp.enabled = false;
                self.bpRemove(bp);
                self.printf("Disabled breakpoint {d}.\n", .{bp.id});
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "enable")) {
            if (self.wpById(rest)) |wp| {
                var enabled_count: usize = 0;
                for (self.wps.items) |w2| {
                    if (w2.enabled) enabled_count += 1;
                }
                if (enabled_count >= 4) {
                    self.out("Only 4 hardware watchpoints supported (DR0-DR3).\n");
                } else {
                    wp.enabled = true;
                    if (self.started and !self.dead) wp.last = self.readWpValue(wp);
                    self.applyWatchpointsAll();
                    self.printf("Enabled watchpoint {d}.\n", .{wp.id});
                }
            } else if (self.bpById(rest)) |bp| {
                bp.enabled = true;
                if (self.started and !self.dead) _ = self.bpInsert(bp);
                self.printf("Enabled breakpoint {d}.\n", .{bp.id});
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "thread")) {
            self.switchThread(rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "info")) {
            const sub = std.mem.trim(u8, rest, " \t");
            if (std.mem.startsWith(u8, sub, "register")) {
                self.cmdPrintRegs();
            } else if (std.mem.startsWith(u8, sub, "line")) {
                const lrest = std.mem.trim(u8, sub["line".len..], " \t");
                const addr = blk: {
                    if (lrest.len > 0) break :blk self.evalPlus(lrest);
                    if (self.started and !self.dead) {
                        if (self.getRegs()) |r| break :blk self.toLinked(r.rip);
                    }
                    break :blk null;
                };
                if (addr) |a| {
                    if (self.lineAt(a)) |row| {
                        self.printf("{s}:{d} at 0x{x}\n", .{ row.file, row.line, a });
                    } else {
                        self.printf("No line info for 0x{x}.\n", .{a});
                    }
                } else {
                    self.out("No address (not running and no argument).\n");
                }
            } else if (std.mem.startsWith(u8, sub, "thread")) {
                self.listThreads();
            } else if (std.mem.startsWith(u8, sub, "break")) {
                self.listBps();
            } else if (std.mem.startsWith(u8, sub, "function")) {
                self.cmdListFuncs(if (sub.len > "functions".len) sub["functions".len..] else "");
            } else if (std.mem.startsWith(u8, sub, "file")) {
                if (self.bin) |*b| self.printf("file {s}: {s} {s}, entry 0x{x}, load base 0x{x}\n", .{ b.path, @tagName(b.format), b.arch.name(), b.entrypoint, b.load_base }) else self.out("No file loaded.\n");
            } else if (sub.len == 0) {
                self.cmdPrintRegs();
            } else {
                self.printf("info: unknown topic \"{s}\" (registers|threads|breakpoints|functions|file)\n", .{sub});
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "print") or std.mem.eql(u8, cmd, "p")) {
            self.cmdPrint(rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "x")) {
            self.cmdExamine(rest);
            return true;
        }
        if (std.mem.startsWith(u8, cmd, "x/")) {
            // gdb form: x/<n><fmt> <addr> as one token
            self.cmdExamine(line[1..]);
            return true;
        }
        if (std.mem.eql(u8, cmd, "disas") or std.mem.eql(u8, cmd, "disassemble")) {
            var parts = std.mem.tokenizeScalar(u8, rest, ' ');
            const a_s = parts.next();
            const n_s = parts.next();
            const n: usize = if (n_s) |s| std.fmt.parseInt(usize, s, 0) catch 10 else 10;
            const addr = blk: {
                if (a_s) |s| break :blk self.evalPlus(s) orelse 0;
                if (self.started and !self.dead) {
                    if (self.getRegs()) |r| break :blk r.rip;
                }
                if (self.bin) |*b| break :blk b.entrypoint;
                break :blk 0;
            };
            // addr from a number/symbol is linked; from $pc it's runtime.
            const runtime = if (a_s != null and a_s.?[0] != '$') self.toRuntime(addr) else addr;
            self.showInsn(runtime, @min(n, 256));
            return true;
        }
        if (std.mem.eql(u8, cmd, "set")) {
            self.cmdSetReg(rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "kill")) {
            self.killInferior();
            return true;
        }
        if (std.mem.eql(u8, cmd, "detach")) {
            if (self.pid > 0 and self.started and !self.dead) {
                for (self.bps.items) |*bp| self.bpRemove(bp);
                for (self.tids.items) |tid| _ = ptrace(PTRACE_DETACH, tid, null, null);
                if (!tidListContains(&self.tids, self.pid)) _ = ptrace(PTRACE_DETACH, self.pid, null, null);
                self.tids.clearRetainingCapacity();
                self.current_tid = 0;
                self.started = false;
                self.pid = 0;
                self.out("[Detached]\n");
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "attach")) {
            self.cmdAttach(rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "xrefs_to") or std.mem.eql(u8, cmd, "xref")) {
            self.cmdXrefCfgCallgraph(.xrefs_to, rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "xrefs_from")) {
            self.cmdXrefCfgCallgraph(.xrefs_from, rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "cfg")) {
            self.cmdXrefCfgCallgraph(.cfg, rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "callgraph")) {
            self.cmdXrefCfgCallgraph(.callgraph, rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "decompile")) {
            self.cmdXrefCfgCallgraph(.decompile, rest);
            return true;
        }
        if (std.mem.eql(u8, cmd, "where") or std.mem.eql(u8, cmd, "bt") or std.mem.eql(u8, cmd, "backtrace")) {
            if (self.live()) {
                if (self.getRegs()) |r| {
                    self.printf("#0  0x{x} in {s}\n", .{ r.rip, self.symName(r.rip) orelse "??" });
                    self.printf("#1  0x{x}  (frame chain not walked)\n", .{r.rbp});
                    self.printf("#2  0x{x}\n", .{r.rsp});
                }
            }
            return true;
        }
        if (std.mem.eql(u8, cmd, "step") or std.mem.eql(u8, cmd, "next") or std.mem.eql(u8, cmd, "until")) {
            // no source lines: map to instruction step
            if (std.mem.eql(u8, cmd, "next")) self.nexti() else self.stepi();
            return true;
        }
        self.printf("Undefined command: \"{s}\". Try \"help\".\n", .{cmd});
        return self.unknownHint(cmd);
    }

    fn unknownHint(self: *Session, cmd: []const u8) bool {
        _ = cmd;
        _ = self;
        return true;
    }

    fn killInferiorSilent(self: *Session) void {
        if (self.pid > 0 and self.started and !self.dead) {
            for (self.bps.items) |*bp| self.bpRemove(bp);
            _ = kill(self.pid, SIGKILL);
            var st: c_int = 0;
            while (waitpid(-1, &st, __WALL) > 0) {}
        }
        self.tids.clearRetainingCapacity();
        self.current_tid = 0;
        self.dead = true;
        self.started = false;
        self.pid = 0;
    }
};

pub const banner =
    \\GNU gdb (aire) 18.1-compatible — native ptrace debugger, x86_64 Linux
    \\Type "help" for commands. (aire's own debugger; drive /usr/sbin/gdb for DWARF)
    \\
;

pub fn versionText() []const u8 {
    return "GNU gdb (aire) 18.1\nCopyright (C) 2026 Free Software Foundation, Inc.\n" ++
        "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n" ++
        "aire dbg is a native ptrace front-end, not a GNU gdb build.\n";
}

/// Entry: aire dbg [flags] [file [inferior args...]]
/// flags: --batch, -ex <cmd> (repeatable), -x <file> / --command=<file>
/// (repeatable, run before -ex), --args / -- (everything after is inferior
/// argv), -q/--quiet, --pid <pid>, --exec <file>, --cd <dir>,
/// --return-child-result, --nx/--nh/--silent (no-ops).
pub fn run(io: std.Io, gpa: Allocator, args: []const []const u8) !void {
    var batch = false;
    var quiet = false;
    var return_child_result = false;
    var file_path: ?[]const u8 = null;
    var attach_pid: ?[]const u8 = null;
    var inferior_args: std.ArrayList([]const u8) = .empty;
    var ex_cmds: std.ArrayList([]const u8) = .empty;
    var cmd_files: std.ArrayList([]const u8) = .empty;

    var i: usize = 0;
    var inferior_mode = false;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (inferior_mode) {
            // after --args / --no-escape-args / --: first token is the
            // program when no file is set yet, the rest are inferior args;
            // leading '-' loses its option meaning here.
            if (file_path == null) {
                file_path = a;
            } else {
                try inferior_args.append(gpa, a);
            }
            continue;
        }
        if (std.mem.eql(u8, a, "--") or std.mem.eql(u8, a, "--args") or std.mem.eql(u8, a, "--no-escape-args")) {
            inferior_mode = true;
            continue;
        }
        if (std.mem.eql(u8, a, "--batch")) {
            batch = true;
            continue;
        }
        if (std.mem.eql(u8, a, "-q") or std.mem.eql(u8, a, "--quiet")) {
            quiet = true;
            continue;
        }
        if (std.mem.eql(u8, a, "--version") or std.mem.eql(u8, a, "-v")) {
            std.Io.File.writeStreamingAll(.stdout(), io, versionText()) catch {};
            return;
        }
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            std.Io.File.writeStreamingAll(.stdout(), io,
                \\usage: aire dbg [--batch] [-ex CMD]... [-x FILE]... [--pid PID] [-q|--quiet] [--exec FILE] [--cd DIR] [--args|--] <file> [inferior args]
                \\       aire <file> dbg [--batch] [-ex CMD]... [inferior args]
                \\commands: run continue stepi nexti finish break tbreak delete disable enable
                \\          print info x disas set jump kill attach detach file xrefs_to cfg decompile help quit
                \\
            ) catch {};
            return;
        }
        if (std.mem.startsWith(u8, a, "--")) {
            const eq = std.mem.indexOfScalar(u8, a, '=');
            const lname = if (eq) |e| a[2..e] else a[2..];
            const lval: ?[]const u8 = if (eq) |e| a[e + 1 ..] else null;
            if (std.mem.eql(u8, lname, "nx") or std.mem.eql(u8, lname, "nh")) continue;
            if (std.mem.eql(u8, lname, "silent")) {
                quiet = true;
                continue;
            }
            if (std.mem.eql(u8, lname, "batch-silent")) {
                batch = true;
                quiet = true;
                continue;
            }
            if (std.mem.eql(u8, lname, "return-child-result")) {
                return_child_result = true;
                continue;
            }
            if (std.mem.eql(u8, lname, "exec") or std.mem.eql(u8, lname, "se") or std.mem.eql(u8, lname, "symbols")) {
                file_path = blk: {
                    if (lval) |v| break :blk v;
                    if (i + 1 >= args.len) return error.InvalidArgument;
                    i += 1;
                    break :blk args[i];
                };
                continue;
            }
            if (std.mem.eql(u8, lname, "pid")) {
                attach_pid = blk: {
                    if (lval) |v| break :blk v;
                    if (i + 1 >= args.len) return error.InvalidArgument;
                    i += 1;
                    break :blk args[i];
                };
                continue;
            }
            if (std.mem.eql(u8, lname, "command")) {
                const v: []const u8 = blk: {
                    if (lval) |val| break :blk val;
                    if (i + 1 >= args.len) return error.InvalidArgument;
                    i += 1;
                    break :blk args[i];
                };
                try cmd_files.append(gpa, v);
                continue;
            }
            if (std.mem.eql(u8, lname, "eval-command")) {
                const v: []const u8 = blk: {
                    if (lval) |val| break :blk val;
                    if (i + 1 >= args.len) return error.InvalidArgument;
                    i += 1;
                    break :blk args[i];
                };
                try ex_cmds.append(gpa, v);
                continue;
            }
            if (std.mem.eql(u8, lname, "cd")) {
                const v: []const u8 = blk: {
                    if (lval) |val| break :blk val;
                    if (i + 1 >= args.len) return error.InvalidArgument;
                    i += 1;
                    break :blk args[i];
                };
                std.process.setCurrentPath(io, v) catch |err| {
                    const msg = std.fmt.allocPrint(gpa, "aire dbg: --cd {s}: {s}\n", .{ v, @errorName(err) }) catch "aire dbg: --cd: cannot change directory\n";
                    std.Io.File.writeStreamingAll(.stderr(), io, msg) catch {};
                };
                continue;
            }
            // GDB options IDE wrappers pass that we accept and ignore.
            if (std.mem.eql(u8, lname, "tty") or std.mem.eql(u8, lname, "directory") or std.mem.eql(u8, lname, "data-directory")) {
                if (lval == null and i + 1 < args.len) i += 1;
                continue;
            }
            if (std.mem.eql(u8, lname, "fullname") or std.mem.eql(u8, lname, "nw") or std.mem.eql(u8, lname, "tui") or
                std.mem.eql(u8, lname, "readnow") or std.mem.eql(u8, lname, "write") or std.mem.eql(u8, lname, "configuration"))
            {
                continue;
            }
            std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(gpa, "aire dbg: unknown option {s}\n", .{a})) catch {};
            std.process.exit(2);
        }
        if (std.mem.eql(u8, a, "-ex")) {
            if (i + 1 >= args.len) return error.InvalidArgument;
            i += 1;
            try ex_cmds.append(gpa, args[i]);
            continue;
        }
        if (std.mem.startsWith(u8, a, "-ex=")) {
            try ex_cmds.append(gpa, a[4..]);
            continue;
        }
        if (std.mem.startsWith(u8, a, "-ex") and a.len > 3) {
            // concatenated -exCMD (also the --eval-command alias form)
            try ex_cmds.append(gpa, a[3..]);
            continue;
        }
        if (std.mem.eql(u8, a, "-x")) {
            if (i + 1 >= args.len) return error.InvalidArgument;
            i += 1;
            try cmd_files.append(gpa, args[i]);
            continue;
        }
        if (std.mem.startsWith(u8, a, "-x") and a.len > 2) {
            try cmd_files.append(gpa, if (a[2] == '=') a[3..] else a[2..]);
            continue;
        }
        if (std.mem.eql(u8, a, "-p")) {
            if (i + 1 >= args.len) return error.InvalidArgument;
            i += 1;
            attach_pid = args[i];
            continue;
        }
        if (std.mem.startsWith(u8, a, "-p") and a.len > 2) {
            attach_pid = if (a[2] == '=') a[3..] else a[2..];
            continue;
        }
        if (std.mem.eql(u8, a, "-w") or std.mem.eql(u8, a, "-nw")) {
            // --write / --no-window: accepted, ignored
            continue;
        }
        if (std.mem.startsWith(u8, a, "-")) {
            std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(gpa, "aire dbg: unknown option {s}\n", .{a})) catch {};
            std.process.exit(2);
        }
        if (file_path == null) {
            file_path = a;
        } else {
            try inferior_args.append(gpa, a);
        }
    }

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sess = Session{ .alloc = alloc, .io = io };
    if (file_path) |p| {
        if (std.mem.eql(u8, p, "mcp")) {
            std.Io.File.writeStreamingAll(.stderr(), io, "aire dbg: `mcp` is not a file\n") catch {};
            std.process.exit(1);
        }
        sess.loadFile(p);
        sess.prog_args = inferior_args.items;
    }

    var quit_early = false;
    const interactive = !batch and ex_cmds.items.len == 0;
    if (interactive and !quiet) {
        std.Io.File.writeStreamingAll(.stdout(), io, banner) catch {};
    }

    if (attach_pid) |pid_s| {
        const cmd = std.fmt.allocPrint(alloc, "attach {s}", .{pid_s}) catch "";
        if (cmd.len != 0 and !sess.exec(cmd)) quit_early = true;
    }

    // -x/--command files first (in argv order), then the -ex queue.
    if (!quit_early) {
        file_loop: for (cmd_files.items) |cf| {
            const data = std.Io.Dir.cwd().readFileAlloc(io, cf, alloc, .limited(1 << 20)) catch {
                const msg = std.fmt.allocPrint(gpa, "aire dbg: cannot open command file {s}\n", .{cf}) catch "aire dbg: cannot open command file\n";
                std.Io.File.writeStreamingAll(.stderr(), io, msg) catch {};
                continue;
            };
            var lines = std.mem.splitScalar(u8, data, '\n');
            while (lines.next()) |raw_line| {
                const line = std.mem.trim(u8, raw_line, " \t\r");
                if (line.len == 0 or line[0] == '#') continue;
                if (!sess.exec(line)) {
                    quit_early = true;
                    break :file_loop;
                }
            }
        }
    }

    if (!quit_early) {
        for (ex_cmds.items) |c| {
            if (!sess.exec(c)) {
                quit_early = true;
                break;
            }
        }
    }
    if (!quit_early and !batch and ex_cmds.items.len == 0) {
        var rbuf: [65536]u8 = undefined;
        var freader = std.Io.File.stdin().reader(io, &rbuf);
        const reader = &freader.interface;
        while (true) {
            std.Io.File.writeStreamingAll(.stdout(), io, "(aire-dbg) ") catch break;
            const line = reader.takeDelimiter('\n') catch break;
            if (line == null) break;
            if (!sess.exec(line.?)) break;
        }
    }
    sess.killInferiorSilent();
    if (return_child_result) {
        const code: u8 = if (sess.exit_code < 0) 1 else @intCast(@min(sess.exit_code, 255));
        std.process.exit(code);
    }
}

// ---------------------------------------------------------------------------
// Tests: pure helpers only (no ptrace in unit tests).
// ---------------------------------------------------------------------------

test "wordWithInt3 patches the addressed byte and keeps the rest" {
    const w: u64 = 0x1122334455667788;
    try std.testing.expectEqual(@as(u64, 0x11223344556677cc), wordWithInt3(w, 0));
    try std.testing.expectEqual(@as(u64, 0x1122334455cc7788), wordWithInt3(w, 2));
    try std.testing.expectEqual(@as(u64, 0xcc22334455667788), wordWithInt3(w, 7));
    try std.testing.expectEqual(w, wordRestored(wordWithInt3(w, 3), w, 3));
}

test "regIndex resolves names and aliases" {
    try std.testing.expectEqual(@as(?usize, 16), regIndex("rip"));
    try std.testing.expectEqual(@as(?usize, 16), regIndex("$rip"));
    try std.testing.expectEqual(@as(?usize, 16), regIndex("pc"));
    try std.testing.expectEqual(@as(?usize, 19), regIndex("rsp"));
    try std.testing.expectEqual(@as(?usize, 4), regIndex("rbp"));
    try std.testing.expectEqual(@as(?usize, null), regIndex("nope"));
    try std.testing.expectEqual(@as(usize, 27), reg_names.len);
}

test "regsGet/regsSet round trip" {
    var r: Regs = .{
        .r15 = 0, .r14 = 1, .r13 = 2, .r12 = 3, .rbp = 4, .rbx = 5,
        .r11 = 6, .r10 = 7, .r9 = 8, .r8 = 9, .rax = 10, .rcx = 11,
        .rdx = 12, .rsi = 13, .rdi = 14, .orig_rax = 15, .rip = 16,
        .cs = 17, .eflags = 18, .rsp = 19, .ss = 20, .fs_base = 21,
        .gs_base = 22, .ds = 23, .es = 24, .fs = 25, .gs = 26,
    };
    try std.testing.expectEqual(@as(u64, 16), regsGet(&r, 16));
    regsSet(&r, 16, 0xdead);
    try std.testing.expectEqual(@as(u64, 0xdead), r.rip);
}

test "tid list add/dedupe/remove" {
    const alloc = std.testing.allocator;
    var list: std.ArrayList(c_int) = .empty;
    defer list.deinit(alloc);
    try std.testing.expect(!tidListContains(&list, 42));
    try list.append(alloc, 42);
    try list.append(alloc, 43);
    try std.testing.expect(tidListContains(&list, 42));
    tidListRemove(&list, 42);
    try std.testing.expect(!tidListContains(&list, 42));
    try std.testing.expectEqual(@as(usize, 1), list.items.len);
    tidListRemove(&list, 99); // absent: no-op
    try std.testing.expectEqual(@as(usize, 1), list.items.len);
}

test "dr7ForSpecs encodes enables, types and lengths" {
    try std.testing.expectEqual(@as(u64, 1 << 10), dr7ForSpecs(&.{}));
    try std.testing.expectEqual(@as(u64, (1 << 10) | (1 << 0) | (1 << 16) | (2 << 18)), dr7ForSpecs(&.{.{ .kind = .write, .len = 8 }}));
    const two = [_]WpSpec{ .{ .kind = .write, .len = 8 }, .{ .kind = .read, .len = 4 } };
    try std.testing.expectEqual(@as(u64, (1 << 10) | (1 << 0) | (2 << 18) | (1 << 16) | (1 << 2) | (3 << 20) | (3 << 22)), dr7ForSpecs(&two));
    try std.testing.expectEqual(@as(u64, (1 << 10) | (1 << 0) | (3 << 16)), dr7ForSpecs(&.{.{ .kind = .access, .len = 1 }}));
}

test "parseLocExpr fbreg/addr/regx" {
    const fb = [_]u8{ 0x91, 0x6c }; // fbreg -20 (sleb 0x6c = -20)
    const a = Session.parseLocExpr(&fb, 8);
    try std.testing.expectEqual(Session.LocKind.fbreg, a.kind);
    try std.testing.expectEqual(@as(i64, -20), a.off);
    const fb2 = [_]u8{ 0x91, 0x78, 0x7f }; // sleb128 multi-byte -> -8? 0x78 0x7f = sign-extended
    const b = Session.parseLocExpr(&fb2, 8);
    try std.testing.expectEqual(Session.LocKind.fbreg, b.kind);
    var addr = [_]u8{ 0x03, 0x20, 0x40, 0x40, 0, 0, 0, 0, 0 };
    const c = Session.parseLocExpr(&addr, 8);
    try std.testing.expectEqual(Session.LocKind.addr, c.kind);
    try std.testing.expectEqual(@as(u64, 0x404020), @as(u64, @bitCast(c.off)));
    _ = &addr;
    const rg = [_]u8{0x53}; // DW_OP_reg3
    const d0 = Session.parseLocExpr(&rg, 8);
    try std.testing.expectEqual(Session.LocKind.regx, d0.kind);
    try std.testing.expectEqual(@as(u32, 3), d0.reg);
    const none = Session.parseLocExpr(&.{}, 8);
    try std.testing.expectEqual(Session.LocKind.none, none.kind);
}

test "versionText names aire, not a fake GNU build" {
    try std.testing.expect(std.mem.indexOf(u8, versionText(), "aire") != null);
    try std.testing.expect(std.mem.indexOf(u8, versionText(), "18.1") != null);
}

test "parseListEntries loclist offset_pair, default, end" {
    const alloc = std.testing.allocator;
    var sess: Session = undefined;
    sess.alloc = alloc;
    // base_address 0x1000; offset_pair +0x10..+0x20 expr=(fbreg -20); default expr=(reg3); end
    const bytes = [_]u8{
        0x06, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // base 0x1000
        0x04, 0x10, 0x20, 0x02, 0x91, 0x6c, // offset_pair, expr len2
        0x05, 0x01, 0x53, // default, expr len1 (reg3)
        0x00, // end
    };
    const ents = try sess.parseListEntries(&bytes, 8, &.{}, true, false);
    defer {
        for (ents) |e| alloc.free(e.expr);
        alloc.free(ents);
    }
    try std.testing.expectEqual(@as(usize, 2), ents.len);
    try std.testing.expectEqual(@as(u64, 0x1010), ents[0].lo);
    try std.testing.expectEqual(@as(u64, 0x1020), ents[0].hi);
    try std.testing.expectEqualSlices(u8, &.{ 0x91, 0x6c }, ents[0].expr);
    try std.testing.expectEqual(@as(u64, 0x1000), ents[1].lo);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), ents[1].hi);
    const lv = Session.parseLocExpr(ents[0].expr, 8);
    try std.testing.expectEqual(Session.LocKind.fbreg, lv.kind);
    try std.testing.expectEqual(@as(i64, -20), lv.off);
}
