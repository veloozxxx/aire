//! Interactive REPL (`aire shell [initial-file]`): a persistent RE
//! session meant to replace bash for reverse-engineering work.
//!
//! The token pipeline (tokenize / substitute / parseLet / FlagState) is
//! reused from script.zig, whose Runner and flag parser are private, so
//! the op-line/flag handling is mirrored here against the same core API.
//! One `execLine` dispatch serves both the interactive line loop and
//! `run <scriptfile>` lines, so script files and REPL lines behave alike
//! (minus script's process-exiting `exit [code]`).
//!
//! Commands:
//!   open <path> | file <path>   load binary as the current file
//!   close                       unload it
//!   cd <dir> / pwd / ls [dir]   directory listing, entries one per line,
//!                               directories suffixed with '/'
//!   cat <path>                  file text, capped at 64 KiB; a NUL byte
//!                               (or an oversized non-text prefix read)
//!                               prints "(binary)"
//!   echo <text...>              print text ($-substitution applied)
//!   let NAME = expr             variable, usable as $NAME / ${NAME}
//!   set <flags...>              persistent flags for subsequent op lines
//!   !cmd args...                external escape (std.process.run)
//!   for NAME in LO..HI / LO..=HI, while <expr>, if <expr> [else] ... end
//!                               block language (same as script.zig); loop
//!                               iterations capped at 1,000,000 total
//!   run <scriptfile>            execute a script file (blocks included)
//!   <op> [flags...]             core op on the current file (core.Op)
//!   dbg [args...]               hint: `aire dbg <file> ...`
//!   help / clear / exit / quit
//!
//! $NAME / ${NAME} substitution runs on the whole line before tokenizing
//! (also inside quotes), exactly as in script.zig. Raw input lines are
//! appended to ~/.aire_history when HOME is set (best effort). No
//! readline: plain stdin lines via std.Io.File.stdin().reader; EOF exits
//! 0. Errors print `error: ...` to stderr and the REPL continues.
const std = @import("std");
const Allocator = std.mem.Allocator;
const core = @import("core.zig");
const fmt_mod = @import("fmt.zig");
const macho_mod = @import("macho.zig");
const model = @import("model.zig");
const script_mod = @import("script.zig");

const tokenize = script_mod.tokenize;
const substitute = script_mod.substitute;
const parseLet = script_mod.parseLet;
const FlagState = script_mod.FlagState;
const evalExpr = script_mod.evalExpr;
const blockKindOf = script_mod.blockKindOf;
const findBlockEnd = script_mod.findBlockEnd;
const parseForHeader = script_mod.parseForHeader;

const max_script_bytes = 16 << 20;
const max_cat_bytes = 64 << 10;
const max_run_depth = 8;
const max_block_lines = 10000;
const max_iter_budget: u64 = 1_000_000;

const help_text =
    \\aire shell commands:
    \\  open <path> | file <path>   load binary as the current file
    \\  close                       unload the current file
    \\  cd <dir>                      change working directory
    \\  pwd                           print working directory
    \\  ls [dir]                      list entries, one per line (dirs end in /)
    \\  cat <path>                    print file text (64 KiB cap, "(binary)" otherwise)
    \\  echo <text...>                print text ($ substitution applied)
    \\  let NAME = expr               set a $NAME variable
    \\  set <flags...>                persistent flags for op lines
    \\  !cmd args...                  run an external command
    \\  run <scriptfile>              execute a script file line by line (blocks included)
    \\  for NAME in LO..HI / while <expr> / if <expr> [else] ... end
    \\                                block language; multi-line entry in the shell
    \\  <op> [flags...]               core op on the current file (info, survey,
    \\                                sections, imports, strings, disasm, ...)
    \\  dbg [args...]                 hint to use `aire dbg <file> ...`
    \\  help / clear / exit / quit
    \\
;

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested below): prompt formatting, command classification.

/// Last path segment of `p` after trimming trailing separators; "" when
/// nothing remains (root-only paths like "/" or "///").
pub fn lastSegment(p: []const u8) []const u8 {
    var s = p;
    while (s.len > 0 and (s[s.len - 1] == '/' or s[s.len - 1] == '\\')) s = s[0 .. s.len - 1];
    var i = s.len;
    while (i > 0) {
        i -= 1;
        if (s[i] == '/' or s[i] == '\\') return s[i + 1 ..];
    }
    return s;
}

/// `(aire) ` with no file, `(aire:<basename>) ` with one. Owned by `alloc`.
pub fn formatPrompt(alloc: Allocator, bin_path: ?[]const u8) ![]u8 {
    const base: []const u8 = if (bin_path) |p| lastSegment(p) else "";
    if (base.len == 0) return alloc.dupe(u8, "(aire) ");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.appendSlice(alloc, "(aire:");
    try out.appendSlice(alloc, base);
    try out.appendSlice(alloc, ") ");
    return out.toOwnedSlice(alloc);
}

pub const Cmd = enum {
    empty,
    comment,
    open_cmd,
    close_cmd,
    cd_cmd,
    pwd_cmd,
    ls_cmd,
    cat_cmd,
    echo_cmd,
    let_cmd,
    set_cmd,
    bang,
    run_cmd,
    dbg_cmd,
    help_cmd,
    clear_cmd,
    exit_cmd,
    op_cmd,
};

/// Classify an already-tokenized head token. `!anything` (and script.zig's
/// `!shell`) is the external escape; anything unrecognized is an op line.
pub fn classify(head: []const u8) Cmd {
    if (head.len == 0) return .empty;
    if (head[0] == '#') return .comment;
    if (head[0] == '!') return .bang;
    const table = .{
        .{ "open", Cmd.open_cmd },   .{ "file", Cmd.open_cmd },
        .{ "close", Cmd.close_cmd }, .{ "cd", Cmd.cd_cmd },
        .{ "pwd", Cmd.pwd_cmd },     .{ "ls", Cmd.ls_cmd },
        .{ "cat", Cmd.cat_cmd },     .{ "echo", Cmd.echo_cmd },
        .{ "let", Cmd.let_cmd },     .{ "set", Cmd.set_cmd },
        .{ "run", Cmd.run_cmd },     .{ "dbg", Cmd.dbg_cmd },
        .{ "help", Cmd.help_cmd },   .{ "clear", Cmd.clear_cmd },
        .{ "exit", Cmd.exit_cmd },   .{ "quit", Cmd.exit_cmd },
    };
    inline for (table) |row| {
        if (std.mem.eql(u8, head, row[0])) return row[1];
    }
    return .op_cmd;
}

/// A file is shown as text unless it contains a NUL byte.
pub fn looksBinary(data: []const u8) bool {
    return std.mem.indexOfScalar(u8, data, 0) != null;
}

// ---------------------------------------------------------------------------
// Flag parsing: mirrored from script.zig (its applyFlags is private), same
// flag set and `--flag value` / `--flag=value` forms, same error wording.

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 0) catch null;
}

fn parseBool(s: []const u8) ?bool {
    if (std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "1") or
        std.ascii.eqlIgnoreCase(s, "yes") or std.ascii.eqlIgnoreCase(s, "on"))
    {
        return true;
    }
    if (std.ascii.eqlIgnoreCase(s, "false") or std.ascii.eqlIgnoreCase(s, "0") or
        std.ascii.eqlIgnoreCase(s, "no") or std.ascii.eqlIgnoreCase(s, "off"))
    {
        return false;
    }
    return null;
}

fn printOut(io: std.Io, bytes: []const u8) void {
    std.Io.File.writeStreamingAll(.stdout(), io, bytes) catch {};
}

fn printErrRaw(io: std.Io, bytes: []const u8) void {
    std.Io.File.writeStreamingAll(.stderr(), io, bytes) catch {};
}

fn printErr(io: std.Io, gpa: Allocator, comptime fmt: []const u8, args: anytype) void {
    const msg = std.fmt.allocPrint(gpa, fmt, args) catch {
        printErrRaw(io, "error\n");
        return;
    };
    defer gpa.free(msg);
    printErrRaw(io, msg);
}

fn missingFlag(io: std.Io, flag: []const u8) bool {
    printErrRaw(io, "error: missing value for flag ");
    printErrRaw(io, flag);
    printErrRaw(io, "\n");
    return false;
}

fn badNum(io: std.Io, gpa: Allocator, flag: []const u8, v: []const u8) bool {
    printErr(io, gpa, "error: bad number for {s}: {s}\n", .{ flag, v });
    return false;
}

/// Returns false after printing `error: ...` when a flag is unknown, a
/// value is missing, or a number/arch/profile does not parse.
fn applyFlags(io: std.Io, gpa: Allocator, state: *FlagState, tokens: []const []const u8) bool {
    const p = &state.params;
    var i: usize = 0;
    while (i < tokens.len) : (i += 1) {
        var a = tokens[i];
        var inline_val: ?[]const u8 = null;
        if (std.mem.startsWith(u8, a, "--")) {
            if (std.mem.indexOfScalar(u8, a, '=')) |eq| {
                inline_val = a[eq + 1 ..];
                a = a[0..eq];
            }
        }
        const next = struct {
            fn f(args: []const []const u8, idx: *usize, inline_v: ?[]const u8) ?[]const u8 {
                if (inline_v) |v| return v;
                if (idx.* + 1 >= args.len) return null;
                idx.* += 1;
                return args[idx.*];
            }
        }.f;

        if (std.mem.eql(u8, a, "--json")) {
            state.as_json = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --json: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--unique")) {
            p.unique = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --unique: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--ignore-case")) {
            p.ignore_case = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --ignore-case: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--callers")) {
            p.callers = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --callers: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--reverse")) {
            p.reverse = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --reverse: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--skipdata")) {
            p.skipdata = if (inline_val) |v| (parseBool(v) orelse {
                printErr(io, gpa, "error: bad bool for --skipdata: {s}\n", .{v});
                return false;
            }) else true;
        } else if (std.mem.eql(u8, a, "--offset")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.offset = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--limit")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.limit = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--min")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.min_len = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--addr")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.addr = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--len")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.len = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--max-insns")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.max_insns = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--pattern")) {
            p.pattern = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
        } else if (std.mem.eql(u8, a, "--rip")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.rip = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--depth")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.depth = @intCast(parseU64(v) orelse return badNum(io, gpa, a, v));
        } else if (std.mem.eql(u8, a, "--max-funcs")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.max_funcs = @intCast(parseU64(v) orelse return badNum(io, gpa, a, v));
        } else if (std.mem.eql(u8, a, "--name")) {
            p.name = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
        } else if (std.mem.eql(u8, a, "--grep")) {
            p.grep = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
        } else if (std.mem.eql(u8, a, "--base")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.base = parseU64(v) orelse return badNum(io, gpa, a, v);
        } else if (std.mem.eql(u8, a, "--arch")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.arch = core.parseArch(v) orelse {
                printErr(io, gpa, "error: unknown arch: {s}\n", .{v});
                return false;
            };
        } else if (std.mem.eql(u8, a, "--section")) {
            p.section = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
        } else if (std.mem.eql(u8, a, "--slice")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.slice = @intCast(parseU64(v) orelse return badNum(io, gpa, a, v));
        } else if (std.mem.eql(u8, a, "--profile")) {
            const v = next(tokens, &i, inline_val) orelse return missingFlag(io, a);
            p.profile = core.Profile.fromName(v) orelse {
                printErr(io, gpa, "error: unknown profile: {s} (triage|readonly)\n", .{v});
                return false;
            };
        } else if (std.mem.startsWith(u8, a, "--")) {
            printErr(io, gpa, "error: unknown flag: {s}\n", .{a});
            return false;
        } else {
            p.pattern = a;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Session + dispatch. `execLine` is the single entry used by both the REPL
// loop and `run <scriptfile>` lines; it returns .exit only for exit/quit.

const Flow = enum { continue_, exit };

const Session = struct {
    io: std.Io,
    gpa: Allocator,
    /// Session-lifetime arena: variables, token copies, persistent flag
    /// values (pattern/section/name slices must outlive their line).
    arena: std.heap.ArenaAllocator,
    vars: std.StringHashMap([]const u8),
    flags: FlagState = .{},
    /// Current binary, owned by `bin_arena` (rebuilt on each open).
    bin_arena: ?std.heap.ArenaAllocator = null,
    bin: ?model.Binary = null,
    bin_path: []const u8 = "",
    run_depth: usize = 0,
    /// Total loop-body executions across the session (runaway guard).
    iter_budget: u64 = max_iter_budget,

    fn sa(self: *Session) Allocator {
        return self.arena.allocator();
    }

    fn deinit(self: *Session) void {
        if (self.bin_arena) |*ba| ba.deinit();
        self.vars.deinit();
        self.arena.deinit();
    }

    fn setVar(self: *Session, name: []const u8, value: []const u8) !void {
        const owned_name = try self.sa().dupe(u8, name);
        const owned_val = try self.sa().dupe(u8, value);
        try self.vars.put(owned_name, owned_val);
    }

    fn openCurrent(self: *Session, path: []const u8) void {
        if (self.bin_arena) |*ba| ba.deinit();
        var ba = std.heap.ArenaAllocator.init(self.gpa);
        errdefer ba.deinit();
        const alloc = ba.allocator();
        var fresh = fmt_mod.openFile(self.io, alloc, path) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        core.applySidecar(alloc, self.io, &fresh) catch {};
        self.bin_arena = ba;
        self.bin = fresh;
        self.bin_path = path;
    }

    fn closeCurrent(self: *Session) void {
        if (self.bin_arena) |*ba| ba.deinit();
        self.bin_arena = null;
        self.bin = null;
        self.bin_path = "";
    }

    fn evalLineExpr(self: *Session, text: []const u8) ?i64 {
        const expanded = substitute(self.sa(), &self.vars, text) catch return null;
        return evalExpr(&self.vars, expanded) catch null;
    }

    fn restAfterHead(line: []const u8) []const u8 {
        const t = std.mem.trim(u8, line, " \t\r");
        var i: usize = 0;
        while (i < t.len and t[i] != ' ' and t[i] != '\t') i += 1;
        return std.mem.trim(u8, t[i..], " \t");
    }

    fn spendIter(self: *Session) bool {
        if (self.iter_budget == 0) {
            printErrRaw(self.io, "error: loop iteration budget exhausted\n");
            return false;
        }
        self.iter_budget -= 1;
        return true;
    }

    /// Execute lines[lo..hi], interpreting for/while/if blocks. Blocks are
    /// matched by keyword lines (`end`, optional top-level `else` for if).
    /// Mirrors script.zig Runner.runLines; `.exit` propagates to the REPL.
    fn runLines(self: *Session, lines: []const []const u8, lo: usize, hi: usize) Flow {
        var i = lo;
        while (i < hi) {
            switch (blockKindOf(lines[i])) {
                .other => {
                    if (self.execLine(lines[i]) == .exit) return .exit;
                    i += 1;
                },
                .else_stmt, .end_stmt => {
                    printErr(self.io, self.gpa, "error: stray {s}\n", .{std.mem.trim(u8, lines[i], " \t")});
                    i += 1;
                },
                .if_stmt => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: if without end\n");
                        return .continue_;
                    };
                    const cond = self.evalLineExpr(restAfterHead(lines[i])) orelse 0;
                    if (cond != 0) {
                        if (self.runLines(lines, i + 1, span.else_at orelse span.end_at) == .exit) return .exit;
                    } else if (span.else_at) |e| {
                        if (self.runLines(lines, e + 1, span.end_at) == .exit) return .exit;
                    }
                    i = span.end_at + 1;
                },
                .while_loop => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: while without end\n");
                        return .continue_;
                    };
                    while (true) {
                        const cond = self.evalLineExpr(restAfterHead(lines[i])) orelse 0;
                        if (cond == 0) break;
                        if (!self.spendIter()) break;
                        if (self.runLines(lines, i + 1, span.end_at) == .exit) return .exit;
                    }
                    i = span.end_at + 1;
                },
                .for_loop => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: for without end\n");
                        return .continue_;
                    };
                    const expanded = substitute(self.sa(), &self.vars, std.mem.trim(u8, lines[i], " \t\r")) catch "";
                    const spec = parseForHeader(self.sa(), &self.vars, expanded) catch |err| {
                        printErr(self.io, self.gpa, "error: bad for header: {s}\n", .{@errorName(err)});
                        i = span.end_at + 1;
                        continue;
                    };
                    var v = spec.lo;
                    while (v < spec.hi or (spec.inclusive and v == spec.hi)) {
                        if (!self.spendIter()) break;
                        const num = std.fmt.allocPrint(self.sa(), "{d}", .{v}) catch break;
                        self.setVar(spec.name, num) catch break;
                        if (self.runLines(lines, i + 1, span.end_at) == .exit) return .exit;
                        if (v == std.math.maxInt(i64)) break;
                        v += 1;
                    }
                    i = span.end_at + 1;
                },
            }
        }
        return .continue_;
    }

    fn execLine(self: *Session, raw_line: []const u8) Flow {
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') return .continue_;

        const expanded = substitute(self.sa(), &self.vars, trimmed) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return .continue_;
        };
        const tokens = tokenize(self.sa(), expanded) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return .continue_;
        };
        if (tokens.len == 0) return .continue_;
        const head = tokens[0];

        switch (classify(head)) {
            .empty, .comment => return .continue_,
            .open_cmd => {
                if (tokens.len < 2) {
                    printErrRaw(self.io, "error: open needs a path\n");
                    return .continue_;
                }
                self.openCurrent(tokens[1]);
            },
            .close_cmd => self.closeCurrent(),
            .cd_cmd => {
                if (tokens.len < 2) {
                    printErrRaw(self.io, "error: cd needs a directory\n");
                    return .continue_;
                }
                std.process.setCurrentPath(self.io, tokens[1]) catch |err| {
                    printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                };
            },
            .pwd_cmd => {
                const cwd = std.process.currentPathAlloc(self.io, self.gpa) catch |err| {
                    printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                    return .continue_;
                };
                defer self.gpa.free(cwd);
                printOut(self.io, cwd);
                printOut(self.io, "\n");
            },
            .ls_cmd => self.execLs(if (tokens.len >= 2) tokens[1] else "."),
            .cat_cmd => {
                if (tokens.len < 2) {
                    printErrRaw(self.io, "error: cat needs a path\n");
                    return .continue_;
                }
                self.execCat(tokens[1]);
            },
            .echo_cmd => {
                for (tokens[1..], 0..) |t, idx| {
                    if (idx > 0) printOut(self.io, " ");
                    printOut(self.io, t);
                }
                printOut(self.io, "\n");
            },
            .let_cmd => {
                const assignment = parseLet(self.sa(), tokens) catch |err| {
                    printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                    return .continue_;
                };
                if (assignment) |let| {
                    // `let X = $A + 1` and other full integer expressions store
                    // the numeric result; anything else (paths, words) stays raw.
                    const stored_value: []const u8 = blk: {
                        if (evalExpr(&self.vars, let.value)) |v| {
                            break :blk std.fmt.allocPrint(self.sa(), "{d}", .{v}) catch let.value;
                        } else |_| break :blk let.value;
                    };
                    self.setVar(let.name, stored_value) catch |err| {
                        printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                    };
                } else {
                    printErrRaw(self.io, "error: bad let line (want: let NAME = expr)\n");
                }
            },
            .set_cmd => {
                if (tokens.len < 2) {
                    printErrRaw(self.io, "error: set needs a flag\n");
                    return .continue_;
                }
                _ = applyFlags(self.io, self.gpa, &self.flags, tokens[1..]);
            },
            .bang => self.execBang(tokens),
            .run_cmd => {
                if (tokens.len < 2) {
                    printErrRaw(self.io, "error: run needs a script file\n");
                    return .continue_;
                }
                return self.execRunFile(tokens[1]);
            },
            .dbg_cmd => self.execDbg(tokens[1..]),
            .help_cmd => printOut(self.io, help_text),
            .clear_cmd => printOut(self.io, "\x1b[2J\x1b[H"),
            .exit_cmd => return .exit,
            .op_cmd => self.execOp(head, tokens[1..]),
        }
        return .continue_;
    }

    /// `!cmd args...` (and script.zig's `!shell cmd args...`): strip the
    /// leading '!' from the head token and run the rest externally.
    fn execBang(self: *Session, tokens: []const []const u8) void {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(self.sa());
        const alloc_sa = self.sa();
        if (std.mem.eql(u8, tokens[0], "!shell")) {
            if (tokens.len < 2) {
                printErrRaw(self.io, "error: ! needs a command\n");
                return;
            }
            argv.appendSlice(alloc_sa, tokens[1..]) catch return;
        } else {
            if (tokens[0].len < 2) {
                printErrRaw(self.io, "error: ! needs a command\n");
                return;
            }
            argv.append(alloc_sa, tokens[0][1..]) catch return;
            argv.appendSlice(alloc_sa, tokens[1..]) catch return;
        }
        if (argv.items.len == 0) {
            printErrRaw(self.io, "error: ! needs a command\n");
            return;
        }
        const result = std.process.run(self.gpa, self.io, .{
            .argv = argv.items,
            .stdout_limit = .unlimited,
            .stderr_limit = .unlimited,
        }) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        defer self.gpa.free(result.stdout);
        defer self.gpa.free(result.stderr);
        printOut(self.io, result.stdout);
        printErrRaw(self.io, result.stderr);
    }

    fn execLs(self: *Session, dir_path: []const u8) void {
        const alloc_sa = self.sa();
        var dir = std.Io.Dir.openDir(std.Io.Dir.cwd(), self.io, dir_path, .{
            .iterate = true,
            .follow_symlinks = true,
        }) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        defer dir.close(self.io);

        const Ent = struct { name: []const u8, is_dir: bool };
        var ents: std.ArrayList(Ent) = .empty;
        defer ents.deinit(alloc_sa);
        var it = dir.iterate();
        while (true) {
            // entry.name is invalidated by the next next() call: dupe now.
            const entry = (it.next(self.io) catch break) orelse break;
            const owned = alloc_sa.dupe(u8, entry.name) catch continue;
            ents.append(alloc_sa, .{
                .name = owned,
                .is_dir = entry.kind == .directory,
            }) catch continue;
        }
        std.sort.block(Ent, ents.items, {}, struct {
            fn lt(_: void, a: Ent, b: Ent) bool {
                return std.mem.lessThan(u8, a.name, b.name);
            }
        }.lt);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        for (ents.items) |e| {
            out.appendSlice(self.gpa, e.name) catch return;
            if (e.is_dir) out.append(self.gpa, '/') catch return;
            out.append(self.gpa, '\n') catch return;
        }
        printOut(self.io, out.items);
    }

    fn execCat(self: *Session, path: []const u8) void {
        var file = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        defer file.close(self.io);
        var rbuf: [8192]u8 = undefined;
        var freader = file.reader(self.io, &rbuf);
        const reader = &freader.interface;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(self.gpa);
        var truncated = false;
        while (data.items.len < max_cat_bytes) {
            const want: usize = @min(8192, max_cat_bytes - data.items.len);
            const chunk = reader.take(want) catch break;
            if (chunk.len == 0) break;
            data.appendSlice(self.gpa, chunk) catch return;
            if (chunk.len < want) break;
        }
        if (data.items.len >= max_cat_bytes) {
            // Probe for one more byte to know whether the cap cut it short.
            const extra = reader.take(1) catch &.{};
            truncated = extra.len > 0;
        }
        if (looksBinary(data.items)) {
            printOut(self.io, "(binary)\n");
            return;
        }
        printOut(self.io, data.items);
        if (!std.mem.endsWith(u8, data.items, "\n")) printOut(self.io, "\n");
        if (truncated) printOut(self.io, "... (truncated at 64 KiB)\n");
    }

    fn execRunFile(self: *Session, path: []const u8) Flow {
        if (self.run_depth >= max_run_depth) {
            printErr(self.io, self.gpa, "error: run nesting too deep (>{d})\n", .{max_run_depth});
            return .continue_;
        }
        const content = std.Io.Dir.cwd().readFileAlloc(self.io, path, self.sa(), .limited(max_script_bytes)) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return .continue_;
        };
        var split: std.ArrayList([]const u8) = .empty;
        defer split.deinit(self.sa());
        var it = std.mem.splitScalar(u8, content, '\n');
        while (it.next()) |line| {
            split.append(self.sa(), line) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                return .continue_;
            };
        }
        const lines = split.toOwnedSlice(self.sa()) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return .continue_;
        };
        self.run_depth += 1;
        defer self.run_depth -= 1;
        return self.runLines(lines, 0, lines.len);
    }

    fn execDbg(self: *Session, args: []const []const u8) void {
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(self.gpa);
        const g = self.gpa;
        msg.appendSlice(g, "use: aire dbg ") catch return;
        if (self.bin) |_| {
            msg.appendSlice(g, self.bin_path) catch return;
            msg.appendSlice(g, " ") catch return;
        } else {
            msg.appendSlice(g, "<file> ") catch return;
        }
        for (args, 0..) |a, idx| {
            if (idx > 0) msg.append(g, ' ') catch return;
            msg.appendSlice(g, a) catch return;
        }
        // Trim a trailing space left when no dbg args were given.
        var text = msg.items;
        while (text.len > 0 and text[text.len - 1] == ' ') text = text[0 .. text.len - 1];
        printOut(self.io, text);
        printOut(self.io, "\n");
    }

    /// Op lines: persistent flags seeded by `set`, overridden by line
    /// flags; positional token becomes the pattern. --slice/--base
    /// rewrite the binary view per op, exactly as script.zig does.
    fn execOp(self: *Session, op_name: []const u8, flag_tokens: []const []const u8) void {
        const op = core.Op.fromName(op_name) orelse {
            printErr(self.io, self.gpa, "error: unknown op: {s}\n", .{op_name});
            return;
        };
        var bin = self.bin orelse {
            printErrRaw(self.io, "error: no file loaded (use `open <path>`)\n");
            return;
        };

        var state = self.flags;
        if (!applyFlags(self.io, self.gpa, &state, flag_tokens)) return;
        const p = state.params;

        if (p.profile == .triage and op != .info and op != .survey) {
            printErrRaw(self.io, "error: profile triage allows only: info, survey\n");
            return;
        }

        var view_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer view_arena.deinit();
        const va = view_arena.allocator();

        if (p.slice) |idx| {
            if (bin.format != .macho) {
                printErrRaw(self.io, "error: --slice is Mach-O only\n");
                return;
            }
            bin = macho_mod.parseSlice(va, self.bin_path, bin.data, bin.sha256, idx) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                return;
            };
        }
        if (p.base) |new_base| {
            bin = core.rebase(va, &bin, new_base) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                return;
            };
        }

        const out = if (state.as_json)
            core.runOp(self.io, self.gpa, &bin, op, p, null)
        else
            core.runOpText(self.io, self.gpa, &bin, op, p, null);
        const result = out catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        defer self.gpa.free(result);
        printOut(self.io, result);
        if (!std.mem.endsWith(u8, result, "\n")) printOut(self.io, "\n");
    }
};

// ---------------------------------------------------------------------------
// History: best-effort appends of raw input lines to ~/.aire_history.

fn homeDir() ?[]const u8 {
    // std.c.environ is the libc environ block (Linux/POSIX targets here).
    const envp = std.c.environ;
    var i: usize = 0;
    while (envp[i]) |entry| : (i += 1) {
        const s = std.mem.span(entry);
        if (std.mem.startsWith(u8, s, "HOME=")) {
            const v = s["HOME=".len..];
            if (v.len > 0) return v;
            return null;
        }
    }
    return null;
}

fn appendHistory(gpa: Allocator, hist_path: []const u8, line: []const u8) void {
    if (line.len == 0) return;
    const zbuf = gpa.alloc(u8, hist_path.len + 1) catch return;
    defer gpa.free(zbuf);
    @memcpy(zbuf[0..hist_path.len], hist_path);
    zbuf[hist_path.len] = 0;
    const zpath: [*:0]const u8 = @ptrCast(zbuf.ptr);
    const fd = std.c.open(zpath, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, @as(c_int, 0o644));
    if (fd < 0) return;
    defer _ = std.c.close(fd);
    const w1 = std.c.write(fd, line.ptr, line.len);
    _ = w1;
    const nl: [1]u8 = .{'\n'};
    _ = std.c.write(fd, &nl, 1);
}

// ---------------------------------------------------------------------------
// Entry point, wired from main.zig as `aire shell [initial-file]` (args are
// the tokens after `shell`). EOF on stdin exits 0; Ctrl-C default-kills.

pub fn run(io: std.Io, gpa: Allocator, args: []const []const u8) !void {
    var session = Session{
        .io = io,
        .gpa = gpa,
        .arena = std.heap.ArenaAllocator.init(gpa),
        .vars = std.StringHashMap([]const u8).init(gpa),
    };
    defer session.deinit();

    if (args.len >= 1 and args[0].len > 0) session.openCurrent(args[0]);

    const hist_path: ?[]u8 = blk: {
        const home = homeDir() orelse break :blk null;
        const p = std.fmt.allocPrint(gpa, "{s}/.aire_history", .{home}) catch break :blk null;
        break :blk p;
    };
    defer if (hist_path) |hp| gpa.free(hp);

    var rbuf: [65536]u8 = undefined;
    var freader = std.Io.File.stdin().reader(io, &rbuf);
    const reader = &freader.interface;

    while (true) {
        const prompt = formatPrompt(gpa, if (session.bin != null) session.bin_path else null) catch "(aire) ";
        defer gpa.free(prompt);
        printOut(io, prompt);

        // takeDelimiter (not Exclusive): Exclusive spins on EOF in 0.17.1
        // (see mcp.zig). An error or null means EOF/error: stop cleanly.
        const line = (reader.takeDelimiter('\n') catch break) orelse break;
        if (hist_path) |hp| appendHistory(gpa, hp, line);
        const kind = blockKindOf(line);
        if (kind == .for_loop or kind == .while_loop or kind == .if_stmt) {
            var buf: std.ArrayList([]const u8) = .empty;
            const first = gpa.dupe(u8, line) catch continue;
            buf.append(gpa, first) catch {
                gpa.free(first);
                continue;
            };
            var eof = false;
            var too_many = false;
            var aborted = false;
            while (findBlockEnd(buf.items, 0) == null) {
                if (buf.items.len >= max_block_lines) {
                    too_many = true;
                    break;
                }
                printOut(io, "> ");
                const next_opt: ?[]const u8 = reader.takeDelimiter('\n') catch null;
                if (next_opt == null) {
                    eof = true;
                    break;
                }
                const next = next_opt.?;
                if (hist_path) |hp| appendHistory(gpa, hp, next);
                const owned = gpa.dupe(u8, next) catch |err| {
                    printErr(io, gpa, "error: {s}\n", .{@errorName(err)});
                    aborted = true;
                    break;
                };
                buf.append(gpa, owned) catch |err| {
                    gpa.free(owned);
                    printErr(io, gpa, "error: {s}\n", .{@errorName(err)});
                    aborted = true;
                    break;
                };
            }
            var flow: Flow = .continue_;
            if (eof and findBlockEnd(buf.items, 0) == null) {
                printErrRaw(io, "error: incomplete block (EOF)\n");
            } else if (too_many) {
                printErr(io, gpa, "error: block too large (>{d} lines)\n", .{max_block_lines});
            } else if (!aborted) {
                flow = session.runLines(buf.items, 0, buf.items.len);
            }
            for (buf.items) |l| gpa.free(l);
            buf.deinit(gpa);
            if (flow == .exit) break;
            if (eof) break;
            continue;
        }
        if (session.execLine(line) == .exit) break;
    }
}

// ---------------------------------------------------------------------------
// Tests: pure helpers only (prompt formatting, classification, binary sniff).

test "formatPrompt with and without a file" {
    const alloc = std.testing.allocator;
    {
        const p = try formatPrompt(alloc, null);
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire) ", p);
    }
    {
        const p = try formatPrompt(alloc, "");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire) ", p);
    }
    {
        const p = try formatPrompt(alloc, "/usr/local/bin/aire");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire:aire) ", p);
    }
    {
        const p = try formatPrompt(alloc, "relative/path/prog.elf");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire:prog.elf) ", p);
    }
    {
        const p = try formatPrompt(alloc, "plainname");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire:plainname) ", p);
    }
    {
        // Trailing separator: segment is still the last real component.
        const p = try formatPrompt(alloc, "/a/b/");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire:b) ", p);
    }
    {
        // Root-only path has no segment: bare prompt.
        const p = try formatPrompt(alloc, "/");
        defer alloc.free(p);
        try std.testing.expectEqualStrings("(aire) ", p);
    }
}

test "lastSegment edge cases" {
    try std.testing.expectEqualStrings("c", lastSegment("/a/b/c"));
    try std.testing.expectEqualStrings("c", lastSegment("c"));
    try std.testing.expectEqualStrings("", lastSegment("/"));
    try std.testing.expectEqualStrings("", lastSegment("///"));
    try std.testing.expectEqualStrings("b", lastSegment("/a/b//"));
    try std.testing.expectEqualStrings("x.bin", lastSegment("a\\x.bin"));
    try std.testing.expectEqualStrings("", lastSegment(""));
}

test "classify command heads" {
    const cases = .{
        .{ "", Cmd.empty },
        .{ "#comment", Cmd.comment },
        .{ "open", Cmd.open_cmd },
        .{ "file", Cmd.open_cmd },
        .{ "close", Cmd.close_cmd },
        .{ "cd", Cmd.cd_cmd },
        .{ "pwd", Cmd.pwd_cmd },
        .{ "ls", Cmd.ls_cmd },
        .{ "cat", Cmd.cat_cmd },
        .{ "echo", Cmd.echo_cmd },
        .{ "let", Cmd.let_cmd },
        .{ "set", Cmd.set_cmd },
        .{ "run", Cmd.run_cmd },
        .{ "dbg", Cmd.dbg_cmd },
        .{ "help", Cmd.help_cmd },
        .{ "clear", Cmd.clear_cmd },
        .{ "exit", Cmd.exit_cmd },
        .{ "quit", Cmd.exit_cmd },
        .{ "!ls", Cmd.bang },
        .{ "!", Cmd.bang },
        .{ "!shell", Cmd.bang },
        .{ "info", Cmd.op_cmd },
        .{ "disasm", Cmd.op_cmd },
        .{ "sigscan", Cmd.op_cmd },
        .{ "bogusop", Cmd.op_cmd },
    };
    inline for (cases) |c| {
        try std.testing.expectEqual(c[1], classify(c[0]));
    }
}

test "looksBinary" {
    try std.testing.expect(!looksBinary(""));
    try std.testing.expect(!looksBinary("plain text\nwith lines\n"));
    try std.testing.expect(!looksBinary("\x01\x02\x7f\xfe not nul"));
    try std.testing.expect(looksBinary("abc\x00def"));
    try std.testing.expect(looksBinary("\x00"));
}
