//! Non-interactive script runner (`aire script`): replaces python/bash
//! glue for RE work with a deliberately tiny line-based language.
//!
//! Usage forms (args are the tokens after `aire script`):
//!   aire script <scriptfile> [key=value ...]
//!   aire script -c '<line>' ['<line>' ...]
//!   aire script --stdin        (key=value pairs may follow too)
//!
//! key=value arguments seed variables, usable as $NAME / ${NAME}.
//!
//! Language (one command per line):
//!   # comment            blank lines and #-lines are skipped
//!   file <path>          open binary; becomes the current file
//!   !shell cmd args...   escape hatch: run external command, print stdout
//!   let NAME = <expr>    integer expression evaluated when it parses
//!                        (numbers, $vars, + - * / % << >> & | ^ == < ...);
//!                        otherwise the raw text is stored (paths/words)
//!   for NAME in LO..HI   loop (LO..=HI inclusive), body until matching `end`
//!   while <expr>         loop while expr != 0, body until `end`
//!   if <expr>            branch, optional `else`, closed by `end`
//!                        (total loop iterations capped at 1,000,000)
//!   set <flags...>       persistent flags for subsequent op lines
//!   <op> [flags...]      core op on the current file (see core.Op)
//!   cd <dir>             change working directory (relative paths follow)
//!   pwd                  print working directory
//!   echo <text...>       print text ($-substitution applied)
//!   exit [code]          stop and exit the process with code
//!
//! $NAME / ${NAME} substitution runs on the whole line before tokenizing
//! (also inside quotes and echo text). Substitution repeats up to a cap
//! so `let A = $B` chains resolve, and a self-reference terminates.
//!
//! Tokenizing splits on spaces/tabs respecting single/double quotes:
//! no escapes inside single quotes; inside double quotes \n \\ \" \t \r
//! are decoded (any other \x keeps x, dropping the backslash).
//!
//! Op flags mirror src/main.zig: --json --offset --limit --min --addr
//! --len --max-insns --pattern --rip --depth --max-funcs --name --grep
//! --callers --reverse --unique --ignore-case --base --arch --section
//! --slice --skipdata --profile, plus one positional pattern. Both
//! `--flag value` and `--flag=value` forms work. Persistent `set` flags
//! seed every op line; line flags override them.
//!
//! Errors never abort the script: the failing line prints
//! `error: <name>` to stderr and execution continues. Only `exit`
//! (or a fatal usage/IO error starting the script) stops the process.
const std = @import("std");
const Allocator = std.mem.Allocator;
const core = @import("core.zig");
const fmt_mod = @import("fmt.zig");
const macho_mod = @import("macho.zig");
const model = @import("model.zig");

const usage =
    \\usage: aire script <scriptfile> [key=value ...]
    \\       aire script -c '<line>' ['<line>' ...]
    \\       aire script --stdin [key=value ...]
    \\
;

const max_subst_passes = 16;
const max_script_bytes = 16 << 20;

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested below): tokenize, substitute, parseLet.

fn isNameChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
        (c >= '0' and c <= '9') or c == '_';
}

/// Split `line` on spaces/tabs respecting single/double quotes. Returned
/// tokens are dupe'd into `alloc` (pass an arena allocator; lifetimes of
/// the tokens match the allocator's). An unterminated quote runs to EOL.
pub fn tokenize(alloc: Allocator, line: []const u8) ![][]const u8 {
    var tokens: std.ArrayList([]const u8) = .empty;
    errdefer tokens.deinit(alloc);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(alloc);

    var i: usize = 0;
    while (i < line.len) {
        // Skip separators between tokens.
        while (i < line.len and (line[i] == ' ' or line[i] == '\t')) i += 1;
        if (i >= line.len) break;

        buf.clearRetainingCapacity();
        var in_token = false;
        while (i < line.len) {
            const c = line[i];
            if (c == ' ' or c == '\t') break;
            if (c == '\'') {
                in_token = true;
                i += 1;
                while (i < line.len and line[i] != '\'') : (i += 1) {
                    try buf.append(alloc, line[i]);
                }
                if (i < line.len) i += 1; // closing quote
            } else if (c == '"') {
                in_token = true;
                i += 1;
                while (i < line.len and line[i] != '"') {
                    if (line[i] == '\\' and i + 1 < line.len) {
                        i += 1;
                        try buf.append(alloc, switch (line[i]) {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            '\\' => '\\',
                            '"' => '"',
                            '\'' => '\'',
                            else => line[i],
                        });
                        i += 1;
                    } else {
                        try buf.append(alloc, line[i]);
                        i += 1;
                    }
                }
                if (i < line.len) i += 1; // closing quote
            } else {
                in_token = true;
                try buf.append(alloc, c);
                i += 1;
            }
        }
        if (in_token) {
            try tokens.append(alloc, try alloc.dupe(u8, buf.items));
        }
    }
    return tokens.toOwnedSlice(alloc);
}

/// Replace $NAME and ${NAME} from `vars`, repeating until a pass makes
/// no substitution or `max_subst_passes` is hit (self-references like
/// A=$A therefore terminate with the literal text intact). Unknown
/// names are left untouched. Result is owned by `alloc` (arena-friendly:
/// intermediate passes are freed, which an arena mostly ignores).
pub fn substitute(alloc: Allocator, vars: *const std.StringHashMap([]const u8), line: []const u8) ![]const u8 {
    var current: []u8 = try alloc.dupe(u8, line);
    var pass: usize = 0;
    while (pass < max_subst_passes) : (pass += 1) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        var changed = false;
        var i: usize = 0;
        while (i < current.len) {
            const c = current[i];
            if (c != '$') {
                try out.append(alloc, c);
                i += 1;
                continue;
            }
            if (i + 1 < current.len and current[i + 1] == '{') {
                const close = std.mem.indexOfScalarPos(u8, current, i + 2, '}') orelse {
                    try out.append(alloc, c);
                    i += 1;
                    continue;
                };
                const name = current[i + 2 .. close];
                const val: ?[]const u8 = if (name.len > 0) vars.get(name) else null;
                if (val) |v| {
                    try out.appendSlice(alloc, v);
                    changed = true;
                } else {
                    try out.appendSlice(alloc, current[i .. close + 1]);
                }
                i = close + 1;
                continue;
            }
            var j = i + 1;
            while (j < current.len and isNameChar(current[j])) j += 1;
            if (j == i + 1) {
                // Lone '$' (end of line or punctuation follows): literal.
                try out.append(alloc, c);
                i += 1;
                continue;
            }
            if (vars.get(current[i + 1 .. j])) |val| {
                try out.appendSlice(alloc, val);
                changed = true;
            } else {
                try out.appendSlice(alloc, current[i..j]);
            }
            i = j;
        }
        if (!changed) {
            out.deinit(alloc);
            break;
        }
        const next = try out.toOwnedSlice(alloc);
        alloc.free(current);
        current = next;
    }
    return current;
}

pub const Let = struct {
    name: []const u8,
    value: []const u8,
};

/// Parse a tokenized `let` line. Accepts `let NAME = expr...` (extra
/// words are joined with single spaces) and `let NAME=expr`. Returns
/// null for anything else, including an empty or non-identifier name.
/// `value` borrows `tokens` unless words had to be joined (then `alloc`).
pub fn parseLet(alloc: Allocator, tokens: []const []const u8) !?Let {
    if (tokens.len < 2 or !std.mem.eql(u8, tokens[0], "let")) return null;
    var name = tokens[1];
    var value_tokens: []const []const u8 = &.{};
    if (std.mem.indexOfScalar(u8, name, '=')) |eq| {
        const head = name[0..eq];
        if (head.len == 0) return null;
        value_tokens = tokens[1..];
        // Rebuild the first token as its post-'=' tail for uniform joining.
        // (Rare path; alloc'd copy is fine.)
        const joined = try joinTokens(alloc, value_tokens, eq + 1);
        return .{ .name = head, .value = joined };
    }
    name = tokens[1];
    if (tokens.len < 4 or !std.mem.eql(u8, tokens[2], "=")) return null;
    if (name.len == 0) return null;
    for (name) |c| {
        if (!isNameChar(c)) return null;
    }
    const value = try joinTokens(alloc, tokens[3..], 0);
    return .{ .name = name, .value = value };
}

/// Join tokens[start..] with single spaces; when `skip_first` > 0 the
/// first token contributes only its bytes after that offset (the
/// NAME=expr attached form).
fn joinTokens(alloc: Allocator, tokens: []const []const u8, skip_first: usize) ![]const u8 {
    if (tokens.len == 0) return "";
    if (tokens.len == 1 and skip_first == 0) return tokens[0];
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (tokens, 0..) |t, idx| {
        if (idx > 0) try out.append(alloc, ' ');
        try out.appendSlice(alloc, if (idx == 0) t[@min(skip_first, t.len)..] else t);
    }
    return out.toOwnedSlice(alloc);
}

// ---------------------------------------------------------------------------
// Flag state shared by `set` lines and op lines (mirrors main.zig parsing).

pub const FlagState = struct {
    as_json: bool = false,
    params: core.Params = .{},
};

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

/// Apply flag tokens (both `--flag value` and `--flag=value`) into state.
/// Returns false after printing `error: ...` to stderr when a flag is
/// unknown, a value is missing, or a number/arch/profile does not parse;
/// the caller then skips the line. A bare non-flag token becomes the
/// positional pattern (last one wins, as in main.zig).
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

// ---------------------------------------------------------------------------
// IO helpers.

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


// ---------------------------------------------------------------------------
// Integer expressions (used by let, if/while conditions, for ranges).
// Grammar, loosest first: ||  &&  |  ^  &  == != < <= > >=  << >>  + -
// * / %  unary(- ~ !)  primary(number | $var | ${var} | ident | '(' expr ')').
// Variables resolve through the same map as $-substitution; unknown names
// and non-numeric text are errors, which is exactly what lets `let` keep
// plain strings untouched. Arithmetic wraps (no overflow traps).

pub const ExprError = error{ BadExpr, DivByZero, OutOfMemory };

const ExprParser = struct {
    s: []const u8,
    pos: usize = 0,
    vars: *const std.StringHashMap([]const u8),

    fn skipWs(self: *ExprParser) void {
        while (self.pos < self.s.len and (self.s[self.pos] == ' ' or self.s[self.pos] == '\t')) self.pos += 1;
    }
    fn peekWord(self: *ExprParser, w: []const u8) bool {
        self.skipWs();
        return std.mem.startsWith(u8, self.s[self.pos..], w);
    }
    fn eatWord(self: *ExprParser, w: []const u8) bool {
        if (!self.peekWord(w)) return false;
        self.pos += w.len;
        return true;
    }
    fn parseOr(self: *ExprParser) ExprError!i64 {
        var v = try self.parseAnd();
        while (self.eatWord("||")) {
            const r = try self.parseAnd();
            v = if (v != 0 or r != 0) @as(i64, 1) else 0;
        }
        return v;
    }
    fn parseAnd(self: *ExprParser) ExprError!i64 {
        var v = try self.parseBitor();
        while (self.eatWord("&&")) {
            const r = try self.parseBitor();
            v = if (v != 0 and r != 0) @as(i64, 1) else 0;
        }
        return v;
    }
    fn parseBitor(self: *ExprParser) ExprError!i64 {
        var v = try self.parseBitxor();
        while (true) {
            self.skipWs();
            if (self.pos < self.s.len and self.s[self.pos] == '|' and !self.peekNext('|')) {
                self.pos += 1;
                const r = try self.parseBitxor();
                v = @bitCast(@as(u64, @bitCast(v)) | @as(u64, @bitCast(r)));
            } else break;
        }
        return v;
    }
    fn peekNext(self: *ExprParser, c: u8) bool {
        return self.pos + 1 < self.s.len and self.s[self.pos + 1] == c;
    }
    fn parseBitxor(self: *ExprParser) ExprError!i64 {
        var v = try self.parseBitand();
        while (true) {
            self.skipWs();
            if (self.pos < self.s.len and self.s[self.pos] == '^') {
                self.pos += 1;
                const r = try self.parseBitand();
                v = @bitCast(@as(u64, @bitCast(v)) ^ @as(u64, @bitCast(r)));
            } else break;
        }
        return v;
    }
    fn parseBitand(self: *ExprParser) ExprError!i64 {
        var v = try self.parseCmp();
        while (true) {
            self.skipWs();
            if (self.pos < self.s.len and self.s[self.pos] == '&' and !self.peekNext('&')) {
                self.pos += 1;
                const r = try self.parseCmp();
                v = @bitCast(@as(u64, @bitCast(v)) & @as(u64, @bitCast(r)));
            } else break;
        }
        return v;
    }
    fn parseCmp(self: *ExprParser) ExprError!i64 {
        var v = try self.parseShift();
        const ops = [_][]const u8{ "==", "!=", "<=", ">=", "<", ">" };
        inline for (ops) |op| {
            if (self.eatWord(op)) {
                const r = try self.parseShift();
                v = switch (op[0]) {
                    '=' => @as(i64, @intFromBool(v == r)),
                    '!' => @as(i64, @intFromBool(v != r)),
                    '>' => if (op.len == 2) @as(i64, @intFromBool(v >= r)) else @as(i64, @intFromBool(v > r)),
                    else => if (op.len == 2) @as(i64, @intFromBool(v <= r)) else @as(i64, @intFromBool(v < r)),
                };
                return v;
            }
        }
        return v;
    }
    fn parseShift(self: *ExprParser) ExprError!i64 {
        var v = try self.parseAdd();
        while (true) {
            if (self.eatWord("<<")) {
                const r = try self.parseAdd();
                const sh: u6 = @intCast(@as(u64, @bitCast(r)) & 63);
                v = @bitCast(@as(u64, @bitCast(v)) << sh);
            } else if (self.eatWord(">>")) {
                const r = try self.parseAdd();
                const sh: u6 = @intCast(@as(u64, @bitCast(r)) & 63);
                v = v >> sh;
            } else break;
        }
        return v;
    }
    fn parseAdd(self: *ExprParser) ExprError!i64 {
        var v = try self.parseMul();
        while (true) {
            self.skipWs();
            if (self.pos >= self.s.len) break;
            const c = self.s[self.pos];
            if (c == '+') {
                self.pos += 1;
                v +%= try self.parseMul();
            } else if (c == '-') {
                self.pos += 1;
                v -%= try self.parseMul();
            } else break;
        }
        return v;
    }
    fn parseMul(self: *ExprParser) ExprError!i64 {
        var v = try self.parseUnary();
        while (true) {
            self.skipWs();
            if (self.pos >= self.s.len) break;
            const c = self.s[self.pos];
            if (c == '*') {
                self.pos += 1;
                v *%= try self.parseUnary();
            } else if (c == '/') {
                self.pos += 1;
                const r = try self.parseUnary();
                if (r == 0) return error.DivByZero;
                if (v == std.math.minInt(i64) and r == -1) {
                    v = std.math.minInt(i64);
                } else {
                    v = @divTrunc(v, r);
                }
            } else if (c == '%') {
                self.pos += 1;
                const r = try self.parseUnary();
                if (r == 0) return error.DivByZero;
                if (v == std.math.minInt(i64) and r == -1) {
                    v = 0;
                } else {
                    v = @rem(v, r);
                }
            } else break;
        }
        return v;
    }
    fn parseUnary(self: *ExprParser) ExprError!i64 {
        self.skipWs();
        if (self.pos < self.s.len) {
            const c = self.s[self.pos];
            if (c == '-') {
                self.pos += 1;
                return -%try self.parseUnary();
            }
            if (c == '+') {
                self.pos += 1;
                return try self.parseUnary();
            }
            if (c == '~') {
                self.pos += 1;
                return ~try self.parseUnary();
            }
            if (c == '!') {
                self.pos += 1;
                return @as(i64, @intFromBool((try self.parseUnary()) == 0));
            }
        }
        return self.parsePrimary();
    }
    fn parsePrimary(self: *ExprParser) ExprError!i64 {
        self.skipWs();
        if (self.pos >= self.s.len) return error.BadExpr;
        const c = self.s[self.pos];
        if (c == '(') {
            self.pos += 1;
            const v = try self.parseOr();
            self.skipWs();
            if (self.pos >= self.s.len or self.s[self.pos] != ')') return error.BadExpr;
            self.pos += 1;
            return v;
        }
        if (c == '$') {
            self.pos += 1;
            var braced = false;
            if (self.pos < self.s.len and self.s[self.pos] == '{') {
                braced = true;
                self.pos += 1;
            }
            const start = self.pos;
            while (self.pos < self.s.len and isNameChar(self.s[self.pos])) self.pos += 1;
            if (braced) {
                if (self.pos >= self.s.len or self.s[self.pos] != '}') return error.BadExpr;
            }
            const name = self.s[start..self.pos];
            if (braced) self.pos += 1;
            return self.varValue(name);
        }
        if (std.ascii.isDigit(c)) {
            const start = self.pos;
            while (self.pos < self.s.len and (std.ascii.isDigit(self.s[self.pos]) or self.s[self.pos] == 'x' or self.s[self.pos] == 'X' or (self.s[self.pos] >= 'a' and self.s[self.pos] <= 'f') or (self.s[self.pos] >= 'A' and self.s[self.pos] <= 'F'))) self.pos += 1;
            return std.fmt.parseInt(i64, self.s[start..self.pos], 0) catch return error.BadExpr;
        }
        if (isNameChar(c) and !std.ascii.isDigit(c)) {
            const start = self.pos;
            while (self.pos < self.s.len and isNameChar(self.s[self.pos])) self.pos += 1;
            return self.varValue(self.s[start..self.pos]);
        }
        return error.BadExpr;
    }
    fn varValue(self: *ExprParser, name: []const u8) ExprError!i64 {
        const raw = self.vars.get(name) orelse return error.BadExpr;
        return std.fmt.parseInt(i64, std.mem.trim(u8, raw, " \t"), 0) catch return error.BadExpr;
    }
};

/// Evaluate a full integer expression; trailing junk is an error.
pub fn evalExpr(vars: *const std.StringHashMap([]const u8), text: []const u8) ExprError!i64 {
    var p = ExprParser{ .s = std.mem.trim(u8, text, " \t"), .vars = vars };
    if (p.s.len == 0) return error.BadExpr;
    const v = try p.parseOr();
    p.skipWs();
    if (p.pos != p.s.len) return error.BadExpr;
    return v;
}

pub const BlockKind = enum { other, for_loop, while_loop, if_stmt, else_stmt, end_stmt };

pub fn blockKindOf(raw: []const u8) BlockKind {
    const t = std.mem.trim(u8, raw, " \t\r");
    if (t.len == 0 or t[0] == '#') return .other;
    var end: usize = 0;
    while (end < t.len and t[end] != ' ' and t[end] != '\t') end += 1;
    const head = t[0..end];
    if (std.mem.eql(u8, head, "for")) return .for_loop;
    if (std.mem.eql(u8, head, "while")) return .while_loop;
    if (std.mem.eql(u8, head, "if")) return .if_stmt;
    if (std.mem.eql(u8, head, "else")) return .else_stmt;
    if (std.mem.eql(u8, head, "end")) return .end_stmt;
    return .other;
}

pub const BlockSpan = struct { end_at: usize, else_at: ?usize };

/// Find the `end` matching the opener at `start` (and its top-level
/// `else` for if-blocks). Returns null when unterminated.
pub fn findBlockEnd(lines: []const []const u8, start: usize) ?BlockSpan {
    var depth: usize = 0;
    var else_at: ?usize = null;
    var i = start;
    while (i < lines.len) : (i += 1) {
        switch (blockKindOf(lines[i])) {
            .for_loop, .while_loop, .if_stmt => depth += 1,
            .else_stmt => {
                if (depth == 1 and else_at == null) else_at = i;
            },
            .end_stmt => {
                depth -= 1;
                if (depth == 0) return .{ .end_at = i, .else_at = else_at };
            },
            .other => {},
        }
    }
    return null;
}

pub const ForSpec = struct { name: []const u8, lo: i64, hi: i64, inclusive: bool };

/// Parse `for NAME in LO..HI` / `LO..=HI` (already $-substituted).
pub fn parseForHeader(alloc: Allocator, vars: *const std.StringHashMap([]const u8), text: []const u8) !ForSpec {
    const toks = try tokenize(alloc, text);
    if (toks.len != 4 or !std.mem.eql(u8, toks[2], "in")) return error.BadExpr;
    const range = toks[3];
    const dots = std.mem.indexOf(u8, range, "..=") orelse std.mem.indexOf(u8, range, "..") orelse return error.BadExpr;
    const inclusive = std.mem.startsWith(u8, range[dots..], "..=");
    const lo_text = range[0..dots];
    const hi_text = range[dots + @as(usize, if (inclusive) 3 else 2)..];
    return .{
        .name = toks[1],
        .lo = try evalExpr(vars, lo_text),
        .hi = try evalExpr(vars, hi_text),
        .inclusive = inclusive,
    };
}

// ---------------------------------------------------------------------------
// Runner.

const Runner = struct {
    io: std.Io,
    gpa: Allocator,
    /// Script-lifetime arena: variables, token copies, persistent flag
    /// values (pattern/section/name slices must outlive their line).
    arena: std.heap.ArenaAllocator,
    vars: std.StringHashMap([]const u8),
    flags: FlagState = .{},
    /// Current binary, owned by `bin_arena` (rebuilt on each `file`).
    bin_arena: ?std.heap.ArenaAllocator = null,
    bin: ?model.Binary = null,
    bin_path: []const u8 = "",
    /// Total loop-body executions across the whole run (runaway guard).
    iter_budget: u64 = 1_000_000,

    fn sa(self: *Runner) Allocator {
        return self.arena.allocator();
    }

    fn deinit(self: *Runner) void {
        if (self.bin_arena) |*ba| ba.deinit();
        self.vars.deinit();
        self.arena.deinit();
    }

    fn setVar(self: *Runner, name: []const u8, value: []const u8) !void {
        const owned_name = try self.sa().dupe(u8, name);
        const owned_val = try self.sa().dupe(u8, value);
        try self.vars.put(owned_name, owned_val);
    }

    fn seedKv(self: *Runner, arg: []const u8) bool {
        const eq = std.mem.indexOfScalar(u8, arg, '=') orelse return false;
        if (eq == 0) return false;
        self.setVar(arg[0..eq], arg[eq + 1 ..]) catch {};
        return true;
    }

    fn openCurrent(self: *Runner, path: []const u8) void {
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

    fn evalLineExpr(self: *Runner, text: []const u8) ?i64 {
        const expanded = substitute(self.sa(), &self.vars, text) catch return null;
        return evalExpr(&self.vars, expanded) catch null;
    }

    fn restAfterHead(line: []const u8) []const u8 {
        const t = std.mem.trim(u8, line, " \t\r");
        var i: usize = 0;
        while (i < t.len and t[i] != ' ' and t[i] != '\t') i += 1;
        return std.mem.trim(u8, t[i..], " \t");
    }

    fn spendIter(self: *Runner) bool {
        if (self.iter_budget == 0) {
            printErrRaw(self.io, "error: loop iteration budget exhausted\n");
            return false;
        }
        self.iter_budget -= 1;
        return true;
    }

    /// Execute lines[lo..hi], interpreting for/while/if blocks. Blocks are
    /// matched by keyword lines (`end`, optional top-level `else` for if).
    fn runLines(self: *Runner, lines: []const []const u8, lo: usize, hi: usize) void {
        var i = lo;
        while (i < hi) {
            switch (blockKindOf(lines[i])) {
                .other => {
                    self.execLine(lines[i]);
                    i += 1;
                },
                .else_stmt, .end_stmt => {
                    printErr(self.io, self.gpa, "error: stray {s}\n", .{std.mem.trim(u8, lines[i], " \t")});
                    i += 1;
                },
                .if_stmt => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: if without end\n");
                        return;
                    };
                    const cond = self.evalLineExpr(restAfterHead(lines[i])) orelse 0;
                    if (cond != 0) {
                        self.runLines(lines, i + 1, span.else_at orelse span.end_at);
                    } else if (span.else_at) |e| {
                        self.runLines(lines, e + 1, span.end_at);
                    }
                    i = span.end_at + 1;
                },
                .while_loop => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: while without end\n");
                        return;
                    };
                    while (true) {
                        const cond = self.evalLineExpr(restAfterHead(lines[i])) orelse 0;
                        if (cond == 0) break;
                        if (!self.spendIter()) break;
                        self.runLines(lines, i + 1, span.end_at);
                    }
                    i = span.end_at + 1;
                },
                .for_loop => {
                    const span = findBlockEnd(lines, i) orelse {
                        printErrRaw(self.io, "error: for without end\n");
                        return;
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
                        self.runLines(lines, i + 1, span.end_at);
                        if (v == std.math.maxInt(i64)) break;
                        v += 1;
                    }
                    i = span.end_at + 1;
                },
            }
        }
    }

    fn execLine(self: *Runner, raw_line: []const u8) void {
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') return;

        const expanded = substitute(self.sa(), &self.vars, trimmed) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        const tokens = tokenize(self.sa(), expanded) catch |err| {
            printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            return;
        };
        if (tokens.len == 0) return;
        const head = tokens[0];

        if (std.mem.eql(u8, head, "file")) {
            if (tokens.len < 2) {
                printErrRaw(self.io, "error: file needs a path\n");
                return;
            }
            self.openCurrent(tokens[1]);
        } else if (std.mem.eql(u8, head, "!shell")) {
            self.execShell(tokens[1..]);
        } else if (std.mem.eql(u8, head, "let")) {
            const assignment = parseLet(self.sa(), tokens) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                return;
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
        } else if (std.mem.eql(u8, head, "set")) {
            if (tokens.len < 2) {
                printErrRaw(self.io, "error: set needs a flag\n");
                return;
            }
            _ = applyFlags(self.io, self.gpa, &self.flags, tokens[1..]);
        } else if (std.mem.eql(u8, head, "exit")) {
            var code: u64 = 0;
            if (tokens.len >= 2) code = parseU64(tokens[1]) orelse 0;
            std.process.exit(@intCast(@min(code, 255)));
        } else if (std.mem.eql(u8, head, "cd")) {
            if (tokens.len < 2) {
                printErrRaw(self.io, "error: cd needs a directory\n");
                return;
            }
            std.process.setCurrentPath(self.io, tokens[1]) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
            };
        } else if (std.mem.eql(u8, head, "pwd")) {
            const cwd = std.process.currentPathAlloc(self.io, self.gpa) catch |err| {
                printErr(self.io, self.gpa, "error: {s}\n", .{@errorName(err)});
                return;
            };
            defer self.gpa.free(cwd);
            printOut(self.io, cwd);
            printOut(self.io, "\n");
        } else if (std.mem.eql(u8, head, "echo")) {
            for (tokens[1..], 0..) |t, idx| {
                if (idx > 0) printOut(self.io, " ");
                printOut(self.io, t);
            }
            printOut(self.io, "\n");
        } else {
            self.execOp(head, tokens[1..]);
        }
    }

    fn execShell(self: *Runner, argv: []const []const u8) void {
        if (argv.len == 0) {
            printErrRaw(self.io, "error: !shell needs a command\n");
            return;
        }
        const result = std.process.run(self.gpa, self.io, .{
            .argv = argv,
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

    /// Op lines: persistent flags seeded by `set`, overridden by line
    /// flags; positional token becomes the pattern. --slice/--base
    /// rewrite the binary view per op, exactly as main.zig does at open.
    fn execOp(self: *Runner, op_name: []const u8, flag_tokens: []const []const u8) void {
        const op = core.Op.fromName(op_name) orelse {
            printErr(self.io, self.gpa, "error: unknown op: {s}\n", .{op_name});
            return;
        };
        var bin = self.bin orelse {
            printErrRaw(self.io, "error: no file loaded (use `file <path>`)\n");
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

fn readStdinLines(io: std.Io, alloc: Allocator) ![][]const u8 {
    var rbuf: [65536]u8 = undefined;
    var freader = std.Io.File.stdin().reader(io, &rbuf);
    const reader = &freader.interface;
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer lines.deinit(alloc);
    while (true) {
        const line = reader.takeDelimiter('\n') catch break;
        if (line == null) break;
        try lines.append(alloc, try alloc.dupe(u8, line.?));
    }
    return lines.toOwnedSlice(alloc);
}

/// Entry point wired from main.zig as `aire script ...` passes the
/// tokens after `script`. Non-interactive: reads a file, -c lines, or
/// stdin, then executes line by line. `exit [code]` lines terminate
/// the process directly; other errors are reported and skipped.
pub fn run(io: std.Io, gpa: Allocator, args: []const []const u8) !void {
    if (args.len == 0) {
        printErrRaw(io, usage);
        std.process.exit(1);
    }

    var runner = Runner{
        .io = io,
        .gpa = gpa,
        .arena = std.heap.ArenaAllocator.init(gpa),
        .vars = std.StringHashMap([]const u8).init(gpa),
    };
    defer runner.deinit();
    const sa = runner.sa();

    var lines: []const []const u8 = &.{};
    if (std.mem.eql(u8, args[0], "--stdin")) {
        for (args[1..]) |a| _ = runner.seedKv(a);
        lines = try readStdinLines(io, sa);
    } else if (std.mem.eql(u8, args[0], "-c")) {
        if (args.len < 2) {
            printErrRaw(io, usage);
            std.process.exit(1);
        }
        var clines: std.ArrayList([]const u8) = .empty;
        for (args[1..]) |a| {
            if (std.mem.eql(u8, a, "-c")) continue;
            try clines.append(sa, a);
        }
        lines = try clines.toOwnedSlice(sa);
    } else {
        for (args[1..]) |a| {
            if (!runner.seedKv(a)) {
                printErr(io, gpa, "error: want key=value argument, got: {s}\n", .{a});
                std.process.exit(1);
            }
        }
        const content = std.Io.Dir.cwd().readFileAlloc(io, args[0], sa, .limited(max_script_bytes)) catch |err| {
            printErr(io, gpa, "error: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        };
        var split: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, content, '\n');
        while (it.next()) |l| try split.append(sa, l);
        lines = try split.toOwnedSlice(sa);
    }

    runner.runLines(lines, 0, lines.len);
}

// ---------------------------------------------------------------------------
// Tests: pure helpers only (tokenizer, substitution, let parsing).
// A test arena backs every allocation, so nothing here needs freeing
// beyond the arena itself.

fn testArena() std.heap.ArenaAllocator {
    return std.heap.ArenaAllocator.init(std.testing.allocator);
}

test "tokenize plain words" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    const toks = try tokenize(alloc, "disasm --addr 0x401000 --len 32");
    try std.testing.expectEqual(@as(usize, 5), toks.len);
    try std.testing.expectEqualStrings("disasm", toks[0]);
    try std.testing.expectEqualStrings("--addr", toks[1]);
    try std.testing.expectEqualStrings("0x401000", toks[2]);
    try std.testing.expectEqualStrings("--len", toks[3]);
    try std.testing.expectEqualStrings("32", toks[4]);
}

test "tokenize quotes and escapes" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();

    // Double quotes group spaces; \n decodes.
    var toks = try tokenize(alloc, "echo \"a b\\nc\" tail");
    try std.testing.expectEqual(@as(usize, 3), toks.len);
    try std.testing.expectEqualStrings("a b\nc", toks[1]);
    try std.testing.expectEqualStrings("tail", toks[2]);

    // Single quotes group spaces; no escapes inside.
    toks = try tokenize(alloc, "echo 'a\\nb' x");
    try std.testing.expectEqual(@as(usize, 3), toks.len);
    try std.testing.expectEqualStrings("a\\nb", toks[1]);

    // Empty quoted token and quote/unquoted concatenation.
    toks = try tokenize(alloc, "echo \"\" a\"b c\"d");
    try std.testing.expectEqual(@as(usize, 3), toks.len);
    try std.testing.expectEqualStrings("", toks[1]);
    try std.testing.expectEqualStrings("ab cd", toks[2]);

    // Unterminated quote runs to end of line.
    toks = try tokenize(alloc, "echo \"open");
    try std.testing.expectEqual(@as(usize, 2), toks.len);
    try std.testing.expectEqualStrings("open", toks[1]);

    // Tabs are separators; blank line yields nothing.
    toks = try tokenize(alloc, "a\tb  c");
    try std.testing.expectEqual(@as(usize, 3), toks.len);
    toks = try tokenize(alloc, "   ");
    try std.testing.expectEqual(@as(usize, 0), toks.len);
}

test "substitute variables" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);
    try vars.put("ADDR", "0x401000");
    try vars.put("B", "$ADDR");
    try vars.put("C", "${B}");

    var out = try substitute(alloc, &vars, "disasm --addr $ADDR");
    try std.testing.expectEqualStrings("disasm --addr 0x401000", out);

    out = try substitute(alloc, &vars, "x ${ADDR} y");
    try std.testing.expectEqualStrings("x 0x401000 y", out);

    // Chained references resolve across passes.
    out = try substitute(alloc, &vars, "$C");
    try std.testing.expectEqualStrings("0x401000", out);

    // Unknown names and a lone trailing $ stay literal.
    out = try substitute(alloc, &vars, "$NOPE end$");
    try std.testing.expectEqualStrings("$NOPE end$", out);

    // Name boundary: $ADDR2 is a different (unknown) name.
    out = try substitute(alloc, &vars, "$ADDR2");
    try std.testing.expectEqualStrings("$ADDR2", out);
}

test "substitute self-reference terminates" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);
    try vars.put("A", "$A");
    const out = try substitute(alloc, &vars, "$A");
    try std.testing.expectEqualStrings("$A", out);
}

test "parseLet forms" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();

    var toks = try tokenize(alloc, "let ADDR = 0x401000");
    var assignment = (try parseLet(alloc, toks)).?;
    try std.testing.expectEqualStrings("ADDR", assignment.name);
    try std.testing.expectEqualStrings("0x401000", assignment.value);

    toks = try tokenize(alloc, "let PAT = \"48 8B ??\"");
    assignment = (try parseLet(alloc, toks)).?;
    try std.testing.expectEqualStrings("PAT", assignment.name);
    try std.testing.expectEqualStrings("48 8B ??", assignment.value);

    // Attached NAME=expr form.
    toks = try tokenize(alloc, "let LIMIT=50");
    assignment = (try parseLet(alloc, toks)).?;
    try std.testing.expectEqualStrings("LIMIT", assignment.name);
    try std.testing.expectEqualStrings("50", assignment.value);

    // Unquoted multi-word values join with single spaces.
    toks = try tokenize(alloc, "let X = a b c");
    assignment = (try parseLet(alloc, toks)).?;
    try std.testing.expectEqualStrings("a b c", assignment.value);

    // Rejections: missing '=', missing value, empty/invalid name.
    try std.testing.expect((try parseLet(alloc, try tokenize(alloc, "let X 5"))) == null);
    try std.testing.expect((try parseLet(alloc, try tokenize(alloc, "let X ="))) == null);
    try std.testing.expect((try parseLet(alloc, try tokenize(alloc, "let = 5"))) == null);
    try std.testing.expect((try parseLet(alloc, try tokenize(alloc, "let X-Y = 5"))) == null);
    try std.testing.expect((try parseLet(alloc, try tokenize(alloc, "echo hi"))) == null);
}

test "let then substitute round trip" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);

    const toks = try tokenize(alloc, "let BASE = 0x140000000");
    const assignment = (try parseLet(alloc, toks)).?;
    try vars.put(assignment.name, assignment.value);

    const out = try substitute(alloc, &vars, "disasm --addr $BASE");
    try std.testing.expectEqualStrings("disasm --addr 0x140000000", out);
}

test "evalExpr arithmetic, precedence, hex, comparisons" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);
    try vars.put("x", "0x10");
    try std.testing.expectEqual(@as(i64, 14), try evalExpr(&vars, "2 + 3 * 4"));
    try std.testing.expectEqual(@as(i64, 20), try evalExpr(&vars, "(2 + 3) * 4"));
    try std.testing.expectEqual(@as(i64, 17), try evalExpr(&vars, "$x + 1"));
    try std.testing.expectEqual(@as(i64, 17), try evalExpr(&vars, "x + 1"));
    try std.testing.expectEqual(@as(i64, 1), try evalExpr(&vars, "5 > 3 && 2 == 2"));
    try std.testing.expectEqual(@as(i64, 0), try evalExpr(&vars, "5 < 3 || 2 != 2"));
    try std.testing.expectEqual(@as(i64, 32), try evalExpr(&vars, "1 << 5"));
    try std.testing.expectEqual(@as(i64, 7), try evalExpr(&vars, "0xff & 0x1f >> 2"));
    try std.testing.expectEqual(@as(i64, -3), try evalExpr(&vars, "-7 / 2"));
    try std.testing.expectEqual(@as(i64, -1), try evalExpr(&vars, "-7 % 2"));
    try std.testing.expectEqual(@as(i64, 1), try evalExpr(&vars, "!0"));
    try std.testing.expectEqual(@as(i64, 512), try evalExpr(&vars, "0x200"));
}

test "evalExpr rejects junk, unknown names, division by zero" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);
    try std.testing.expectError(error.BadExpr, evalExpr(&vars, "hello world"));
    try std.testing.expectError(error.BadExpr, evalExpr(&vars, "$missing + 1"));
    try std.testing.expectError(error.BadExpr, evalExpr(&vars, "1 +"));
    try std.testing.expectError(error.BadExpr, evalExpr(&vars, ""));
    try std.testing.expectError(error.DivByZero, evalExpr(&vars, "1 / 0"));
    try std.testing.expectError(error.DivByZero, evalExpr(&vars, "1 % 0"));
}

test "parseForHeader ranges and findBlockEnd nesting" {
    var arena = testArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var vars = std.StringHashMap([]const u8).init(alloc);
    try vars.put("n", "3");
    const spec = try parseForHeader(alloc, &vars, "for i in 0..$n");
    try std.testing.expectEqualStrings("i", spec.name);
    try std.testing.expectEqual(@as(i64, 0), spec.lo);
    try std.testing.expectEqual(@as(i64, 3), spec.hi);
    try std.testing.expect(!spec.inclusive);
    const inc = try parseForHeader(alloc, &vars, "for k in 1..=2");
    try std.testing.expect(inc.inclusive);
    const lines = [_][]const u8{ "if $x", "echo a", "for i in 0..2", "echo b", "end", "else", "echo c", "end", "echo d" };
    const span = findBlockEnd(&lines, 0) orelse return error.TestExpectedEqual;
    try std.testing.expectEqual(@as(usize, 7), span.end_at);
    try std.testing.expectEqual(@as(usize, 5), span.else_at.?);
    try std.testing.expect(findBlockEnd(&lines, 2) != null);
    try std.testing.expect(findBlockEnd(&lines, 8) == null);
}
