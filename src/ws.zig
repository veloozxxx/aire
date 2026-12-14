//! aire ws — workspace search over a directory tree of binaries.
//! The single-file ops in core.zig scan one Binary; `ws` is the same scans
//! fanned out over every regular file under <dir>, so a big RE project
//! (a folder of .so/.dll dumps, a game install, a firmware dump) can be
//! searched without grep/find/python glue:
//!
//!   aire ws <dir> find_bytes <pattern> [--json] [--limit N] [--max-files N]
//!                                    [--threads N] [--ext .so,.dll,.exe]
//!   aire ws <dir> find_text  <text>    [--ignore-case] [--json] ...
//!   aire ws <dir> strings    <substr>  [--json] [--max-files N]
//!   aire ws <dir> survey               [--json] [--max-files N]
//!
//! find_bytes/find_text treat every regular file as raw bytes ( binaries or
//! not) capped at 256 MiB/file. strings/survey open files through fmt.zig and
//! silently skip anything that does not parse as PE/ELF/Mach-O.
//!
//! --limit caps total printed hits (default 1000); JSON reports
//! `"truncated":true` when more hits existed (or a per-file cap fired).
//! --max-files caps the walked file list (default 10000). Recursion depth
//! is capped at 32, paths at 4096 bytes, symlinked entries are skipped.
//! Output is sorted by path regardless of thread count.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const fmt_mod = @import("fmt.zig");
const scan = @import("scan.zig");

pub const default_max_files: usize = 10_000;
pub const default_limit: usize = 1000;
pub const max_threads: usize = 16;
pub const max_depth: usize = 32;
pub const max_path_bytes: usize = 4096;
/// Raw-read cap for find_bytes/find_text (files larger than this are skipped).
pub const max_raw_file_bytes: u64 = 256 << 20;
/// Read cap for strings/survey parsing, matching fmt.openFile.
pub const max_parse_file_bytes: u64 = 512 << 20;
/// Strings hits are stored/printed truncated to this many bytes.
pub const string_text_cap: usize = 200;
/// Minimum printable-run length for the `strings` op (core.zig default).
pub const strings_min_len: usize = 5;

pub const usage =
    \\usage: aire ws <dir> find_bytes <pattern> [--json] [--limit N] [--max-files N] [--threads N] [--ext .so,.dll,.exe]
    \\       aire ws <dir> find_text <text> [--ignore-case] [--json] ...
    \\       aire ws <dir> strings <text-substr> [--json] [--max-files N]
    \\       aire ws <dir> survey [--json] [--max-files N]
    \\
;

pub const Op = enum {
    find_bytes,
    find_text,
    strings,
    survey,

    pub fn fromName(s: []const u8) ?Op {
        return std.meta.stringToEnum(Op, s);
    }

    pub fn name(self: Op) []const u8 {
        return @tagName(self);
    }
};

pub const Options = struct {
    dir: []const u8,
    op: Op,
    /// Pattern/text/substring argument; null for survey.
    query: ?[]const u8 = null,
    json: bool = false,
    ignore_case: bool = false,
    /// Total hits cap across all files.
    limit: usize = default_limit,
    max_files: usize = default_max_files,
    /// null = logical cores capped at max_threads.
    threads: ?usize = null,
    /// Raw `--ext` value (comma list); null = every extension passes.
    ext_spec: ?[]const u8 = null,
};

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 0) catch null;
}

/// Flag value: `--limit 5` or `--limit=5`. Missing value is an error.
fn flagValue(args: []const []const u8, i: *usize, flag: []const u8) ![]const u8 {
    const a = args[i.*];
    if (std.mem.startsWith(u8, a, flag) and a.len > flag.len and a[flag.len] == '=') {
        const v = a[flag.len + 1 ..];
        if (v.len == 0) return error.InvalidArgument;
        return v;
    }
    if (i.* + 1 >= args.len) return error.InvalidArgument;
    i.* += 1;
    return args[i.*];
}

fn flagMatches(a: []const u8, flag: []const u8) bool {
    return std.mem.eql(u8, a, flag) or
        (std.mem.startsWith(u8, a, flag) and a.len > flag.len and a[flag.len] == '=');
}

/// Parse args after `aire ws`: <dir> <op> [query] [flags...]. Flags may be
/// interleaved with the query. Pure: no allocation, slices borrow `args`.
pub fn parseArgs(args: []const []const u8) !Options {
    if (args.len < 2) return error.InvalidArgument;
    const dir = args[0];
    if (dir.len == 0) return error.InvalidArgument;
    const op = Op.fromName(args[1]) orelse return error.InvalidArgument;

    var opts = Options{ .dir = dir, .op = op };
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (flagMatches(a, "--json")) {
            opts.json = true;
        } else if (flagMatches(a, "--ignore-case")) {
            opts.ignore_case = true;
        } else if (flagMatches(a, "--limit")) {
            const v = parseU64(try flagValue(args, &i, "--limit")) orelse return error.InvalidArgument;
            opts.limit = @intCast(v);
        } else if (flagMatches(a, "--max-files")) {
            const v = parseU64(try flagValue(args, &i, "--max-files")) orelse return error.InvalidArgument;
            if (v == 0) return error.InvalidArgument;
            opts.max_files = @intCast(v);
        } else if (flagMatches(a, "--threads")) {
            const v = parseU64(try flagValue(args, &i, "--threads")) orelse return error.InvalidArgument;
            if (v == 0) return error.InvalidArgument;
            opts.threads = @intCast(v);
        } else if (flagMatches(a, "--ext")) {
            opts.ext_spec = try flagValue(args, &i, "--ext");
            if (opts.ext_spec.?.len == 0) return error.InvalidArgument;
        } else if (std.mem.startsWith(u8, a, "--")) {
            return error.InvalidArgument;
        } else {
            // First bare word is the query; a second one is a usage error.
            if (opts.query != null) return error.InvalidArgument;
            opts.query = a;
        }
    }
    switch (op) {
        .find_bytes, .find_text, .strings => {
            const q = opts.query orelse return error.InvalidArgument;
            if (q.len == 0) return error.InvalidArgument;
        },
        .survey => {
            if (opts.query != null) return error.InvalidArgument;
        },
    }
    return opts;
}

/// Join dir+name with one separator. `dir` may or may not end in '/'.
pub fn joinPath(alloc: Allocator, dir: []const u8, name: []const u8) ![]u8 {
    if (dir.len == 0) return alloc.dupe(u8, name);
    const sep: u8 = std.fs.path.sep;
    const n = if (name.len > 0 and name[0] == sep) name[1..] else name;
    if (dir[dir.len - 1] == sep) return std.fmt.allocPrint(alloc, "{s}{s}", .{ dir, n });
    return std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, n });
}

/// Extension filter: `spec` is a comma list like ".so,.dll,.exe" (leading
/// dot optional per entry, case-insensitive). Null/empty passes everything.
pub fn extPasses(path: []const u8, spec: ?[]const u8) bool {
    const s = spec orelse return true;
    if (s.len == 0) return true;
    const ext = extensionOf(path) orelse return false;
    var it = std.mem.tokenizeScalar(u8, s, ',');
    while (it.next()) |tok| {
        const t = std.mem.trim(u8, tok, " \t");
        if (t.len == 0) continue;
        const want = if (t[0] == '.') t[1..] else t;
        if (want.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(ext, want)) return true;
    }
    return false;
}

fn extensionOf(path: []const u8) ?[]const u8 {
    const sep_at = std.mem.lastIndexOfScalar(u8, path, std.fs.path.sep);
    const base_start: usize = if (sep_at) |s| s + 1 else 0;
    const dot = std.mem.lastIndexOfScalar(u8, path, '.') orelse return null;
    if (dot <= base_start) return null; // no dot in basename, or dotfile
    const ext = path[dot + 1 ..];
    if (ext.len == 0) return null;
    return ext;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    const last = haystack.len - needle.len;
    while (i <= last) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn matchesNeedle(text: []const u8, needle: []const u8, ignore_case: bool) bool {
    if (ignore_case) return containsIgnoreCase(text, needle);
    return std.mem.indexOf(u8, text, needle) != null;
}

fn truncateText(text: []const u8, cap: usize) []const u8 {
    return text[0..@min(text.len, cap)];
}

fn defaultThreads() usize {
    const n = std.Thread.getCpuCount() catch 1;
    return @min(@max(n, 1), max_threads);
}

/// Absolutize `dir` against cwd so openDirAbsolute/readFileAlloc on absolute
/// child paths are both happy. Caller owns the result.
fn absolutize(io: std.Io, alloc: Allocator, dir: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(dir)) {
        // Strip a trailing separator (except the root itself) so joinPath
        // and depth accounting see one canonical shape.
        var d = dir;
        while (d.len > 1 and d[d.len - 1] == std.fs.path.sep) d = d[0 .. d.len - 1];
        return alloc.dupe(u8, d);
    }
    var buf = try alloc.alloc(u8, std.Io.Dir.max_path_bytes);
    defer alloc.free(buf);
    const cwd_len = std.Io.Dir.cwd().realPath(io, buf) catch {
        // realPath needs the buffer to fit; fall back to a lexical join
        // against "." — openDirAbsolute will assert-fail on a relative
        // path in debug, so instead surface the error.
        return error.InvalidArgument;
    };
    return joinPath(alloc, buf[0..cwd_len], dir);
}

/// Recursively collect regular-file paths under `abs_dir` (every collected
/// path is owned by the caller). Depth cap max_depth, path cap
/// max_path_bytes, symlinks skipped, unreadable dirs skipped silently.
/// Stops collecting once `out` reaches max_files.
fn collectFiles(
    io: std.Io,
    alloc: Allocator,
    abs_dir: []const u8,
    opts: Options,
) ![][]const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |p| alloc.free(p);
        out.deinit(alloc);
    }
    try walkInto(io, alloc, abs_dir, 0, opts, &out);
    return out.toOwnedSlice(alloc);
}

fn walkInto(
    io: std.Io,
    alloc: Allocator,
    abs_dir: []const u8,
    depth: usize,
    opts: Options,
    out: *std.ArrayList([]const u8),
) !void {
    if (out.items.len >= opts.max_files) return;
    // Root is user-named, so following a symlinked root is the caller's
    // choice; entries below the root are never followed (kind check below).
    var dir = std.Io.Dir.openDirAbsolute(io, abs_dir, .{
        .iterate = true,
        .follow_symlinks = depth == 0,
    }) catch return;
    defer dir.close(io);

    var it = dir.iterate();
    while (true) {
        const entry = (it.next(io) catch break) orelse break;
        // entry.name is invalidated by the next next() call: build (and, for
        // files, keep) the joined path before advancing the iterator.
        const child = joinPath(alloc, abs_dir, entry.name) catch continue;
        if (child.len > max_path_bytes) {
            alloc.free(child);
            continue;
        }
        switch (entry.kind) {
            .directory => {
                if (depth < max_depth) {
                    walkInto(io, alloc, child, depth + 1, opts, out) catch {};
                }
                alloc.free(child);
            },
            .file => {
                if (out.items.len < opts.max_files and extPasses(child, opts.ext_spec)) {
                    out.append(alloc, child) catch alloc.free(child);
                } else {
                    alloc.free(child);
                }
            },
            else => alloc.free(child), // sym_link and everything else: skip
        }
        if (out.items.len >= opts.max_files) return;
    }
}

pub const SurveyInfo = struct {
    format: []const u8, // @tagName of model.Format
    arch: []const u8, // @tagName of model.Arch
    entrypoint: u64,
    funcs: usize,
};

/// Per-file result. Exactly one payload family is populated, by op:
/// find_bytes/find_text -> `offsets`; strings -> `texts`; survey -> `survey`.
pub const FileResult = struct {
    path: []const u8, // borrowed from the walked file list
    offsets: []const u64 = &.{},
    texts: []const []const u8 = &.{},
    survey: ?SurveyInfo = null,
    /// This file produced more hits than were stored (per-file cap).
    truncated: bool = false,

    pub fn hitCount(self: *const FileResult) usize {
        if (self.survey != null) return 1;
        return self.offsets.len + self.texts.len;
    }

    pub fn free(self: *FileResult, alloc: Allocator) void {
        if (self.offsets.len > 0) alloc.free(self.offsets);
        for (self.texts) |t| alloc.free(t);
        if (self.texts.len > 0) alloc.free(self.texts);
        self.* = .{ .path = self.path };
    }
};

const OpCtx = struct {
    op: Op,
    /// find_bytes/find_text only.
    pattern: []const scan.MaskedByte = &.{},
    /// strings only.
    needle: []const u8 = "",
    ignore_case: bool = false,
    per_file_cap: usize = 0,
};

/// Fake Binary over raw bytes for findBytesRaw: empty maps make
/// offsetToVa return null and empty sections keep the scan purely
/// file-offset based, which is exactly the ws contract.
fn fakeBinary(path: []const u8, data: []const u8) Binary {
    return .{
        .path = path,
        .data = data,
        .format = .elf,
        .arch = .unknown,
        .is64 = false,
        .load_base = 0,
        .entrypoint = 0,
        .sha256 = @splat(0),
        .maps = &.{},
        .sections = &.{},
        .imports = &.{},
        .exports = &.{},
        .functions = &.{},
    };
}

extern fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, offset: i64) ?*anyopaque;
extern fn munmap(addr: ?*anyopaque, len: usize) c_int;
extern fn close(fd: c_int) c_int;

/// mmap a regular file read-only; null on any failure (caller falls back
/// to readFileAlloc). Avoids alloc+copy per file on big trees.
fn mmapFile(io: std.Io, path: []const u8, alloc: Allocator) ?[]const u8 {
    const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch return null;
    if (st.size == 0 or st.size > max_raw_file_bytes) return null;
    const zbuf = alloc.alloc(u8, path.len + 1) catch return null;
    defer alloc.free(zbuf);
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const zpath: [*:0]const u8 = @ptrCast(zbuf.ptr);
    const fd = open(zpath, 0);
    if (fd < 0) return null;
    defer _ = close(fd);
    const map = mmap(null, @intCast(st.size), 1, 2, fd, 0) orelse return null;
    if (@intFromPtr(map) == @as(usize, @bitCast(@as(isize, -1)))) return null;
    return @as([*]const u8, @ptrCast(map))[0..@intCast(st.size)];
}

fn processFindRaw(io: std.Io, alloc: Allocator, path: []const u8, ctx: OpCtx) FileResult {
    var res = FileResult{ .path = path };
    // mmap fast path; the slice borrows pages, so unmap right after search.
    if (mmapFile(io, path, alloc)) |mapped| {
        const fake = fakeBinary(path, mapped);
        const found = scan.findBytesRaw(alloc, &fake, ctx.pattern, ctx.per_file_cap) catch return res;
        defer alloc.free(found.items);
        res.truncated = found.truncated;
        if (found.items.len > 0) {
            const offs = alloc.alloc(u64, found.items.len) catch return res;
            for (found.items, 0..) |m, i| offs[i] = m.offset;
            res.offsets = offs;
        }
        _ = munmap(@constCast(mapped.ptr), mapped.len);
        return res;
    }
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(max_raw_file_bytes)) catch return res;
    defer alloc.free(data);
    const fake = fakeBinary(path, data);
    const found = scan.findBytesRaw(alloc, &fake, ctx.pattern, ctx.per_file_cap) catch return res;
    defer alloc.free(found.items);
    res.truncated = found.truncated;
    if (found.items.len > 0) {
        const offs = alloc.alloc(u64, found.items.len) catch return res;
        for (found.items, 0..) |m, i| offs[i] = m.offset;
        res.offsets = offs;
    }
    return res;
}

fn processStrings(io: std.Io, alloc: Allocator, path: []const u8, ctx: OpCtx) FileResult {
    var res = FileResult{ .path = path };
    // Per-file arena: fmt.openFile's Binary owns a tree of slices (maps,
    // sections, symbols, duped strings) that is painful to free piecemeal.
    // Matching text is duped into `alloc` before the arena dies.
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const aalloc = arena.allocator();
    var bin = fmt_mod.openFile(io, aalloc, path) catch return res;
    const hits = scan.findStrings(aalloc, &bin, strings_min_len) catch return res;

    var texts: std.ArrayList([]const u8) = .empty;
    defer texts.deinit(alloc);
    for (hits) |h| {
        if (!matchesNeedle(h.text, ctx.needle, ctx.ignore_case)) continue;
        if (texts.items.len >= ctx.per_file_cap) {
            res.truncated = true;
            break;
        }
        const dup = alloc.dupe(u8, truncateText(h.text, string_text_cap)) catch break;
        texts.append(alloc, dup) catch {
            alloc.free(dup);
            break;
        };
    }
    if (texts.items.len > 0) {
        res.texts = texts.toOwnedSlice(alloc) catch return res;
    }
    return res;
}

fn processSurvey(io: std.Io, alloc: Allocator, path: []const u8) FileResult {
    var res = FileResult{ .path = path };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const bin = fmt_mod.openFile(io, arena.allocator(), path) catch return res;
    res.survey = .{
        .format = @tagName(bin.format),
        .arch = @tagName(bin.arch),
        .entrypoint = bin.entrypoint,
        .funcs = bin.functions.len,
    };
    return res;
}

fn processFile(io: std.Io, alloc: Allocator, path: []const u8, ctx: OpCtx) FileResult {
    return switch (ctx.op) {
        .find_bytes, .find_text => processFindRaw(io, alloc, path, ctx),
        .strings => processStrings(io, alloc, path, ctx),
        .survey => processSurvey(io, alloc, path),
    };
}

const WorkerCtx = struct {
    io: std.Io,
    alloc: Allocator,
    files: []const []const u8,
    ctx: OpCtx,
    results: []FileResult,
    next: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn work(self: *WorkerCtx) void {
        while (true) {
            const idx = self.next.fetchAdd(1, .seq_cst);
            if (idx >= self.files.len) return;
            // Each worker owns exactly the slot it claimed: no shared writes.
            self.results[idx] = processFile(self.io, self.alloc, self.files[idx], self.ctx);
        }
    }
};

fn runWorkers(io: std.Io, alloc: Allocator, files: []const []const u8, ctx: OpCtx, threads_wanted: usize) ![]FileResult {
    const results = try alloc.alloc(FileResult, files.len);
    errdefer alloc.free(results);
    for (results, files) |*r, f| r.* = .{ .path = f };
    if (files.len == 0) return results;

    var wctx = WorkerCtx{
        .io = io,
        .alloc = alloc,
        .files = files,
        .ctx = ctx,
        .results = results,
    };
    const n_threads = @min(@max(threads_wanted, 1), files.len);
    if (n_threads <= 1) {
        wctx.work();
        return results;
    }
    var threads: std.ArrayList(std.Thread) = .empty;
    defer threads.deinit(alloc);
    var spawn_failed = false;
    for (0..n_threads) |_| {
        const t = std.Thread.spawn(.{}, WorkerCtx.work, .{&wctx}) catch {
            spawn_failed = true;
            break;
        };
        threads.append(alloc, t) catch {
            t.join();
            spawn_failed = true;
            break;
        };
    }
    if (threads.items.len == 0) {
        // Could not spawn even one worker: finish on this thread.
        wctx.work();
    } else {
        for (threads.items) |t| t.join();
        if (spawn_failed) wctx.work(); // drain whatever the spawned crew missed
    }
    return results;
}

const W = std.Io.Writer.Allocating;

fn jstr(w: *W, s: []const u8) !void {
    try std.json.Stringify.encodeJsonString(s, .{}, &w.writer);
}

/// Render all results into one buffer. `limit` caps total printed hits;
/// the JSON `truncated` flag covers both the global cap and any per-file
/// cap that fired. Text mode prints nothing when the cap is 0.
pub fn renderResults(
    alloc: Allocator,
    dir: []const u8,
    op: Op,
    files_count: usize,
    results: []const FileResult,
    limit: usize,
    as_json: bool,
) ![]u8 {
    var w = W.init(alloc);
    errdefer w.deinit();

    var total_hits: usize = 0;
    var any_file_truncated = false;
    for (results) |*r| {
        total_hits += r.hitCount();
        any_file_truncated = any_file_truncated or r.truncated;
    }
    const printed_total = @min(total_hits, limit);
    const truncated = any_file_truncated or total_hits > printed_total;

    if (!as_json) {
        var printed: usize = 0;
        outer: for (results) |*r| {
            if (printed >= limit) break;
            switch (op) {
                .find_bytes, .find_text => {
                    for (r.offsets) |off| {
                        if (printed >= limit) break :outer;
                        try w.writer.print("{s}:0x{x}\n", .{ r.path, off });
                        printed += 1;
                    }
                },
                .strings => {
                    for (r.texts) |t| {
                        if (printed >= limit) break :outer;
                        try w.writer.print("{s}: {s}\n", .{ r.path, truncateText(t, string_text_cap) });
                        printed += 1;
                    }
                },
                .survey => {
                    if (r.survey) |s| {
                        try w.writer.print("{s}: {s} {s} entry=0x{x} funcs={d}\n", .{ r.path, s.format, s.arch, s.entrypoint, s.funcs });
                        printed += 1;
                    }
                },
            }
        }
        return w.toOwnedSlice();
    }

    try w.writer.writeAll("{\"schema_version\":1,\"dir\":");
    try jstr(&w, dir);
    try w.writer.print(",\"op\":\"{s}\",\"files\":{d},\"hits\":[", .{ op.name(), files_count });
    var printed: usize = 0;
    outer: for (results) |*r| {
        if (printed >= limit) break;
        switch (op) {
            .find_bytes, .find_text => {
                for (r.offsets) |off| {
                    if (printed >= limit) break :outer;
                    if (printed > 0) try w.writer.writeByte(',');
                    try w.writer.writeAll("{\"path\":");
                    try jstr(&w, r.path);
                    try w.writer.print(",\"offset\":\"0x{x}\"}}", .{off});
                    printed += 1;
                }
            },
            .strings => {
                for (r.texts) |t| {
                    if (printed >= limit) break :outer;
                    if (printed > 0) try w.writer.writeByte(',');
                    try w.writer.writeAll("{\"path\":");
                    try jstr(&w, r.path);
                    try w.writer.writeAll(",\"text\":");
                    try jstr(&w, truncateText(t, string_text_cap));
                    try w.writer.writeByte('}');
                    printed += 1;
                }
            },
            .survey => {
                if (r.survey) |s| {
                    if (printed > 0) try w.writer.writeByte(',');
                    try w.writer.writeAll("{\"path\":");
                    try jstr(&w, r.path);
                    try w.writer.writeAll(",\"format\":");
                    try jstr(&w, s.format);
                    try w.writer.writeAll(",\"arch\":");
                    try jstr(&w, s.arch);
                    try w.writer.print(",\"entrypoint\":\"0x{x}\",\"functions\":{d}}}", .{ s.entrypoint, s.funcs });
                    printed += 1;
                }
            },
        }
    }
    try w.writer.print("],\"truncated\":{s}}}", .{if (truncated) "true" else "false"});
    return w.toOwnedSlice();
}

fn pathLessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Entry: aire ws <dir> <op> [query] [flags...] (args after `aire ws`).
pub fn run(io: std.Io, gpa: Allocator, args: []const []const u8) !void {
    const opts = parseArgs(args) catch {
        std.Io.File.writeStreamingAll(.stderr(), io, usage) catch {};
        return error.InvalidArgument;
    };

    const abs_dir = absolutize(io, gpa, opts.dir) catch {
        std.Io.File.writeStreamingAll(.stderr(), io, usage) catch {};
        return error.InvalidArgument;
    };
    defer gpa.free(abs_dir);

    const files = try collectFiles(io, gpa, abs_dir, opts);
    defer {
        for (files) |f| gpa.free(f);
        gpa.free(files);
    }
    std.sort.block([]const u8, files, {}, pathLessThan);

    var pattern: []scan.MaskedByte = &.{};
    defer if (pattern.len > 0) gpa.free(pattern);
    var needle: []const u8 = "";
    switch (opts.op) {
        .find_bytes => {
            pattern = scan.parsePatternOrHex(gpa, opts.query.?) catch {
                std.Io.File.writeStreamingAll(.stderr(), io, "error: bad byte pattern (try \"48 8B ??\" or hex)\n") catch {};
                return error.InvalidArgument;
            };
        },
        .find_text => {
            pattern = scan.maskedFromText(gpa, opts.query.?, opts.ignore_case) catch {
                std.Io.File.writeStreamingAll(.stderr(), io, "error: bad text query\n") catch {};
                return error.InvalidArgument;
            };
        },
        .strings => needle = opts.query.?,
        .survey => {},
    }

    const ctx = OpCtx{
        .op = opts.op,
        .pattern = pattern,
        .needle = needle,
        .ignore_case = opts.ignore_case,
        .per_file_cap = opts.limit,
    };
    const threads_wanted = opts.threads orelse defaultThreads();
    const results = try runWorkers(io, gpa, files, ctx, threads_wanted);
    defer {
        for (results) |*r| r.free(gpa);
        gpa.free(results);
    }

    const out = try renderResults(gpa, opts.dir, opts.op, files.len, results, opts.limit, opts.json);
    defer gpa.free(out);
    try std.Io.File.writeStreamingAll(.stdout(), io, out);
    if (!opts.json and out.len > 0 and !std.mem.endsWith(u8, out, "\n")) {
        std.Io.File.writeStreamingAll(.stdout(), io, "\n") catch {};
    }
}

// ---- tests (pure helpers; FS/thread paths are exercised via the CLI) ----

test "parseArgs: find_bytes with pattern and flags" {
    const opts = try parseArgs(&.{ "/tmp/x", "find_bytes", "48 8B ??", "--json", "--limit", "5", "--threads=4", "--ext", ".so,.dll" });
    try std.testing.expectEqual(Op.find_bytes, opts.op);
    try std.testing.expectEqualStrings("/tmp/x", opts.dir);
    try std.testing.expectEqualStrings("48 8B ??", opts.query.?);
    try std.testing.expect(opts.json);
    try std.testing.expectEqual(@as(usize, 5), opts.limit);
    try std.testing.expectEqual(@as(usize, 4), opts.threads.?);
    try std.testing.expectEqualStrings(".so,.dll", opts.ext_spec.?);
}

test "parseArgs: survey has no query, defaults apply" {
    const opts = try parseArgs(&.{ "dir", "survey" });
    try std.testing.expectEqual(Op.survey, opts.op);
    try std.testing.expect(opts.query == null);
    try std.testing.expectEqual(@as(usize, default_limit), opts.limit);
    try std.testing.expectEqual(@as(usize, default_max_files), opts.max_files);
    try std.testing.expect(opts.threads == null);
}

test "parseArgs: flags may follow the query" {
    const opts = try parseArgs(&.{ "d", "find_text", "hello", "--ignore-case", "--max-files", "42" });
    try std.testing.expect(opts.ignore_case);
    try std.testing.expectEqual(@as(usize, 42), opts.max_files);
    try std.testing.expectEqualStrings("hello", opts.query.?);
}

test "parseArgs: rejects bad input" {
    const bad = [_][]const []const u8{
        &.{},
        &.{"only-dir"},
        &.{ "d", "nope", "q" },
        &.{ "d", "find_bytes" }, // missing query
        &.{ "d", "survey", "extra" }, // survey takes no query
        &.{ "d", "strings", "a", "b" }, // second bare word
        &.{ "d", "find_bytes", "48", "--bogus" },
        &.{ "d", "find_bytes", "48", "--limit" }, // missing value
        &.{ "d", "find_bytes", "48", "--limit", "x" },
        &.{ "d", "find_bytes", "48", "--threads", "0" },
        &.{ "d", "find_bytes", "48", "--max-files", "0" },
        &.{ "d", "find_bytes", "" }, // empty query
    };
    for (bad) |args| {
        try std.testing.expectError(error.InvalidArgument, parseArgs(args));
    }
}

test "joinPath" {
    const a = std.testing.allocator;
    const cases = [_][3][]const u8{
        .{ "/a/b", "c", "/a/b/c" },
        .{ "/a/b/", "c", "/a/b/c" },
        .{ "/", "c", "/c" },
        .{ "", "rel", "rel" },
        .{ "/a/b", "/c", "/a/b/c" },
    };
    for (cases) |c| {
        const got = try joinPath(a, c[0], c[1]);
        defer a.free(got);
        try std.testing.expectEqualStrings(c[2], got);
    }
}

test "extPasses" {
    try std.testing.expect(extPasses("x.so", null));
    try std.testing.expect(extPasses("x.so", ""));
    try std.testing.expect(extPasses("/a/b/lib.SO", ".so,.dll"));
    try std.testing.expect(extPasses("/a/b/x.exe", "so,exe"));
    try std.testing.expect(extPasses("/a/b/.hidden.so", ".so"));
    try std.testing.expect(!extPasses("/a/b/x.txt", ".so,.dll"));
    try std.testing.expect(!extPasses("/a/b/noext", ".so"));
    try std.testing.expect(!extPasses("/a.b/noext", ".b")); // dot in dir only
    try std.testing.expect(!extPasses("/a/b/.gitignore", ".gitignore")); // dotfile
    try std.testing.expect(!extPasses("/a/b/x.so", ".dll, .exe"));
}

test "raw matcher over fake binary (synthetic bytes)" {
    const a = std.testing.allocator;
    const data = "xxhelloyyhello\x00hello";
    const fake = fakeBinary("synthetic", data);

    const pat = try scan.maskedFromText(a, "hello", false);
    defer a.free(pat);
    const found = try scan.findBytesRaw(a, &fake, pat, 100);
    defer a.free(found.items);
    try std.testing.expectEqual(@as(usize, 3), found.items.len);
    try std.testing.expectEqual(@as(u64, 2), found.items[0].offset);
    try std.testing.expectEqual(@as(u64, 9), found.items[1].offset);
    try std.testing.expectEqual(@as(u64, 15), found.items[2].offset);
    try std.testing.expect(found.items[0].addr == null); // no maps on fake

    // Wildcards + hex spelling.
    const pat2 = try scan.parsePatternOrHex(a, "68 ?? 6c");
    defer a.free(pat2);
    const found2 = try scan.findBytesRaw(a, &fake, pat2, 100);
    defer a.free(found2.items);
    try std.testing.expectEqual(@as(usize, 3), found2.items.len);

    // Case-insensitive text.
    const pat3 = try scan.maskedFromText(a, "HELLO", true);
    defer a.free(pat3);
    const found3 = try scan.findBytesRaw(a, &fake, pat3, 100);
    defer a.free(found3.items);
    try std.testing.expectEqual(@as(usize, 3), found3.items.len);

    // Per-file cap truncates.
    const found4 = try scan.findBytesRaw(a, &fake, pat, 2);
    defer a.free(found4.items);
    try std.testing.expectEqual(@as(usize, 2), found4.items.len);
    try std.testing.expect(found4.truncated);
}

test "contains/matches needle" {
    try std.testing.expect(matchesNeedle("hello World", "World", false));
    try std.testing.expect(!matchesNeedle("hello World", "world", false));
    try std.testing.expect(matchesNeedle("hello World", "world", true));
    try std.testing.expect(!matchesNeedle("short", "longer-needle", true));
    try std.testing.expect(matchesNeedle("anything", "", false));
    try std.testing.expectEqualStrings("ab", truncateText("abcdef", 2));
}

test "renderResults: text shapes and caps" {
    const a = std.testing.allocator;
    const results = [_]FileResult{
        .{ .path = "b.so", .offsets = &.{ 0x10, 0x20 } },
        .{ .path = "a.dll", .offsets = &.{} },
    };
    const out = try renderResults(a, "dir", .find_bytes, 2, &results, 1000, false);
    defer a.free(out);
    try std.testing.expectEqualStrings("b.so:0x10\nb.so:0x20\n", out);

    const capped = try renderResults(a, "dir", .find_bytes, 2, &results, 1, false);
    defer a.free(capped);
    try std.testing.expectEqualStrings("b.so:0x10\n", capped);

    const sresults = [_]FileResult{
        .{ .path = "x.elf", .texts = &.{"some string here"} },
    };
    const sout = try renderResults(a, "dir", .strings, 1, &sresults, 1000, false);
    defer a.free(sout);
    try std.testing.expectEqualStrings("x.elf: some string here\n", sout);

    const vresults = [_]FileResult{
        .{ .path = "x.elf", .survey = .{ .format = "elf", .arch = "x86_64", .entrypoint = 0x401000, .funcs = 7 } },
    };
    const vout = try renderResults(a, "dir", .survey, 1, &vresults, 1000, false);
    defer a.free(vout);
    try std.testing.expectEqualStrings("x.elf: elf x86_64 entry=0x401000 funcs=7\n", vout);
}

test "renderResults: json shape, escaping, truncated flag" {
    const a = std.testing.allocator;
    const results = [_]FileResult{
        .{ .path = "a\"b.so", .offsets = &.{0x2a} },
        .{ .path = "c.so", .offsets = &.{ 0x1, 0x2 } },
    };
    const j = try renderResults(a, "my\"dir", .find_bytes, 2, &results, 2, true);
    defer a.free(j);
    try std.testing.expect(std.mem.indexOf(u8, j, "\"schema_version\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, j, "\"dir\":\"my\\\"dir\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, j, "\"path\":\"a\\\"b.so\",\"offset\":\"0x2a\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, j, "\"files\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, j, "\"truncated\":true") != null);

    const full = try renderResults(a, "d", .find_bytes, 2, &results, 1000, true);
    defer a.free(full);
    try std.testing.expect(std.mem.endsWith(u8, full, "\"truncated\":false}"));
}
