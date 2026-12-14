//! MCP server over stdio: newline-delimited JSON-RPC 2.0.
//! Methods: initialize, ping, server/discover, tools/list, tools/call.
//! Reading strictly via takeDelimiter (takeDelimiterExclusive spins on EOF
//! in 0.17.1 — verified), one writeStreamingAll per response line.
const std = @import("std");
const Allocator = std.mem.Allocator;
const core = @import("core.zig");
const fmt_mod = @import("fmt.zig");
const macho = @import("macho.zig");
const model = @import("model.zig");

const W = std.Io.Writer.Allocating;

const ToolDef = struct {
    name: []const u8,
    description: []const u8,
    schema: []const u8,
};

const TOOLS = [_]ToolDef{
    .{ .name = "info", .description = "Binary identity: format, arch, load base, entrypoint, sha256, counts, flags, slices/relocs counts. Address-primary, call first.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]},\"slice\":{\"type\":\"integer\"}},\"required\":[\"path\"]}" },
    .{ .name = "sections", .description = "List sections/segments with VA, sizes, rights. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "imports", .description = "Import modules with symbols (name/ordinal/IAT VA). Paginated by module.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "exports", .description = "Exported symbols with ordinal and VA. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "functions", .description = "Function symbols (name, addr, size). Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "strings", .description = "ASCII/UTF-16LE strings with VA. Paginated; min = minimum length (default 5); section filters to one section by name; grep = substring filter over string text.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"min\":{\"type\":\"integer\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"section\":{\"type\":\"string\"},\"grep\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "disasm", .description = "Linear disassembly at VA (Capstone). addr required as integer or 0x-hex string. arch overrides the arch used for disassembly only.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"len\":{\"type\":\"integer\"},\"max_insns\":{\"type\":\"integer\"},\"arch\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]},\"skipdata\":{\"type\":\"boolean\"}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "find_bytes", .description = "Raw AOB search over the whole file (headers/overlay included): matches by file offset with VA/section when mapped. Pattern: '48 8B ??' or continuous hex '488B'.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"pattern\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"path\",\"pattern\"]}" },
    .{ .name = "find_text", .description = "Literal text search over the whole raw file; overlaps included. ignore_case=true folds ASCII case.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"pattern\":{\"type\":\"string\"},\"ignore_case\":{\"type\":\"boolean\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"path\",\"pattern\"]}" },
    .{ .name = "sigscan", .description = "AOB scan; '??' wildcards and nibble wildcards (4?, ?f); optional RIP-relative resolve at rip offset; unique=true requires exactly one match; section filters to one section.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"pattern\":{\"type\":\"string\"},\"rip\":{\"type\":\"integer\"},\"unique\":{\"type\":\"boolean\"},\"section\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"pattern\"]}" },
    .{ .name = "survey", .description = "One-call triage: info + sections with entropy + counts + top strings.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "xrefs_to", .description = "Direct refs to a VA (call/jmp/rip-relative). Paged with offset/limit; total_lower_bound when the scan stopped early.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"limit\":{\"type\":\"integer\"},\"offset\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "xrefs_from", .description = "Direct refs made by the body starting at addr (call/jmp/rip). Span comes from the function size when addr is a known function, else len or 4 KiB.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"len\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "find_funcs", .description = "Discover functions by prologue scan (x86_64, aarch64) merged with symbol-derived functions; synthetic names are sub_<hex>. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"},\"offset\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "decompile", .description = "Function dossier via the built-in native x86/x86_64 lifter only (kind=native|unavailable, backend=aire-native). addr => that function plus callees to depth (with callers/callees); no addr + grep => search decompiled bodies of the largest functions.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"depth\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":8},\"max_funcs\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":1000},\"name\":{\"type\":\"string\"},\"grep\":{\"type\":\"string\"},\"callers\":{\"type\":\"boolean\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "bytes", .description = "Hex dump of len bytes at addr (default 64, cap 1 MiB), clamped to the containing map. next_addr set when more bytes remain; ascii maps non-printables to '.'", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"len\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "slices", .description = "Container slices (fat Mach-O, else empty/one): arch, is64, file_off, size, cputype, cpusubtype. slice=N parses that slice instead of the automatic pick. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"slice\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "relocs", .description = "Relocation sites: addr, stable kind tag, symbol, addend. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "cfg", .description = "Control-flow graph of the function at addr: basic blocks (start/end/insns/terminator) with succ/pred edges, external branch targets, direct calls per block, reachability, indirect-transfer flag. Span from the function size when addr is a known function, else len or 4 KiB.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"len\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "callgraph", .description = "Call graph BFS from addr: nodes with name/depth and direct callees (or containing caller functions with reverse=true). depth 0 = unlimited up to max_funcs (default 64).", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"depth\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":64},\"max_funcs\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":1000},\"reverse\":{\"type\":\"boolean\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\"]}" },
    .{ .name = "rename", .description = "Persist a display name for addr in the sidecar <path>.aire.json (keyed by file sha256; applied on open). The only write op; everything else is read-only.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"name\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\",\"name\"]}" },
    .{ .name = "comment", .description = "Persist a comment for addr in the sidecar <path>.aire.json (same sha256 binding as rename); shown by disasm on that instruction.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"addr\":{\"type\":[\"integer\",\"string\"]},\"name\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\",\"addr\",\"name\"]}" },
    .{ .name = "decrypt_strings", .description = "Static hunt for single-byte-encrypted strings (xor/additive): candidate keys scored per window, verified by longest printable run. Returns addr/key/cipher/text. Paginated.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"min\":{\"type\":\"integer\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"},\"base\":{\"type\":[\"integer\",\"string\"]}},\"required\":[\"path\"]}" },
    .{ .name = "entry", .description = "Disassemble at the binary entrypoint (same envelope as disasm). len and max_insns honoured; arch overrides disassembly arch.", .schema = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"len\":{\"type\":\"integer\"},\"max_insns\":{\"type\":\"integer\"},\"arch\":{\"type\":\"string\"},\"base\":{\"type\":[\"integer\",\"string\"]},\"skipdata\":{\"type\":\"boolean\"}},\"required\":[\"path\"]}" },
};

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v == .string) return v.string;
    return null;
}

fn getU64(obj: std.json.ObjectMap, key: []const u8) ?u64 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .integer => |n| if (n >= 0) @intCast(n) else null,
        .float => |f| if (f >= 0) @intFromFloat(f) else null,
        .string => |s| std.fmt.parseInt(u64, s, 0) catch null,
        else => null,
    };
}

fn getBool(obj: std.json.ObjectMap, key: []const u8) bool {
    const v = obj.get(key) orelse return false;
    return v == .bool and v.bool;
}

fn idJson(alloc: Allocator, idv: ?std.json.Value) []const u8 {
    if (idv) |v| {
        return std.json.Stringify.valueAlloc(alloc, v, .{}) catch "\"null\"";
    }
    return "\"null\"";
}

fn jstr(w: *W, s: []const u8) !void {
    try std.json.Stringify.encodeJsonString(s, .{}, &w.writer);
}

fn sendError(io: std.Io, alloc: Allocator, id: []const u8, code: i64, message: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":{d},\"message\":", .{ id, code });
    try jstr(&w, message);
    try w.writer.writeAll("}}\n");
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

fn sendInitialize(io: std.Io, alloc: Allocator, id: []const u8, proto: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"protocolVersion\":", .{id});
    try jstr(&w, proto);
    try w.writer.writeAll(",\"capabilities\":{\"tools\":{},\"resources\":{},\"prompts\":{}},\"serverInfo\":{\"name\":\"aire\",\"version\":\"0.1.0\"}}}\n");
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

fn sendPing(io: std.Io, alloc: Allocator, id: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{}}}}\n", .{id});
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

/// Empty list answer for the metadata methods we advertise in capabilities.
/// The key is a literal at every call site, so printing it is safe.
fn sendEmptyList(io: std.Io, alloc: Allocator, id: []const u8, key: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"{s}\":[]}}}}\n", .{ id, key });
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

fn sendToolsList(io: std.Io, alloc: Allocator, id: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"tools\":[", .{id});
    for (TOOLS, 0..) |t, i| {
        if (i > 0) try w.writer.writeAll(",");
        try w.writer.writeAll("{\"name\":");
        try jstr(&w, t.name);
        try w.writer.writeAll(",\"description\":");
        try jstr(&w, t.description);
        try w.writer.print(",\"inputSchema\":{s},\"annotations\":{{\"readOnlyHint\":true,\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false}}}}", .{t.schema});
    }
    try w.writer.writeAll("]}}\n");
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

fn sendContent(io: std.Io, alloc: Allocator, id: []const u8, text: []const u8) !void {
    var w = W.init(alloc);
    defer w.deinit();
    try w.writer.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":", .{id});
    try jstr(&w, text);
    try w.writer.writeAll("}]}}\n");
    try std.Io.File.writeStreamingAll(.stdout(), io, try w.toOwnedSlice());
}

/// One-entry parsed-binary cache. Re-parsing a 28 MB PE per tools/call made
/// paged walks (118k strings) cost ~0.7 s per page; the cache keeps the last
/// file in its own arena (the per-message arena resets between calls) and
/// validates by path + size + mtime on every hit.
const BinCache = struct {
    arena: std.heap.ArenaAllocator,
    path: []const u8 = "",
    size: u64 = 0,
    mtime_ns: i96 = 0,
    valid: bool = false,
    bin: ?model.Binary = null,
    /// Session reuse (xref index + strings) built on `arena`; reset
    /// whenever the arena is recycled for a new binary.
    op_cache: core.OpCache = .{ .alloc = undefined },

    fn open(self: *BinCache, io: std.Io, path: []const u8) !model.Binary {
        const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch null;
        if (st) |s| {
            if (self.valid and self.bin != null and s.size == self.size and s.mtime.nanoseconds == self.mtime_ns and std.mem.eql(u8, path, self.path)) {
                return self.bin.?;
            }
        }
        _ = self.arena.reset(.free_all);
        self.valid = false;
        self.bin = null;
        self.op_cache = .{ .alloc = self.arena.allocator() };
        const alloc = self.arena.allocator();
        // The binary's own `path` must live in the cache arena too: the
        // caller's slice belongs to the per-message arena, which resets
        // between tools/call messages and silently corrupts bin.path
        // (visible in rename/comment sidecar answers after a few calls).
        const owned_path = try alloc.dupe(u8, path);
        var fresh = try fmt_mod.openFile(io, alloc, owned_path);
        core.applySidecar(alloc, io, &fresh) catch {};
        self.path = owned_path;
        if (st) |s| {
            self.size = s.size;
            self.mtime_ns = s.mtime.nanoseconds;
            self.valid = true;
        } else {
            self.size = fresh.data.len;
            self.mtime_ns = 0;
            self.valid = false;
        }
        self.bin = fresh;
        return fresh;
    }
};

pub fn serve(io: std.Io, gpa: Allocator) !void {
    var rbuf: [65536]u8 = undefined;
    var freader = std.Io.File.stdin().reader(io, &rbuf);
    const reader = &freader.interface;

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var cache = BinCache{ .arena = std.heap.ArenaAllocator.init(gpa) };
    defer cache.arena.deinit();

    while (true) {
        const line = reader.takeDelimiter('\n') catch break;
        if (line == null) break;
        const text = line.?;
        if (std.mem.trim(u8, text, " \t\r").len == 0) continue;
        const alloc = arena.allocator();
        defer _ = arena.reset(.retain_capacity);

        const parsed = std.json.parseFromSlice(std.json.Value, alloc, text, .{}) catch {
            sendError(io, alloc, "\"null\"", -32700, "Parse error") catch {};
            continue;
        };
        const msg = parsed.value;
        if (msg != .object) {
            sendError(io, alloc, "\"null\"", -32600, "Invalid request") catch {};
            continue;
        }
        const method_v = msg.object.get("method") orelse continue;
        if (method_v != .string) {
            sendError(io, alloc, "\"null\"", -32600, "Invalid request") catch {};
            continue;
        }
        const id = idJson(alloc, msg.object.get("id"));
        const is_notification = msg.object.get("id") == null;
        const method = method_v.string;
        const params_v = msg.object.get("params");

        if (std.mem.eql(u8, method, "initialize") or std.mem.eql(u8, method, "server/discover")) {
            if (is_notification) continue;
            var proto: []const u8 = "2025-06-18";
            if (params_v) |pv| {
                if (pv == .object) {
                    if (getStr(pv.object, "protocolVersion")) |cpv| proto = cpv;
                }
            }
            sendInitialize(io, alloc, id, proto) catch {};
        } else if (std.mem.eql(u8, method, "ping")) {
            if (is_notification) continue;
            sendPing(io, alloc, id) catch {};
        } else if (std.mem.eql(u8, method, "tools/list")) {
            if (is_notification) continue;
            sendToolsList(io, alloc, id) catch {};
        } else if (std.mem.eql(u8, method, "resources/list")) {
            if (is_notification) continue;
            sendEmptyList(io, alloc, id, "resources") catch {};
        } else if (std.mem.eql(u8, method, "resources/templates/list")) {
            if (is_notification) continue;
            sendEmptyList(io, alloc, id, "resourceTemplates") catch {};
        } else if (std.mem.eql(u8, method, "prompts/list")) {
            if (is_notification) continue;
            sendEmptyList(io, alloc, id, "prompts") catch {};
        } else if (std.mem.eql(u8, method, "tools/call")) {
            if (is_notification) continue;
            const pv = params_v orelse {
                sendError(io, alloc, id, -32602, "missing params") catch {};
                continue;
            };
            if (pv != .object) {
                sendError(io, alloc, id, -32602, "params must be object") catch {};
                continue;
            }
            const tool_name = getStr(pv.object, "name") orelse {
                sendError(io, alloc, id, -32602, "missing tool name") catch {};
                continue;
            };
            const args_v = pv.object.get("arguments") orelse std.json.Value{ .object = .empty };
            if (args_v != .object) {
                sendError(io, alloc, id, -32602, "arguments must be object") catch {};
                continue;
            }
            const args = args_v.object;
            const op = core.Op.fromName(tool_name) orelse {
                // A name that is not a tool is a bad method, not bad params.
                sendError(io, alloc, id, -32601, "Method not found") catch {};
                continue;
            };
            const path = getStr(args, "path") orelse {
                sendError(io, alloc, id, -32602, "missing path") catch {};
                continue;
            };
            var p = core.Params{};
            p.offset = getU64(args, "offset") orelse 0;
            p.limit = getU64(args, "limit") orelse 100;
            p.min_len = getU64(args, "min") orelse 5;
            p.addr = getU64(args, "addr") orelse 0;
            p.len = getU64(args, "len") orelse 64;
            p.max_insns = getU64(args, "max_insns") orelse 256;
            p.pattern = getStr(args, "pattern");
            p.rip = getU64(args, "rip");
            p.unique = getBool(args, "unique");
            p.ignore_case = getBool(args, "ignore_case");
            p.depth = @intCast(@min(getU64(args, "depth") orelse 0, 8));
            p.max_funcs = @intCast(@min(getU64(args, "max_funcs") orelse 0, 1000));
            p.name = getStr(args, "name");
            p.grep = getStr(args, "grep");
            p.callers = getBool(args, "callers");
            p.reverse = getBool(args, "reverse");
            p.base = getU64(args, "base");
            p.section = getStr(args, "section");
            p.skipdata = getBool(args, "skipdata");
            if (getU64(args, "slice")) |idx| p.slice = @intCast(@min(idx, std.math.maxInt(u32)));
            if (getStr(args, "arch")) |name| {
                p.arch = core.parseArch(name) orelse {
                    const detail = std.fmt.allocPrint(alloc, "unknown arch: {s}", .{name}) catch "unknown arch";
                    sendError(io, alloc, id, -32602, detail) catch {};
                    continue;
                };
            }
            if (getStr(args, "profile")) |prof| {
                p.profile = core.Profile.fromName(prof) orelse {
                    sendError(io, alloc, id, -32602, "unknown profile (triage|readonly)") catch {};
                    continue;
                };
            }
            if (p.profile == .triage and op != .info and op != .survey) {
                sendError(io, alloc, id, -32602, "profile triage allows only: info, survey") catch {};
                continue;
            }

            if (op == .decompile and args.get("addr") == null and args.get("grep") == null) {
                sendError(io, alloc, id, -32602, "decompile needs addr or grep") catch {};
                continue;
            }
            if ((op == .disasm or op == .xrefs_to or op == .xrefs_from or op == .bytes or op == .cfg or op == .callgraph or op == .rename or op == .comment) and args.get("addr") == null) {
                sendError(io, alloc, id, -32602, "missing addr") catch {};
                continue;
            }

            var bin = cache.open(io, path) catch |err| {
                const detail = std.fmt.allocPrint(alloc, "{s}: {s}", .{ path, @errorName(err) }) catch "io error";
                sendError(io, alloc, id, -32001, detail) catch {};
                continue;
            };
            if (p.slice) |idx| {
                if (bin.format != .macho) {
                    sendError(io, alloc, id, -32602, "slice is Mach-O only") catch {};
                    continue;
                }
                bin = macho.parseSlice(alloc, path, bin.data, bin.sha256, idx) catch |err| {
                    sendError(io, alloc, id, -32001, @errorName(err)) catch {};
                    continue;
                };
                core.applySidecar(alloc, io, &bin) catch {};
            }
            if (p.base) |new_base| {
                bin = core.rebase(alloc, &bin, new_base) catch |err| {
                    sendError(io, alloc, id, -32001, @errorName(err)) catch {};
                    continue;
                };
            }
            // The session cache is keyed to the exact parsed Binary:
            // slice/rebase variants change its addresses, so they run
            // uncached rather than risk index hits on wrong VAs.
            const use_cache: ?*core.OpCache = if (p.slice == null and p.base == null) &cache.op_cache else null;
            const json_text = core.runOp(io, alloc, &bin, op, p, use_cache) catch |err| {
                const code: i64 = switch (err) {
                    error.BadSignature, error.InvalidArgument => -32602,
                    else => -32001,
                };
                sendError(io, alloc, id, code, @errorName(err)) catch {};
                continue;
            };
            sendContent(io, alloc, id, json_text) catch {};
        } else if (std.mem.startsWith(u8, method, "notifications/")) {
            continue;
        } else {
            if (is_notification) continue;
            sendError(io, alloc, id, -32601, "Method not found") catch {};
        }
    }
}

test {
    _ = TOOLS;
}
