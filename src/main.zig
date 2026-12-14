//! aire — static binary analysis toolkit: CLI + MCP (stdio).
//! usage: aire <file> <op> [flags] | aire mcp
//! ops: info sections imports exports functions strings disasm sigscan survey xrefs_to decompile
//!      bytes slices relocs entry xrefs_from find_funcs cfg callgraph rename comment decrypt_strings find_bytes find_text
//! flags: --json --offset N --limit N --min N --addr 0x.. --len N --max-insns N
//!        --pattern "48 8B ??" --rip N --unique --profile triage|readonly
//!        --base 0x.. --arch NAME --section NAME --slice N --skipdata
//! decompile: --depth N --max-funcs N --name NAME --grep TEXT --callers
//! callgraph: --addr 0x.. --depth N --max-funcs N --reverse (callers instead of callees)
const std = @import("std");
const core = @import("core.zig");
const dbg = @import("dbg.zig");
const script = @import("script.zig");
const ws = @import("ws.zig");
const shell = @import("shell.zig");
const model = @import("model.zig");

extern fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, offset: i64) ?*anyopaque;
extern fn munmap(addr: ?*anyopaque, len: usize) c_int;
extern fn close(fd: c_int) c_int;

/// mmap a file read-only (cap mirrors openFile's 512 MiB). Null on failure.
/// Used by the find_bytes/find_text fast path to skip read+sha256+copy.
fn mmapReadOnly(io: std.Io, alloc: std.mem.Allocator, path: []const u8) ?[]const u8 {
    const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch return null;
    if (st.size == 0 or st.size > (512 << 20)) return null;
    const zbuf = alloc.alloc(u8, path.len + 1) catch return null;
    defer alloc.free(zbuf);
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const fd = open(@ptrCast(zbuf.ptr), 0);
    if (fd < 0) return null;
    defer _ = close(fd);
    const map = mmap(null, @intCast(st.size), 1, 2, fd, 0) orelse return null;
    if (@intFromPtr(map) == @as(usize, @bitCast(@as(isize, -1)))) return null;
    return @as([*]const u8, @ptrCast(map))[0..@intCast(st.size)];
}
const fmt_mod = @import("fmt.zig");
const mcp = @import("mcp.zig");
const macho = @import("macho.zig");

const usage =
    \\usage: aire <file> <op> [flags]
    \\       aire mcp
    \\       aire dbg [--batch] [-ex CMD]... <file> [inferior args]   (native ptrace debugger)
    \\       aire <file> dbg [--batch] [-ex CMD]... [inferior args]
    \\       aire script <scriptfile> [k=v...] | aire script -c 'line'... | aire script --stdin
    \\       aire ws <dir> find_bytes|find_text|strings|survey [flags]   (parallel, whole tree)
    \\       aire shell [file]                                  (interactive RE session)
    \\ops: info sections imports exports functions strings disasm sigscan survey xrefs_to decompile
    \\     bytes slices relocs entry xrefs_from find_funcs cfg callgraph rename comment decrypt_strings
    \\decompile: built-in native x86/x86_64 lifter only (no subprocess; other arches = unavailable)
    \\callgraph: --depth N (0=unlimited) --max-funcs N --reverse walks callers
    \\entry disassembles at the entrypoint (BadAddress when it is 0)
    \\flags: --json --offset N --limit N --min N --addr 0x.. --len N --max-insns N --pattern "..." --rip N --unique --ignore-case
    \\       --base 0x..      rebase the image (maps, sections, entrypoint, exports, functions, relocs, IAT)
    \\       --arch NAME      disassembly arch override (x86_64 aliases: amd64 x64)
    \\       --section NAME   strings/sigscan: keep hits inside that section
    \\       --slice N        Mach-O fat: parse slice N instead of the automatic pick
    \\       --skipdata       disasm: undecodable bytes become `.byte 0xNN`
    \\       --profile readonly|triage   triage allows only: info, survey
    \\
;

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 0) catch null;
}

fn exitErr(io: std.Io, alloc: std.mem.Allocator, err: anyerror) noreturn {
    const msg = std.fmt.allocPrint(alloc, "error: {s}\n", .{@errorName(err)}) catch "error\n";
    std.Io.File.writeStreamingAll(.stderr(), io, msg) catch {};
    const code: u8 = switch (err) {
        error.BadFormat, error.UnsupportedArch, error.BackendUnavailable => 2,
        else => 1,
    };
    std.process.exit(code);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);

    if (args.len >= 2 and std.mem.eql(u8, args[1], "mcp")) {
        mcp.serve(io, init.gpa) catch |err| {
            std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(alloc, "mcp error: {s}\n", .{@errorName(err)})) catch {};
            std.process.exit(1);
        };
        return;
    }
    if (args.len < 2) {
        std.Io.File.writeStreamingAll(.stderr(), io, usage) catch {};
        std.process.exit(1);
    }
    // aire dbg [...]  and  aire <file> dbg [...]
    if (std.mem.eql(u8, args[1], "shell")) {
        shell.run(io, init.gpa, args[2..]) catch |err| exitErr(io, alloc, err);
        return;
    }
    if (std.mem.eql(u8, args[1], "ws")) {
        ws.run(io, init.gpa, args[2..]) catch |err| exitErr(io, alloc, err);
        return;
    }
    if (std.mem.eql(u8, args[1], "script")) {
        script.run(io, init.gpa, args[2..]) catch |err| exitErr(io, alloc, err);
        return;
    }
    if (std.mem.eql(u8, args[1], "dbg")) {
        dbg.run(io, init.gpa, args[2..]) catch |err| exitErr(io, alloc, err);
        return;
    }
    if (args.len >= 3 and std.mem.eql(u8, args[2], "dbg")) {
        var merged: std.ArrayList([]const u8) = .empty;
        merged.append(alloc, args[1]) catch {};
        for (args[3..]) |a| merged.append(alloc, a) catch {};
        dbg.run(io, init.gpa, merged.items) catch |err| exitErr(io, alloc, err);
        return;
    }
    const path = args[1];
    const op_name: []const u8 = if (args.len >= 3) args[2] else "info";
    const op = core.Op.fromName(op_name) orelse {
        std.Io.File.writeStreamingAll(.stderr(), io, usage) catch {};
        std.process.exit(1);
    };

    var p = core.Params{};
    var as_json = false;
    var pattern_positional: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const next = struct {
            fn f(argv: []const []const u8, idx: usize, flag: []const u8, io2: std.Io) []const u8 {
                if (idx + 1 >= argv.len) {
                    std.Io.File.writeStreamingAll(.stderr(), io2, "missing value for flag\n") catch {};
                    std.process.exit(1);
                }
                _ = flag;
                return argv[idx + 1];
            }
        }.f;
        if (std.mem.eql(u8, a, "--json")) {
            as_json = true;
        } else if (std.mem.eql(u8, a, "--unique")) {
            p.unique = true;
        } else if (std.mem.eql(u8, a, "--ignore-case")) {
            p.ignore_case = true;
        } else if (std.mem.eql(u8, a, "--offset")) {
            p.offset = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--limit")) {
            p.limit = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--min")) {
            p.min_len = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--addr")) {
            p.addr = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--len")) {
            p.len = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--max-insns")) {
            p.max_insns = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--pattern")) {
            p.pattern = next(args, i, a, io);
            i += 1;
        } else if (std.mem.eql(u8, a, "--rip")) {
            p.rip = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--depth")) {
            p.depth = @intCast(parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument));
            i += 1;
        } else if (std.mem.eql(u8, a, "--max-funcs")) {
            p.max_funcs = @intCast(parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument));
            i += 1;
        } else if (std.mem.eql(u8, a, "--name")) {
            p.name = next(args, i, a, io);
            i += 1;
        } else if (std.mem.eql(u8, a, "--grep")) {
            p.grep = next(args, i, a, io);
            i += 1;
        } else if (std.mem.eql(u8, a, "--callers")) {
            p.callers = true;
        } else if (std.mem.eql(u8, a, "--reverse")) {
            p.reverse = true;
        } else if (std.mem.eql(u8, a, "--base")) {
            p.base = parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument);
            i += 1;
        } else if (std.mem.eql(u8, a, "--arch")) {
            const val = next(args, i, a, io);
            p.arch = core.parseArch(val) orelse {
                std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(alloc, "error: unknown arch: {s}\n", .{val})) catch {};
                std.process.exit(2);
            };
            i += 1;
        } else if (std.mem.eql(u8, a, "--section")) {
            p.section = next(args, i, a, io);
            i += 1;
        } else if (std.mem.eql(u8, a, "--slice")) {
            p.slice = @intCast(parseU64(next(args, i, a, io)) orelse exitErr(io, alloc, error.InvalidArgument));
            i += 1;
        } else if (std.mem.eql(u8, a, "--skipdata")) {
            p.skipdata = true;
        } else if (std.mem.eql(u8, a, "--profile")) {
            const val = next(args, i, a, io);
            p.profile = core.Profile.fromName(val) orelse {
                std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(alloc, "unknown profile: {s} (triage|readonly)\n", .{val})) catch {};
                std.process.exit(2);
            };
            i += 1;
        } else if (std.mem.startsWith(u8, a, "--")) {
            std.Io.File.writeStreamingAll(.stderr(), io, try std.fmt.allocPrint(alloc, "unknown flag: {s}\n", .{a})) catch {};
            std.process.exit(1);
        } else {
            pattern_positional = a;
        }
    }
    if (p.pattern == null and pattern_positional != null) p.pattern = pattern_positional;
    // Triage is a whitelist, not an alias for survey: anything outside it is
    // rejected instead of being silently rewritten.
    if (p.profile == .triage and op != .info and op != .survey) {
        std.Io.File.writeStreamingAll(.stderr(), io, "error: profile triage allows only: info, survey\n") catch {};
        std.process.exit(2);
    }

    // Fast path for raw searches: mmap the file and parse in place,
    // skipping the whole-image read + sha256 that openFile pays. Parsers
    // slice into the mapping, so VA/section answers stay identical; the
    // sha256 is left zeroed (sidecars are not consulted on this path).
    // --slice/--base keep the regular path.
    if ((op == .find_bytes or op == .find_text or op == .sigscan or op == .siggen) and p.slice == null and p.base == null) {
        if (mmapReadOnly(io, alloc, path)) |data| {
            defer _ = munmap(@constCast(data.ptr), data.len);
            var bin = fmt_mod.openBinary(alloc, path, data, @splat(0)) catch model.Binary{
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
            const out = blk: {
                if (as_json) {
                    break :blk core.runOp(io, alloc, &bin, op, p, null) catch |err| exitErr(io, alloc, err);
                }
                break :blk core.runOpText(io, alloc, &bin, op, p, null) catch |err| exitErr(io, alloc, err);
            };
            std.Io.File.writeStreamingAll(.stdout(), io, out) catch std.process.exit(1);
            if (!std.mem.endsWith(u8, out, "\n")) {
                std.Io.File.writeStreamingAll(.stdout(), io, "\n") catch {};
            }
            return;
        }
    }

    var bin = fmt_mod.openFile(io, alloc, path) catch |err| exitErr(io, alloc, err);
    core.applySidecar(alloc, io, &bin) catch {};
    if (p.slice) |idx| {
        // A slice of a non-fat format is a user error, not a silent no-op.
        if (bin.format != .macho) {
            std.Io.File.writeStreamingAll(.stderr(), io, "error: --slice is Mach-O only\n") catch {};
            std.process.exit(2);
        }
        bin = macho.parseSlice(alloc, path, bin.data, bin.sha256, idx) catch |err| exitErr(io, alloc, err);
    }
    if (p.base) |new_base| {
        bin = core.rebase(alloc, &bin, new_base) catch |err| exitErr(io, alloc, err);
    }

    const out = blk: {
        if (as_json) {
            break :blk core.runOp(io, alloc, &bin, op, p, null) catch |err| exitErr(io, alloc, err);
        }
        break :blk core.runOpText(io, alloc, &bin, op, p, null) catch |err| exitErr(io, alloc, err);
    };
    std.Io.File.writeStreamingAll(.stdout(), io, out) catch std.process.exit(1);
    if (!std.mem.endsWith(u8, out, "\n")) {
        std.Io.File.writeStreamingAll(.stdout(), io, "\n") catch {};
    }
}

test {
    _ = @import("pe.zig");
    _ = @import("elf.zig");
    _ = @import("macho.zig");
    _ = @import("disasm.zig");
    _ = @import("scan.zig");
    _ = @import("native_decompile.zig");
    _ = @import("cfg.zig");
    _ = @import("core.zig");
    _ = @import("mcp.zig");
    _ = @import("fmt.zig");
    _ = @import("dbg.zig");
    _ = @import("script.zig");
    _ = @import("ws.zig");
    _ = @import("shell.zig");
}
