//! aire — static binary analysis toolkit: CLI + MCP (stdio).
//! usage: aire <file> <op> [flags] | aire mcp
//! ops: info sections imports exports functions strings disasm sigscan survey xrefs_to decompile
//!      bytes slices relocs entry xrefs_from find_funcs cfg callgraph rename comment decrypt_strings
//! flags: --json --offset N --limit N --min N --addr 0x.. --len N --max-insns N
//!        --pattern "48 8B ??" --rip N --unique --profile triage|readonly
//!        --base 0x.. --arch NAME --section NAME --slice N --skipdata
//! decompile: --depth N --max-funcs N --name NAME --grep TEXT --callers
//! callgraph: --addr 0x.. --depth N --max-funcs N --reverse (callers instead of callees)
const std = @import("std");
const core = @import("core.zig");
const fmt_mod = @import("fmt.zig");
const mcp = @import("mcp.zig");
const macho = @import("macho.zig");

const usage =
    \\usage: aire <file> <op> [flags]
    \\       aire mcp
    \\ops: info sections imports exports functions strings disasm sigscan survey xrefs_to decompile
    \\     bytes slices relocs entry xrefs_from find_funcs cfg callgraph rename comment decrypt_strings
    \\decompile: native x86/x86_64 lifter first, rizin+rz-ghidra fallback
    \\callgraph: --depth N (0=unlimited) --max-funcs N --reverse walks callers
    \\entry disassembles at the entrypoint (BadAddress when it is 0)
    \\flags: --json --offset N --limit N --min N --addr 0x.. --len N --max-insns N --pattern "..." --rip N --unique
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
}
