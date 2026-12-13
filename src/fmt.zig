//! Format detection + dispatch to the three parsers.
const std = @import("std");
const model = @import("model.zig");

pub fn openBinary(alloc: std.mem.Allocator, path: []const u8, data: []const u8, digest: [32]u8) model.ParseError!model.Binary {
    if (data.len >= 4 and std.mem.eql(u8, data[0..4], "\x7fELF")) {
        return @import("elf.zig").parse(alloc, path, data, digest);
    }
    if (data.len >= 2 and data[0] == 'M' and data[1] == 'Z') {
        return @import("pe.zig").parse(alloc, path, data, digest);
    }
    if (data.len >= 4 and (std.mem.eql(u8, data[0..4], "\xcf\xfa\xed\xfe") or
        std.mem.eql(u8, data[0..4], "\xce\xfa\xed\xfe") or
        std.mem.eql(u8, data[0..4], "\xca\xfe\xba\xbe") or
        std.mem.eql(u8, data[0..4], "\xfe\xed\xfa\xcf") or
        std.mem.eql(u8, data[0..4], "\xfe\xed\xfa\xce")))
    {
        return @import("macho.zig").parse(alloc, path, data, digest);
    }
    return error.BadFormat;
}

pub fn sha256Of(data: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return digest;
}

/// Read a whole file (cap 512 MiB) and parse it. Errors: io errors pass
/// through from readFileAlloc; format errors are model.ParseError.
pub fn openFile(io: std.Io, alloc: std.mem.Allocator, path: []const u8) !model.Binary {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(512 << 20));
    return openBinary(alloc, path, data, sha256Of(data));
}
