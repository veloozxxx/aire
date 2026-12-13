const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const aire_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    aire_mod.addCSourceFile(.{ .file = b.path("src/shim.c"), .flags = &.{"-O2"} });
    aire_mod.linkSystemLibrary("capstone", .{});
    aire_mod.link_libc = true;

    const exe = b.addExecutable(.{ .name = "aire", .root_module = aire_mod });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    const run_step = b.step("run", "Run aire");
    run_step.dependOn(&run.step);
    run.addPassthruArgs();

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = .safe,
    });
    test_mod.addCSourceFile(.{ .file = b.path("src/shim.c"), .flags = &.{"-O2"} });
    test_mod.linkSystemLibrary("capstone", .{});
    test_mod.link_libc = true;
    const tests = b.addTest(.{ .root_module = test_mod });
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
}
