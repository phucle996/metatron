const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("metatron", .{
        .root_source_file = b.path("metatron.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addIncludePath(b.path("../../metatron-client/include"));
    mod.addLibraryPath(b.path("../../metatron-client/target/release"));
    mod.addRPath(b.path("../../metatron-client/target/release"));
    mod.linkSystemLibrary("metatron_client", .{});

    const tests = b.addTest(.{
        .root_module = mod,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run Zig binding tests");
    test_step.dependOn(&run_tests.step);
}
