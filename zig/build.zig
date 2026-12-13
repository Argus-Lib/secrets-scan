const std = @import("std");
pub fn build(b: *std.Build) void {
    const t = b.addTest(.{ .root_source_file = b.path("src/scan.zig"), .target = b.standardTargetOptions(.{}), .optimize = b.standardOptimizeOption(.{}) });
    b.step("test", "Run tests").dependOn(&b.addRunArtifact(t).step);
}
