//! Argus secrets-scan — Zig skeleton. Entropy + binary rule search.
const std = @import("std");
pub fn shannonEntropy(s: []const u8) f64 {
    if (s.len == 0) return 0;
    var freq = [_]usize{0} ** 256;
    for (s) |c| freq[c] += 1;
    var ent: f64 = 0;
    for (freq) |count| { if (count == 0) continue; const p = @as(f64, @floatFromInt(count)) / @as(f64, @floatFromInt(s.len)); ent -= p * std.math.log2(p); }
    return ent;
}
test "entropy" { try std.testing.expectApproxEqAbs(@as(f64, 0), shannonEntropy("aaaa"), 0.001); }
