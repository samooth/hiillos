const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

//

pub fn main(ctx: Ctx) !void {
    const arg = ctx.args.next() orelse return help(ctx);

    const req = abi.net.NetdProtocol.Resolve.fromName(arg) catch {
        try ctx.stderr.print("resolve: invalid host name '{s}'\n", .{arg});
        return;
    };

    const resp = abi.lpc.call(abi.net.NetdProtocol.Resolve, req, abi.caps.COMMON_NET) catch |err| {
        try ctx.stderr.print("resolve: netd unavailable: {}\n", .{err});
        return;
    };

    const ip = resp.asErrorUnion() catch |err| {
        try ctx.stderr.print("resolve: {s}: {}\n", .{ arg, err });
        abi.syslog("resolve {s}: {s}", .{ arg, @errorName(err) });
        return;
    };

    try ctx.stdout.print("{s} -> {f}\n", .{ arg, ip });
    abi.syslog("resolve {s} -> {f}", .{ arg, ip });
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: resolve HOST
        \\Resolve HOST to an IPv4 address via netd.
        \\
    , .{});
}
