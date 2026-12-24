const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

//

pub fn main(ctx: Ctx) !void {
    const arg = ctx.args.next() orelse return help(ctx);

    const dst = abi.net.Ipv4.parse(arg) catch {
        try ctx.stderr.print("ping: invalid address '{s}'\n", .{arg});
        return;
    };

    var count: u16 = 1;
    if (ctx.args.next()) |count_arg| {
        count = std.fmt.parseInt(u16, count_arg, 10) catch {
            try ctx.stderr.print("ping: invalid count '{s}'\n", .{count_arg});
            return;
        };
    }

    const resp = abi.lpc.call(abi.net.NetdProtocol.Ping, .{
        .dst = dst,
        .count = count,
    }, abi.caps.COMMON_NET) catch |err| {
        try ctx.stderr.print("ping: netd unavailable: {}\n", .{err});
        return;
    };

    const res = resp.asErrorUnion() catch |err| {
        try ctx.stderr.print("ping: {f}: {}\n", .{ dst, err });
        return;
    };

    try ctx.stdout.print(
        "ping {f}: sent {} received {}\n",
        .{ dst, res.sent, res.received },
    );
    abi.syslog("ping {f}: sent {} received {}", .{ dst, res.sent, res.received });
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: ping HOST [COUNT]
        \\Send ICMP echo requests to HOST and report the replies.
        \\
    , .{});
}
