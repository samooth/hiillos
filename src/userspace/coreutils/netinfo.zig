const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

//

pub fn main(ctx: Ctx) !void {
    const resp = abi.lpc.call(abi.net.NetdProtocol.Info, .{}, abi.caps.COMMON_NET) catch |err| {
        try ctx.stderr.print("netinfo: netd unavailable: {}\n", .{err});
        return;
    };

    const info = resp.asErrorUnion() catch |err| {
        try ctx.stderr.print("netinfo: {}\n", .{err});
        return;
    };

    if (!info.ready) {
        try ctx.stdout.print("network: unavailable\n", .{});
        abi.syslog("netinfo: unavailable", .{});
        return;
    }

    const source = if (info.leased) "dhcp" else "static";
    try ctx.stdout.print(
        "mac={f} ip={f} mask={f} gateway={f} dns={f} lease={}s source={s}\n",
        .{
            info.mac,
            info.ip,
            info.subnet_mask,
            info.gateway,
            info.dns,
            info.lease_secs,
            source,
        },
    );
    abi.syslog(
        "netinfo: ip={f} mask={f} gateway={f} dns={f} lease={}s source={s}",
        .{
            info.ip,
            info.subnet_mask,
            info.gateway,
            info.dns,
            info.lease_secs,
            source,
        },
    );
}
