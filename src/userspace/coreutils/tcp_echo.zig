const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

const caps = abi.caps;

//

pub fn main(ctx: Ctx) !void {
    const port_s = ctx.args.next() orelse return help(ctx);
    const port = std.fmt.parseInt(u16, port_s, 10) catch {
        try ctx.stderr.print("tcp-echo: invalid port '{s}'\n", .{port_s});
        return;
    };
    if (port == 0) return help(ctx);

    var timeout_ms: u32 = 30000;
    if (ctx.args.next()) |t| {
        timeout_ms = std.fmt.parseInt(u32, t, 10) catch 30000;
    }

    const listen_resp = abi.lpc.call(abi.net.NetdProtocol.Listen, .{
        .port = port,
    }, abi.caps.COMMON_NET) catch |err| {
        try ctx.stderr.print("tcp-echo: netd unavailable: {}\n", .{err});
        return;
    };

    const listener = listen_resp.asErrorUnion() catch |err| {
        try ctx.stderr.print("tcp-echo: listen: {}\n", .{err});
        return;
    };

    try ctx.stdout.print("tcp-echo: listening on {}\n", .{port});
    try ctx.stdout.flush();
    abi.syslog("tcp-echo: listening on {}", .{port});

    var socket: caps.Sender = undefined;
    var accepted = false;
    var elapsed: u32 = 0;
    while (elapsed < timeout_ms) {
        const accept_resp = abi.lpc.call(abi.net.ListenerProtocol.Accept, .{}, listener) catch |err| {
            try ctx.stderr.print("tcp-echo: accept: {}\n", .{err});
            _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
            return;
        };

        socket = accept_resp.asErrorUnion() catch |err| {
            if (err == error.Retry) {
                abi.time.sleep(20 * std.time.ns_per_ms);
                elapsed += 20;
                continue;
            }
            try ctx.stderr.print("tcp-echo: accept: {}\n", .{err});
            _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
            return;
        };
        accepted = true;
        break;
    }
    if (!accepted) {
        try ctx.stdout.print("tcp-echo: timeout\n", .{});
        try ctx.stdout.flush();
        _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
        return;
    }

    try ctx.stdout.print("tcp-echo: accepted\n", .{});
    try ctx.stdout.flush();
    abi.syslog("tcp-echo: accepted", .{});

    var total: usize = 0;
    while (true) {
        const recv_resp = abi.lpc.call(abi.net.SocketProtocol.RecvRequest, .{
            .max_len = abi.net.SocketProtocol.max_chunk,
        }, socket) catch |err| {
            try ctx.stderr.print("tcp-echo: recv: {}\n", .{err});
            break;
        };
        const chunk = recv_resp.asErrorUnion() catch |err| {
            if (err == error.ConnectionReset) break;
            try ctx.stderr.print("tcp-echo: recv: {}\n", .{err});
            break;
        };
        if (chunk.len == 0) {
            if (chunk.eof) break;
            continue;
        }

        const data = chunk.data[0..chunk.len];
        total += data.len;

        const send_req = abi.net.SocketProtocol.SendRequest.fromSlice(data) catch {
            try ctx.stderr.print("tcp-echo: send: payload too large\n", .{});
            break;
        };
        const send_resp = abi.lpc.call(abi.net.SocketProtocol.SendRequest, send_req, socket) catch |err| {
            try ctx.stderr.print("tcp-echo: send: {}\n", .{err});
            break;
        };
        _ = send_resp.asErrorUnion() catch |err| {
            try ctx.stderr.print("tcp-echo: send: {}\n", .{err});
            break;
        };

        if (chunk.eof) break;
    }

    _ = abi.lpc.call(abi.net.SocketProtocol.CloseRequest, .{}, socket) catch {};
    _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};

    try ctx.stdout.print("tcp-echo: done bytes={}\n", .{total});
    try ctx.stdout.flush();
    abi.syslog("tcp-echo: done bytes={}", .{total});
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: tcp_echo PORT
        \\Listen on PORT and echo one TCP connection back to the sender.
        \\
    , .{});
}
