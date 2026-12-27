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

    var max_connections: u32 = 1;
    if (ctx.args.next()) |c| {
        max_connections = std.fmt.parseInt(u32, c, 10) catch 1;
        if (max_connections == 0) max_connections = 1;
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

    var total: usize = 0;
    var connections: u32 = 0;
    const deadline_ns = abi.time.nanoTimestamp() + @as(u128, timeout_ms) * std.time.ns_per_ms;

    while (connections < max_connections) {
        const now = abi.time.nanoTimestamp();
        if (now >= deadline_ns) {
            try ctx.stderr.print("tcp-echo: accept: TimedOut\n", .{});
            break;
        }
        const remaining_ms: u32 = @intCast(@min(
            @as(u128, std.math.maxInt(u32)),
            (deadline_ns - now) / std.time.ns_per_ms,
        ));

        const accept_resp = abi.lpc.call(abi.net.ListenerProtocol.AcceptTimeout, .{
            .timeout_ms = remaining_ms,
        }, listener) catch |err| {
            try ctx.stderr.print("tcp-echo: accept: {}\n", .{err});
            _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
            listener.close();
            return;
        };

        const socket = accept_resp.asErrorUnion() catch |err| {
            if (err == error.TimedOut) {
                try ctx.stderr.print("tcp-echo: accept: TimedOut\n", .{});
                break;
            }
            try ctx.stderr.print("tcp-echo: accept: {}\n", .{err});
            _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
            listener.close();
            return;
        };

        connections += 1;
        try ctx.stdout.print("tcp-echo: accepted {}\n", .{connections});
        try ctx.stdout.flush();
        abi.syslog("tcp-echo: accepted {}", .{connections});

        var conn_bytes: usize = 0;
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
            conn_bytes += data.len;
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
        socket.close();
        abi.syslog("tcp-echo: connection {} bytes={}", .{ connections, conn_bytes });
    }

    _ = abi.lpc.call(abi.net.ListenerProtocol.CloseRequest, .{}, listener) catch {};
    listener.close();

    try ctx.stdout.print("tcp-echo: done bytes={} connections={}\n", .{ total, connections });
    try ctx.stdout.flush();
    abi.syslog("tcp-echo: done bytes={} connections={}", .{ total, connections });
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: tcp_echo PORT [TIMEOUT_MS] [MAX_CONNECTIONS]
        \\Listen on PORT and echo up to MAX_CONNECTIONS TCP connections.
        \\
    , .{});
}
