const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

const caps = abi.caps;

//

pub fn main(ctx: Ctx) !void {
    const host = ctx.args.next() orelse return help(ctx);
    const port_str = ctx.args.next() orelse return help(ctx);
    const path = ctx.args.next() orelse "/";

    const port = std.fmt.parseInt(u16, port_str, 10) catch {
        try ctx.stderr.print("http: invalid port '{s}'\n", .{port_str});
        return;
    };

    var uri_buf: [160]u8 = undefined;
    const uri = std.fmt.bufPrint(&uri_buf, "tcp://{s}:{d}", .{ host, port }) catch {
        try ctx.stderr.print("http: uri too long\n", .{});
        return;
    };

    const conn = abi.lpc.call(abi.VfsProtocol.ConnectRequest, .{
        .path = try abi.fs.Path.new(uri),
    }, caps.COMMON_VFS) catch |err| {
        try ctx.stderr.print("http: vfs connect failed: {}\n", .{err});
        abi.syslog("http: vfs connect failed: {s}", .{@errorName(err)});
        return;
    };

    const raw = conn.asErrorUnion() catch |err| {
        try ctx.stderr.print("http: connect {s}:{d}: {}\n", .{ host, port, err });
        abi.syslog("http: connect {s}:{d}: {s}", .{ host, port, @errorName(err) });
        return;
    };

    std.debug.assert(raw.identify() == .sender);
    const sock: caps.Sender = .{ .cap = raw.cap };
    defer sock.close();

    var req_buf: [512]u8 = undefined;
    const req = std.fmt.bufPrint(&req_buf, "GET {s} HTTP/1.0\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ path, host }) catch {
        try ctx.stderr.print("http: request too long\n", .{});
        return;
    };

    if (!sendAll(sock, req)) {
        try ctx.stderr.print("http: send failed\n", .{});
        abi.syslog("http: send failed", .{});
        return;
    }

    var total: usize = 0;
    var got_status = false;
    while (true) {
        const resp = abi.lpc.call(abi.net.SocketProtocol.RecvRequest, .{
            .max_len = abi.net.SocketProtocol.max_chunk,
        }, sock) catch |err| {
            try ctx.stderr.print("http: recv failed: {}\n", .{err});
            abi.syslog("http: recv failed: {s}", .{@errorName(err)});
            return;
        };
        const chunk = resp.asErrorUnion() catch |err| {
            try ctx.stderr.print("http: recv error: {}\n", .{err});
            abi.syslog("http: recv error: {s}", .{@errorName(err)});
            return;
        };

        const bytes = chunk.slice();
        if (bytes.len != 0) {
            total += bytes.len;
            if (!got_status) {
                got_status = true;
                printStatusLine(ctx, bytes) catch {};
            }
        }

        if (chunk.eof) break;
        if (bytes.len == 0) break;
    }

    abi.syslog("http: ok bytes={}", .{total});
    try ctx.stdout.print("http: ok bytes={}\n", .{total});

    _ = abi.lpc.call(abi.net.SocketProtocol.CloseRequest, .{}, sock) catch {};
}

fn sendAll(sock: caps.Sender, data: []const u8) bool {
    var off: usize = 0;
    while (off < data.len) {
        const end = @min(off + abi.net.SocketProtocol.max_chunk, data.len);
        const req = abi.net.SocketProtocol.SendRequest.fromSlice(data[off..end]) catch return false;
        const resp = abi.lpc.call(abi.net.SocketProtocol.SendRequest, req, sock) catch return false;
        const n = resp.asErrorUnion() catch return false;
        if (n == 0) return false;
        off += n;
    }
    return true;
}

fn printStatusLine(ctx: Ctx, bytes: []const u8) !void {
    // log first line for QEMU marker visibility
    const line_end = std.mem.indexOfScalar(u8, bytes, '\n') orelse @min(bytes.len, 120);
    var line = bytes[0..line_end];
    if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
    abi.syslog("http: {s}", .{line});
    _ = ctx;
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: http HOST PORT [PATH]
        \\HTTP/1.0 GET over tcp:// via VFS/netd.
        \\
    , .{});
}
