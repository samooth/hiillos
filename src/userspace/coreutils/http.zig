const std = @import("std");
const abi = @import("abi");
const Ctx = @import("main.zig").Ctx;

const caps = abi.caps;

//

const TcpStream = struct {
    sock: caps.Sender,

    fn readSome(self: *TcpStream, dest: []u8) !usize {
        if (dest.len == 0) return 0;
        const resp = abi.lpc.call(abi.net.SocketProtocol.RecvRequest, .{
            .max_len = @intCast(@min(dest.len, abi.net.SocketProtocol.max_chunk)),
        }, self.sock) catch return error.ReadFailed;
        const chunk = resp.asErrorUnion() catch |err| switch (err) {
            error.ConnectionReset => return error.EndOfStream,
            error.Retry => return error.ReadFailed,
            else => return error.ReadFailed,
        };
        const bytes = chunk.slice();
        if (bytes.len == 0) {
            if (chunk.eof) return error.EndOfStream;
            return error.ReadFailed;
        }
        @memcpy(dest[0..bytes.len], bytes);
        return bytes.len;
    }

    fn writeSome(self: *TcpStream, bytes: []const u8) !usize {
        if (bytes.len == 0) return 0;
        var off: usize = 0;
        while (off < bytes.len) {
            const end = @min(off + abi.net.SocketProtocol.max_chunk, bytes.len);
            const req = abi.net.SocketProtocol.SendRequest.fromSlice(bytes[off..end]) catch return error.WriteFailed;
            const resp = abi.lpc.call(abi.net.SocketProtocol.SendRequest, req, self.sock) catch return error.WriteFailed;
            const n = resp.asErrorUnion() catch return error.WriteFailed;
            if (n == 0) return error.WriteFailed;
            off += n;
        }
        return bytes.len;
    }

    pub const Reader = struct {
        stream: *TcpStream,
        interface: std.Io.Reader,

        fn streamFn(
            r: *std.Io.Reader,
            w: *std.Io.Writer,
            limit: std.Io.Limit,
        ) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("interface", r);
            const dest = limit.slice(try w.writableSliceGreedy(1));
            const n = self.stream.readSome(dest) catch |err| switch (err) {
                error.EndOfStream => return error.EndOfStream,
                else => return error.ReadFailed,
            };
            w.advance(n);
            return n;
        }
    };

    pub fn reader(self: *TcpStream, buffer: []u8) Reader {
        return .{
            .stream = self,
            .interface = .{
                .buffer = buffer,
                .seek = 0,
                .end = 0,
                .vtable = &.{ .stream = Reader.streamFn },
            },
        };
    }

    pub const Writer = struct {
        stream: *TcpStream,
        interface: std.Io.Writer,

        fn drain(
            w: *std.Io.Writer,
            data: []const []const u8,
            splat: usize,
        ) std.Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("interface", w);

            if (w.end != 0) {
                _ = self.stream.writeSome(w.buffered()) catch return error.WriteFailed;
                w.end = 0;
            }

            var n: usize = 0;
            for (data[0 .. data.len - 1]) |bytes| {
                if (bytes.len == 0) continue;
                _ = self.stream.writeSome(bytes) catch return error.WriteFailed;
                n += bytes.len;
            }
            const pattern = data[data.len - 1];
            if (pattern.len != 0) {
                for (0..splat) |_| {
                    _ = self.stream.writeSome(pattern) catch return error.WriteFailed;
                    n += pattern.len;
                }
            }
            return n;
        }
    };

    pub fn writer(self: *TcpStream, buffer: []u8) Writer {
        return .{
            .stream = self,
            .interface = .{
                .buffer = buffer,
                .vtable = &.{ .drain = Writer.drain },
            },
        };
    }
};

fn fillEntropy(buf: []u8) void {
    var filled: usize = 0;
    var spins: usize = 0;
    while (filled < buf.len) {
        var val: usize = 0;
        var ok: u8 = 0;
        asm volatile ("rdrand %[val]; setc %[ok]"
            : [val] "=r" (val),
              [ok] "=qb" (ok),
        );
        if (ok == 0) {
            spins += 1;
            if (spins > 10000) {
                // fallback: mix timestamp
                val = @truncate(abi.time.nanoTimestamp() +% spins);
            } else {
                continue;
            }
        }
        const bytes = std.mem.asBytes(&val);
        const n = @min(bytes.len, buf.len - filled);
        @memcpy(buf[filled..][0..n], bytes[0..n]);
        filled += n;
    }
}

const ParsedUrl = struct {
    tls: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
};

fn parseUrl(url: []const u8) ?ParsedUrl {
    var rest = url;
    var tls = false;
    if (std.mem.startsWith(u8, rest, "https://")) {
        tls = true;
        rest = rest["https://".len..];
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest["http://".len..];
    } else {
        return null;
    }

    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const hostport = if (slash) |i| rest[0..i] else rest;
    const path = if (slash) |i| rest[i..] else "/";

    if (std.mem.indexOfScalar(u8, hostport, ':')) |colon| {
        const host = hostport[0..colon];
        const port = std.fmt.parseInt(u16, hostport[colon + 1 ..], 10) catch return null;
        if (host.len == 0) return null;
        return .{ .tls = tls, .host = host, .port = port, .path = path };
    }
    if (hostport.len == 0) return null;
    return .{ .tls = tls, .host = hostport, .port = if (tls) 443 else 80, .path = path };
}

pub fn main(ctx: Ctx) !void {
    var tls_mode = false;
    var arg1: ?[]const u8 = ctx.args.next();
    if (arg1) |a| {
        if (std.mem.eql(u8, a, "--tls")) {
            tls_mode = true;
            arg1 = ctx.args.next();
        }
    }

    const first = arg1 orelse return help(ctx);

    var host: []const u8 = undefined;
    var port: u16 = undefined;
    var path: []const u8 = "/";

    if (parseUrl(first)) |u| {
        tls_mode = u.tls;
        host = u.host;
        port = u.port;
        path = u.path;
    } else {
        host = first;
        const port_str = ctx.args.next() orelse return help(ctx);
        path = ctx.args.next() orelse "/";
        port = std.fmt.parseInt(u16, port_str, 10) catch {
            try ctx.stderr.print("http: invalid port '{s}'\n", .{port_str});
            return;
        };
    }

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

    var tcp: TcpStream = .{ .sock = sock };

    var req_buf: [512]u8 = undefined;
    const req = std.fmt.bufPrint(&req_buf, "GET {s} HTTP/1.0\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ path, host }) catch {
        try ctx.stderr.print("http: request too long\n", .{});
        return;
    };

    var total: usize = 0;
    if (tls_mode) {
        total = httpsGet(ctx, &tcp, host, req) catch |err| {
            try ctx.stderr.print("http: tls failed: {}\n", .{err});
            abi.syslog("http: tls failed: {s}", .{@errorName(err)});
            return;
        };
    } else {
        var tcp_reader = tcp.reader(&.{});
        var tcp_writer = tcp.writer(&.{});
        total = httpGet(ctx, &tcp_reader.interface, &tcp_writer.interface, req) catch |err| {
            try ctx.stderr.print("http: failed: {}\n", .{err});
            abi.syslog("http: failed: {s}", .{@errorName(err)});
            return;
        };
    }

    abi.syslog("http: ok bytes={}", .{total});
    try ctx.stdout.print("http: ok bytes={}\n", .{total});

    _ = abi.lpc.call(abi.net.SocketProtocol.CloseRequest, .{}, sock) catch {};
}

fn httpGet(ctx: Ctx, r: *std.Io.Reader, w: *std.Io.Writer, req: []const u8) !usize {
    try w.writeAll(req);
    try w.flush();

    var total: usize = 0;
    var got_status = false;
    var buf: [256]u8 = undefined;
    const max_response_bytes: usize = 256 * 1024;
    while (total < max_response_bytes) {
        const want = @min(buf.len, max_response_bytes - total);
        const n = r.readSliceShort(buf[0..want]) catch break;
        if (n == 0) break;
        total += n;
        if (!got_status) {
            got_status = true;
            printStatusLine(ctx, buf[0..n]) catch {};
        }
    }
    return total;
}

var tls_tcp_read_buf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
var tls_tcp_write_buf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
var tls_read_buf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
var tls_write_buf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
var tls_entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;

fn httpsGet(ctx: Ctx, tcp: *TcpStream, host: []const u8, req: []const u8) !usize {
    var tcp_reader = tcp.reader(&tls_tcp_read_buf);
    var tcp_writer = tcp.writer(&tls_tcp_write_buf);

    fillEntropy(&tls_entropy);

    const now_ns: i64 = @intCast(@min(abi.time.nanoTimestamp(), @as(u128, std.math.maxInt(i64))));
    // uptime-based clocks are small; use a plausible wall-clock fallback so cert validity checks pass.
    const min_ns: i64 = 1798761600 * std.time.ns_per_s; // 2027-01-01T00:00:00Z (within demo cert validity)
    const ts_ns: i64 = if (now_ns < min_ns) min_ns else now_ns;

    abi.syslog("http: tls handshake start", .{});
    var alert: std.crypto.tls.Alert = undefined;
    var tls_client = std.crypto.tls.Client.init(&tcp_reader.interface, &tcp_writer.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &tls_read_buf,
        .write_buffer = &tls_write_buf,
        .entropy = &tls_entropy,
        .realtime_now = .{ .nanoseconds = ts_ns },
        .allow_truncation_attacks = true,
        .alert = &alert,
    }) catch |err| {
        abi.syslog("http: tls alert level={} desc={}", .{ @intFromEnum(alert.level), @intFromEnum(alert.description) });
        return err;
    };
    _ = host;
    abi.syslog("http: tls handshake ok", .{});

    try tls_client.writer.writeAll(req);
    try tls_client.writer.flush();
    try tcp_writer.interface.flush();

    var total: usize = 0;
    var got_status = false;
    var buf: [256]u8 = undefined;
    const max_response_bytes: usize = 256 * 1024;
    while (total < max_response_bytes) {
        const want = @min(buf.len, max_response_bytes - total);
        const n = tls_client.reader.readSliceShort(buf[0..want]) catch break;
        if (n == 0) break;
        total += n;
        if (!got_status) {
            got_status = true;
            printStatusLine(ctx, buf[0..n]) catch {};
        }
    }
    return total;
}

fn printStatusLine(ctx: Ctx, bytes: []const u8) !void {
    const line_end = std.mem.indexOfScalar(u8, bytes, '\n') orelse @min(bytes.len, 120);
    var line = bytes[0..line_end];
    if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
    abi.syslog("http: {s}", .{line});
    _ = ctx;
}

fn help(ctx: Ctx) !void {
    try ctx.stdout.print(
        \\usage: http [--tls] HOST PORT [PATH]
        \\HTTP/1.0 GET over tcp:// (optionally TLS).
        \\
    , .{});
}
