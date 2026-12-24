//! Network protocol stack daemon (M2: Ethernet + ARP + IPv4 + ICMP).
//!
//! `netd` owns the two packet rings shared with a NIC driver, runs the
//! protocol stack on the receive thread and answers `ping` requests from
//! userspace over IPC.
//!
//! Static configuration for QEMU user networking:
//! - our IP: 10.0.2.15/24
//! - gateway: 10.0.2.2

const std = @import("std");
const abi = @import("abi");

const caps = abi.caps;

//

pub const log_level = .info;
pub const std_options = abi.std_options;
pub const panic = abi.panic;
comptime {
    abi.rt.installRuntime();
}

const log = std.log.scoped(.netd);

//

pub export var manifest = abi.loader.Manifest.new(.{
    .name = "netd",
});

/// applications (through `pm`, as `COMMON_NET`) call this endpoint
pub export var export_ep = abi.loader.Resource.new(.{
    .name = "hiillos.netd.ipc",
    .ty = .receiver,
});

/// the NIC driver endpoint (the driver receives `Setup` from us)
pub export var import_e1000 = abi.loader.Resource.new(.{
    .name = "hiillos.net.e1000.ep",
    .ty = .sender,
});

//

const local_ip: abi.net.Ipv4 = .{ .bytes = .{ 10, 0, 2, 15 } };

const ring_capacity = 16;

var mac: abi.net.Mac = abi.net.Mac.zero;
var rx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;
var tx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;
/// false when the NIC driver is unavailable (e.g. started without `-Dnet`)
var ready: bool = false;

//

fn ipEqual(a: abi.net.Ipv4, b: abi.net.Ipv4) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

fn macEqual(a: abi.net.Mac, b: abi.net.Mac) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

//

const arp_max = 8;
const ArpEntry = struct {
    ip: abi.net.Ipv4,
    mac: abi.net.Mac,
};

var arp_entries: [arp_max]?ArpEntry = @splat(null);
var arp_lock: abi.thread.Mutex = .{};

fn arpLookup(ip: abi.net.Ipv4) ?abi.net.Mac {
    arp_lock.lock();
    defer arp_lock.unlock();

    for (arp_entries) |maybe_entry| {
        const entry = maybe_entry orelse continue;
        if (ipEqual(entry.ip, ip)) return entry.mac;
    }
    return null;
}

fn arpInsert(ip: abi.net.Ipv4, mac_addr: abi.net.Mac) void {
    arp_lock.lock();
    defer arp_lock.unlock();

    for (&arp_entries) |*maybe_entry| {
        if (maybe_entry.*) |entry| {
            if (ipEqual(entry.ip, ip)) {
                maybe_entry.* = .{ .ip = ip, .mac = mac_addr };
                return;
            }
        }
    }

    // overwrite the first free slot, or the last one when the cache is full
    for (&arp_entries) |*maybe_entry| {
        if (maybe_entry.* == null) {
            maybe_entry.* = .{ .ip = ip, .mac = mac_addr };
            return;
        }
    }
    arp_entries[arp_max - 1] = .{ .ip = ip, .mac = mac_addr };
}

//

const ping_id: u16 = 0x1234;
var ping_lock: abi.thread.Mutex = .{};
var ping_wait_seq: u16 = 0;
var ping_replied: bool = false;

//

fn sendFrame(bytes: []const u8) void {
    if (bytes.len > abi.net.max_frame) return;

    var frame: abi.net.FrameData = .{
        .len = @intCast(bytes.len),
        .data = @splat(0),
    };
    @memcpy(frame.data[0..bytes.len], bytes);
    tx_ring.pushWait(frame) catch |err| {
        log.err("tx ring push failed: {}", .{err});
    };
}

fn sendIpv4(
    dst_mac: abi.net.Mac,
    dst_ip: abi.net.Ipv4,
    protocol: abi.net.ip.Protocol,
    payload: []const u8,
) void {
    const total = abi.net.eth.header_len + abi.net.ip.min_header_len + payload.len;
    var buf: [abi.net.max_frame]u8 = undefined;
    if (total > buf.len) return;

    abi.net.eth.write(buf[0..], .{
        .dst = dst_mac,
        .src = mac,
        .ethertype = .ipv4,
    });
    const ip_bytes = buf[abi.net.eth.header_len..total];
    abi.net.ip.write(ip_bytes, .{
        .protocol = protocol,
        .src = local_ip,
        .dst = dst_ip,
    }, payload.len);
    @memcpy(ip_bytes[abi.net.ip.min_header_len..][0..payload.len], payload);

    sendFrame(buf[0..total]);
}

fn sendArpRequest(target_ip: abi.net.Ipv4) void {
    var buf: [abi.net.eth.header_len + abi.net.arp.packet_len]u8 = undefined;
    abi.net.eth.write(&buf, .{
        .dst = abi.net.Mac.broadcast,
        .src = mac,
        .ethertype = .arp,
    });
    abi.net.arp.write(buf[abi.net.eth.header_len..], .{
        .opcode = .request,
        .sender_mac = mac,
        .sender_ip = local_ip,
        .target_mac = abi.net.Mac.zero,
        .target_ip = target_ip,
    });
    sendFrame(&buf);
    log.info("sent ARP request who-has {f}", .{target_ip});
}

fn sendArpReply(dst_mac: abi.net.Mac, dst_ip: abi.net.Ipv4) void {
    var buf: [abi.net.eth.header_len + abi.net.arp.packet_len]u8 = undefined;
    abi.net.eth.write(&buf, .{
        .dst = dst_mac,
        .src = mac,
        .ethertype = .arp,
    });
    abi.net.arp.write(buf[abi.net.eth.header_len..], .{
        .opcode = .reply,
        .sender_mac = mac,
        .sender_ip = local_ip,
        .target_mac = dst_mac,
        .target_ip = dst_ip,
    });
    sendFrame(&buf);
}

fn sendEchoRequest(dst_mac: abi.net.Mac, dst_ip: abi.net.Ipv4, seq: u16) void {
    var payload: [32]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i + 1);

    var buf: [abi.net.icmp.echo_header_len + payload.len]u8 = undefined;
    const len = abi.net.icmp.writeEcho(&buf, .echo_request, ping_id, seq, &payload);
    sendIpv4(dst_mac, dst_ip, .icmp, buf[0..len]);
    log.info("sent echo request id={} seq={} -> {f}", .{
        ping_id,
        seq,
        dst_ip,
    });
}

fn sendEchoReply(dst_mac: abi.net.Mac, dst_ip: abi.net.Ipv4, echo: abi.net.icmp.Echo) void {
    var buf: [abi.net.max_frame]u8 = undefined;
    const len = abi.net.icmp.writeEcho(&buf, .echo_reply, echo.id, echo.seq, echo.payload);
    sendIpv4(dst_mac, dst_ip, .icmp, buf[0..len]);
}

//

fn rxThreadMain() void {
    while (true) {
        const frame = rx_ring.popWait() catch |err| {
            log.err("rx ring pop failed: {}", .{err});
            continue;
        };
        processFrame(frame.data[0..frame.len]);
    }
}

fn processFrame(bytes: []const u8) void {
    const eth_header = abi.net.eth.parse(bytes) catch return;

    // do not process frames sent by ourselves
    if (macEqual(eth_header.src, mac) and !eth_header.dst.isBroadcast()) return;

    const payload = bytes[abi.net.eth.header_len..];
    switch (eth_header.ethertype) {
        .arp => processArp(payload),
        .ipv4 => processIpv4(payload),
        else => {},
    }
}

fn processArp(payload: []const u8) void {
    const packet = abi.net.arp.parse(payload) catch |err| {
        log.warn("invalid ARP packet: {}", .{err});
        return;
    };

    if (!ipEqual(packet.sender_ip, abi.net.Ipv4.any)) {
        arpInsert(packet.sender_ip, packet.sender_mac);
    }

    switch (packet.opcode) {
        .request => {
            if (!ipEqual(packet.target_ip, local_ip)) return;
            sendArpReply(packet.sender_mac, packet.sender_ip);
            log.info("ARP reply to {f} ({f})", .{ packet.sender_ip, packet.sender_mac });
        },
        .reply => {
            log.info("ARP reply from {f} ({f})", .{ packet.sender_ip, packet.sender_mac });
        },
        else => {},
    }
}

fn processIpv4(payload: []const u8) void {
    const parsed = abi.net.ip.parse(payload) catch |err| {
        log.warn("invalid IPv4 packet: {}", .{err});
        return;
    };

    if (!ipEqual(parsed.header.dst, local_ip)) return;

    switch (parsed.header.protocol) {
        .icmp => processIcmp(parsed.header.src, parsed.payload),
        else => {},
    }
}

fn processIcmp(src_ip: abi.net.Ipv4, payload: []const u8) void {
    const echo = abi.net.icmp.parseEcho(payload) catch |err| {
        log.warn("invalid ICMP message: {}", .{err});
        return;
    };

    switch (echo.ty) {
        .echo_request => {
            // reply to the requester's MAC (cache should have it from ARP)
            const dst_mac = arpLookup(src_ip) orelse return;
            sendEchoReply(dst_mac, src_ip, echo);
            log.info("echo request from {f} seq={} -> reply", .{ src_ip, echo.seq });
        },
        .echo_reply => {
            ping_lock.lock();
            defer ping_lock.unlock();
            if (echo.id == ping_id and echo.seq == ping_wait_seq) {
                ping_replied = true;
            }
            log.info("echo reply from {f} id={} seq={}", .{ src_ip, echo.id, echo.seq });
        },
        else => {},
    }
}

//

fn resolveMac(ip: abi.net.Ipv4) ?abi.net.Mac {
    if (arpLookup(ip)) |m| return m;

    for (0..5) |_| {
        sendArpRequest(ip);
        for (0..100_000) |_| {
            abi.thread.yield();
            if (arpLookup(ip)) |m| return m;
        }
    }
    return null;
}

fn waitForPingReply(seq: u16) bool {
    for (0..200_000) |_| {
        {
            ping_lock.lock();
            defer ping_lock.unlock();
            if (ping_replied and ping_wait_seq == seq) {
                ping_replied = false;
                return true;
            }
        }
        abi.thread.yield();
    }
    return false;
}

//

const NetdServer = struct {
    recv: caps.Receiver,

    pub const routes = .{
        pingRequest,
    };
    pub const Request = abi.net.NetdProtocol.Request;
};

fn pingRequest(
    _: *abi.lpc.Daemon(NetdServer),
    handler: abi.lpc.Handler(abi.net.NetdProtocol.Ping),
) !void {
    const req = handler.req;

    if (!ready) {
        handler.reply.send(.{ .err = .not_found });
        return;
    }

    const dst_mac = resolveMac(req.dst) orelse {
        handler.reply.send(.{ .err = .not_found });
        return;
    };

    var sent: u16 = 0;
    var received: u16 = 0;

    var i: u16 = 1;
    while (i <= req.count) : (i += 1) {
        ping_lock.lock();
        ping_wait_seq = i;
        ping_replied = false;
        ping_lock.unlock();

        sendEchoRequest(dst_mac, req.dst, i);
        sent += 1;

        if (waitForPingReply(i)) {
            received += 1;
            log.info("ping {f}: seq={} received", .{ req.dst, i });
        } else {
            log.info("ping {f}: seq={} timed out", .{ req.dst, i });
        }
    }

    handler.reply.send(.{ .ok = .{ .sent = sent, .received = received } });
}

//

pub fn main() !void {
    try abi.rt.initServer();
    log.info("hello from netd", .{});

    rx_ring = try abi.ring.Ring(abi.net.FrameData).new(ring_capacity);
    tx_ring = try abi.ring.Ring(abi.net.FrameData).new(ring_capacity);

    if (abi.lpc.call(abi.net.DeviceProtocol.Setup, .{
        .rx = try rx_ring.share(),
        .tx = try tx_ring.share(),
    }, .{ .cap = import_e1000.handle })) |resp| {
        const setup = resp.asErrorUnion() catch |err| blk: {
            log.warn("NIC driver rejected setup: {}", .{err});
            break :blk null;
        };
        if (setup) |s| {
            mac = s.mac;
            ready = true;
            log.info("netd ready: mac={f} ip={f}", .{ mac, local_ip });
        }
    } else |err| {
        log.warn("could not reach the NIC driver: {}", .{err});
    }

    if (ready) {
        const rx_thread = try caps.Thread.create(caps.Process.self);
        try abi.thread.spawnOptions(rxThreadMain, .{}, .{ .thread = rx_thread });
    }

    abi.lpc.daemon(NetdServer{
        .recv = .{ .cap = export_ep.handle },
    });
}
