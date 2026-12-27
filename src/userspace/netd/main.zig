//! Network protocol stack daemon (M3: Ethernet + ARP + IPv4 + ICMP + UDP +
//! DHCP + DNS).
//!
//! `netd` owns the two packet rings shared with a NIC driver, runs the
//! protocol stack on the receive thread, acquires an IPv4 lease through DHCP
//! and answers `ping`, `resolve` and `info` requests from userspace over IPC.
//!
//! QEMU user-mode networking provides a DHCP/DNS server and, if DHCP fails,
//! the stack falls back to the static 10.0.2.15/24 configuration.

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

/// timer server endpoint for timestamps and sleeps
pub export var import_hpet = abi.loader.Resource.new(.{
    .name = "hiillos.hpet.ipc",
    .ty = .sender,
});

fn nowNanos() u128 {
    return abi.time.nanoTimestampWith(.{ .cap = import_hpet.handle });
}

fn sleepNanos(nanoseconds: u128) void {
    abi.time.sleepWith(nanoseconds, .{ .cap = import_hpet.handle });
}

//

const fallback_ip: abi.net.Ipv4 = .{ .bytes = .{ 10, 0, 2, 15 } };
const fallback_mask: abi.net.Ipv4 = .{ .bytes = .{ 255, 255, 255, 0 } };
const fallback_gateway: abi.net.Ipv4 = .{ .bytes = .{ 10, 0, 2, 2 } };
const fallback_dns: abi.net.Ipv4 = .{ .bytes = .{ 10, 0, 2, 3 } };

const ring_capacity = 16;
const dns_client_port: u16 = 49152;

var mac: abi.net.Mac = abi.net.Mac.zero;
var rx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;
var tx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;
/// false when the NIC driver is unavailable (e.g. started without `-Dnet`)
var ready: bool = false;

var local_ip: abi.net.Ipv4 = abi.net.Ipv4.any;
var subnet_mask: abi.net.Ipv4 = fallback_mask;
var gateway: abi.net.Ipv4 = abi.net.Ipv4.any;
var dns_server: abi.net.Ipv4 = abi.net.Ipv4.any;
var lease_secs: u32 = 0;
var lease_acquired_ns: u128 = 0;
var dhcp_server_ip: abi.net.Ipv4 = abi.net.Ipv4.any;
var dhcp_lease_sm: abi.net.dhcp.LeaseMachine = .{};
var leased: bool = false;

//

fn ipEqual(a: abi.net.Ipv4, b: abi.net.Ipv4) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

fn macEqual(a: abi.net.Mac, b: abi.net.Mac) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

//

const arp_max = 8;
const arp_ttl_ns: u128 = 60 * std.time.ns_per_s;
const ArpEntry = struct {
    ip: abi.net.Ipv4,
    mac: abi.net.Mac,
    expires_ns: u128,
};

var arp_entries: [arp_max]?ArpEntry = @splat(null);
var arp_lock: abi.thread.Mutex = .{};
var arp_wake_seq: std.atomic.Value(u32) = .init(0);

fn arpWake() void {
    _ = arp_wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&arp_wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn arpWait(expected: u32, timeout_ns: u128) void {
    abi.sys.futexWaitTimeout(&arp_wake_seq.raw, expected, .{ .size = .bits32 }, timeout_ns) catch {};
}

fn arpLookup(ip: abi.net.Ipv4) ?abi.net.Mac {
    const now = nowNanos();
    arp_lock.lock();
    defer arp_lock.unlock();

    for (arp_entries) |maybe_entry| {
        const entry = maybe_entry orelse continue;
        if (!ipEqual(entry.ip, ip)) continue;
        if (entry.expires_ns <= now) continue;
        arp_cache_hit_count += 1;
        return entry.mac;
    }
    return null;
}

fn arpPendingClear(ip: abi.net.Ipv4) void {
    arp_req_lock.lock();
    arp_pending.clear(ip);
    arp_req_lock.unlock();
}

fn arpInsert(ip: abi.net.Ipv4, mac_addr: abi.net.Mac) void {
    const expires_ns = nowNanos() + arp_ttl_ns;
    arp_lock.lock();
    for (&arp_entries) |*maybe_entry| {
        if (maybe_entry.*) |entry| {
            if (ipEqual(entry.ip, ip)) {
                maybe_entry.* = .{ .ip = ip, .mac = mac_addr, .expires_ns = expires_ns };
                arp_lock.unlock();
                arpPendingClear(ip);
                arpWake();
                return;
            }
        }
    }

    // overwrite the first free/expired slot, or the last one when full
    for (&arp_entries) |*maybe_entry| {
        const expired = if (maybe_entry.*) |e| e.expires_ns <= nowNanos() else true;
        if (maybe_entry.* == null or expired) {
            maybe_entry.* = .{ .ip = ip, .mac = mac_addr, .expires_ns = expires_ns };
            arp_lock.unlock();
            arpPendingClear(ip);
            arpWake();
            return;
        }
    }
    arp_entries[arp_max - 1] = .{ .ip = ip, .mac = mac_addr, .expires_ns = expires_ns };
    arp_lock.unlock();
    arpPendingClear(ip);
    arpWake();
}

//

const ping_id: u16 = 0x1234;
const ping_pending_max = 8;
const PingSlot = struct { in_use: bool = false, seq: u16 = 0, replied: bool = false };
var ping_lock: abi.thread.Mutex = .{};
var ping_slots: [ping_pending_max]PingSlot = @splat(.{});
var ping_wake_seq: std.atomic.Value(u32) = .init(0);

fn pingWake() void {
    _ = ping_wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&ping_wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn pingWait(expected: u32, timeout_ns: u128) void {
    abi.sys.futexWaitTimeout(&ping_wake_seq.raw, expected, .{ .size = .bits32 }, timeout_ns) catch {};
}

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

fn sendIpv4From(
    src_ip: abi.net.Ipv4,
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
        .src = src_ip,
        .dst = dst_ip,
    }, payload.len);
    @memcpy(ip_bytes[abi.net.ip.min_header_len..][0..payload.len], payload);

    sendFrame(buf[0..total]);
}

fn sendIpv4(
    dst_mac: abi.net.Mac,
    dst_ip: abi.net.Ipv4,
    protocol: abi.net.ip.Protocol,
    payload: []const u8,
) void {
    sendIpv4From(local_ip, dst_mac, dst_ip, protocol, payload);
}

fn sendUdpFrom(
    src_ip: abi.net.Ipv4,
    dst_mac: abi.net.Mac,
    dst_ip: abi.net.Ipv4,
    src_port: u16,
    dst_port: u16,
    payload: []const u8,
) void {
    var udp_buf: [abi.net.max_frame]u8 = undefined;
    const ulen = abi.net.udp.header_len + payload.len;
    if (ulen > udp_buf.len) return;

    abi.net.udp.write(udp_buf[0..ulen], .{
        .src_port = src_port,
        .dst_port = dst_port,
        .len = 0,
        .checksum = 0,
    }, payload);
    abi.net.udp.finishChecksum(udp_buf[0..ulen], payload.len, src_ip, dst_ip);
    sendIpv4From(src_ip, dst_mac, dst_ip, .udp, udp_buf[0..ulen]);
}

fn sendUdp(
    dst_mac: abi.net.Mac,
    dst_ip: abi.net.Ipv4,
    src_port: u16,
    dst_port: u16,
    payload: []const u8,
) void {
    sendUdpFrom(local_ip, dst_mac, dst_ip, src_port, dst_port, payload);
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

/// callback for UDP packets delivered to a bound port (called on the RX thread)
const UdpHandler = *const fn (
    src_ip: abi.net.Ipv4,
    src_port: u16,
    payload: []const u8,
) void;

const UdpBinding = struct {
    port: u16,
    handler: UdpHandler,
};

const max_udp_bindings = 8;
var udp_bindings: [max_udp_bindings]?UdpBinding = @splat(null);
var udp_bindings_lock: abi.thread.Mutex = .{};

fn udpBind(port: u16, handler: UdpHandler) bool {
    udp_bindings_lock.lock();
    defer udp_bindings_lock.unlock();

    for (&udp_bindings) |*slot| {
        if (slot.*) |binding| {
            if (binding.port == port) {
                slot.* = .{ .port = port, .handler = handler };
                return true;
            }
        }
    }
    for (&udp_bindings) |*slot| {
        if (slot.* == null) {
            slot.* = .{ .port = port, .handler = handler };
            return true;
        }
    }
    return false;
}

fn udpUnbind(port: u16) void {
    udp_bindings_lock.lock();
    defer udp_bindings_lock.unlock();

    for (&udp_bindings) |*slot| {
        if (slot.*) |binding| {
            if (binding.port == port) {
                slot.* = null;
                return;
            }
        }
    }
}

fn udpDispatch(
    src_ip: abi.net.Ipv4,
    src_port: u16,
    dst_port: u16,
    payload: []const u8,
) void {
    var handler: ?UdpHandler = null;
    {
        udp_bindings_lock.lock();
        defer udp_bindings_lock.unlock();
        for (udp_bindings) |maybe_binding| {
            const binding = maybe_binding orelse continue;
            if (binding.port == dst_port) {
                handler = binding.handler;
                break;
            }
        }
    }
    if (handler) |h| h(src_ip, src_port, payload);
}

//

const DhcpReply = struct {
    valid: bool = false,
    xid: u32 = 0,
    msg_type: abi.net.dhcp.MessageType = .discover,
    yiaddr: abi.net.Ipv4 = abi.net.Ipv4.any,
    subnet_mask: ?abi.net.Ipv4 = null,
    router: ?abi.net.Ipv4 = null,
    dns: ?abi.net.Ipv4 = null,
    server_id: ?abi.net.Ipv4 = null,
    lease_time: ?u32 = null,
};

var dhcp_lock: abi.thread.Mutex = .{};
var dhcp_expected_xid: u32 = 0;
var dhcp_reply: DhcpReply = .{};
var dhcp_wake_seq: std.atomic.Value(u32) = .init(0);
var dhcp_timeout_count: u32 = 0;
var dhcp_renew_count: u32 = 0;
var dhcp_rebind_count: u32 = 0;
var dhcp_expire_count: u32 = 0;

fn dhcpWake() void {
    _ = dhcp_wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&dhcp_wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn dhcpWait(expected: u32, timeout_ns: u128) void {
    abi.sys.futexWaitTimeout(&dhcp_wake_seq.raw, expected, .{ .size = .bits32 }, timeout_ns) catch {};
}

fn sendDhcp(req: abi.net.dhcp.Request) void {
    sendDhcpTo(req, abi.net.Ipv4.any, abi.net.Mac.broadcast, abi.net.Ipv4.broadcast);
}

fn sendDhcpTo(req: abi.net.dhcp.Request, src: abi.net.Ipv4, dst_mac: abi.net.Mac, dst_ip: abi.net.Ipv4) void {
    var buf: [abi.net.dhcp.min_message_len]u8 = undefined;
    const len = abi.net.dhcp.write(&buf, req) catch |err| {
        log.err("could not build DHCP message: {}", .{err});
        return;
    };
    sendUdpFrom(
        src,
        dst_mac,
        dst_ip,
        abi.net.dhcp.client_port,
        abi.net.dhcp.server_port,
        buf[0..len],
    );
}

fn processDhcpPacket(
    _: abi.net.Ipv4,
    src_port: u16,
    payload: []const u8,
) void {
    if (src_port != abi.net.dhcp.server_port) return;

    const msg = abi.net.dhcp.parse(payload) catch |err| {
        log.warn("invalid DHCP packet: {}", .{err});
        return;
    };
    if (msg.op != .reply) return;
    if (!macEqual(msg.chaddr, mac)) return;
    const msg_type = msg.message_type orelse return;

    var accepted = false;
    dhcp_lock.lock();
    if (msg.xid == dhcp_expected_xid) {
        dhcp_reply = .{
            .valid = true,
            .xid = msg.xid,
            .msg_type = msg_type,
            .yiaddr = msg.yiaddr,
            .subnet_mask = msg.subnet_mask,
            .router = msg.router,
            .dns = msg.dns,
            .server_id = msg.server_id,
            .lease_time = msg.lease_time,
        };
        accepted = true;
    }
    dhcp_lock.unlock();
    if (accepted) {
        dhcpWake();
        log.info("DHCP reply type={} yiaddr={f}", .{
            @intFromEnum(msg_type),
            msg.yiaddr,
        });
    }
}

fn startDhcpWait(xid: u32) void {
    dhcp_lock.lock();
    defer dhcp_lock.unlock();
    dhcp_expected_xid = xid;
    dhcp_reply.valid = false;
}

fn waitDhcpReply(
    xid: u32,
    want: abi.net.dhcp.MessageType,
    timeout_ms: u32,
) ?DhcpReply {
    const deadline = nowNanos() + @as(u128, timeout_ms) * std.time.ns_per_ms;
    while (nowNanos() <= deadline) {
        dhcp_lock.lock();
        const matched = dhcp_reply.valid and dhcp_reply.xid == xid and
            (dhcp_reply.msg_type == want or dhcp_reply.msg_type == .nak);
        if (matched) {
            const reply = dhcp_reply;
            dhcp_reply.valid = false;
            dhcp_lock.unlock();
            return reply;
        }
        const seq = dhcp_wake_seq.load(.acquire);
        dhcp_lock.unlock();
        const now = nowNanos();
        const rem = if (deadline > now) deadline - now else 0;
        dhcpWait(seq, @max(rem, 1));
    }
    dhcp_timeout_count += 1;
    log.warn("DHCP: reply timeout xid=0x{x} want={} (total_timeouts={})", .{ xid, @intFromEnum(want), dhcp_timeout_count });
    return null;
}

fn dhcpRenew(rebind: bool) bool {
    if (local_ip.isAny()) return false;
    const xid: u32 = @truncate(nowNanos());
    startDhcpWait(xid);
    const req: abi.net.dhcp.Request = .{
        .message_type = .request,
        .xid = xid,
        .client_mac = mac,
        .flags = if (rebind) 0x8000 else 0,
        .ciaddr = local_ip,
    };
    if (rebind or dhcp_server_ip.isAny()) {
        sendDhcpTo(req, local_ip, abi.net.Mac.broadcast, abi.net.Ipv4.broadcast);
    } else {
        const dst_mac = resolveMac(dhcp_server_ip) orelse {
            // fallback to broadcast rebind-style send
            sendDhcpTo(req, local_ip, abi.net.Mac.broadcast, abi.net.Ipv4.broadcast);
            const ack = waitDhcpReply(xid, .ack, 1000) orelse return false;
            return applyDhcpAck(ack, xid);
        };
        sendDhcpTo(req, local_ip, dst_mac, dhcp_server_ip);
    }
    const ack = waitDhcpReply(xid, .ack, 1000) orelse return false;
    return applyDhcpAck(ack, xid);
}

fn applyDhcpAck(ack: DhcpReply, xid: u32) bool {
    _ = xid;
    if (ack.msg_type != .ack) {
        log.warn("DHCP request rejected (type={})", .{@intFromEnum(ack.msg_type)});
        if (ack.msg_type == .nak) {
            dhcp_lease_sm.onNakOrExpire();
            leased = false;
            ready = false;
            lease_secs = 0;
            lease_acquired_ns = 0;
        }
        return false;
    }
    local_ip = if (ack.yiaddr.isAny()) local_ip else ack.yiaddr;
    subnet_mask = ack.subnet_mask orelse subnet_mask;
    gateway = ack.router orelse gateway;
    dns_server = ack.dns orelse dns_server;
    dhcp_server_ip = ack.server_id orelse dhcp_server_ip;
    lease_secs = ack.lease_time orelse lease_secs;
    lease_acquired_ns = nowNanos();
    leased = true;
    dhcp_lease_sm.onBound(lease_acquired_ns, lease_secs);
    log.info("DHCP lease renewed/rebound: ip={f} mask={f} gateway={f} dns={f} lease={}s", .{
        local_ip,
        subnet_mask,
        gateway,
        dns_server,
        lease_secs,
    });
    return true;
}

fn dhcpAcquire() bool {
    const xid: u32 = @truncate(nowNanos());

    var attempt: usize = 0;
    while (attempt < 4) : (attempt += 1) {
        startDhcpWait(xid);
        sendDhcp(.{
            .message_type = .discover,
            .xid = xid,
            .client_mac = mac,
        });
        log.info("DHCP discover xid=0x{x}", .{xid});

        const offer = waitDhcpReply(xid, .offer, 1000) orelse {
            log.warn("DHCP: no offer (attempt {})", .{attempt + 1});
            continue;
        };
        if (offer.yiaddr.isAny()) {
            log.warn("DHCP offer has no address", .{});
            continue;
        }
        log.info("DHCP offer ip={f} server={f}", .{
            offer.yiaddr,
            offer.server_id orelse abi.net.Ipv4.any,
        });

        startDhcpWait(xid);
        sendDhcp(.{
            .message_type = .request,
            .xid = xid,
            .client_mac = mac,
            .requested_ip = offer.yiaddr,
            .server_id = offer.server_id,
        });
        const ack = waitDhcpReply(xid, .ack, 1000) orelse {
            log.warn("DHCP: no ack (attempt {})", .{attempt + 1});
            continue;
        };
        if (ack.msg_type != .ack) {
            log.warn("DHCP request rejected (type={})", .{
                @intFromEnum(ack.msg_type),
            });
            continue;
        }

        local_ip = if (ack.yiaddr.isAny()) offer.yiaddr else ack.yiaddr;
        subnet_mask = ack.subnet_mask orelse fallback_mask;
        gateway = ack.router orelse
            ack.server_id orelse
            offer.server_id orelse
            abi.net.Ipv4.any;
        dns_server = ack.dns orelse gateway;
        dhcp_server_ip = ack.server_id orelse offer.server_id orelse abi.net.Ipv4.any;
        lease_secs = ack.lease_time orelse 0;
        lease_acquired_ns = nowNanos();
        leased = true;
        dhcp_lease_sm.onBound(lease_acquired_ns, lease_secs);
        log.info("DHCP lease: ip={f} mask={f} gateway={f} dns={f} lease={}s", .{
            local_ip,
            subnet_mask,
            gateway,
            dns_server,
            lease_secs,
        });
        return true;
    }
    return false;
}

//

const dns_cache_max = 8;
const DnsCacheEntry = struct {
    name: [abi.net.dns.max_name_len]u8,
    name_len: u16,
    ip: abi.net.Ipv4,
    expires_ns: u128,
};

var dns_cache: [dns_cache_max]?DnsCacheEntry = @splat(null);
var dns_cache_lock: abi.thread.Mutex = .{};
var dns_next_id: u16 = 0x1000;

const dns_pending_max = 4;
const DnsPending = struct {
    active: bool = false,
    id: u16 = 0,
    replied: bool = false,
    reply_len: usize = 0,
    reply: [abi.net.dns.max_message_len]u8 = undefined,
};

var dns_pending: [dns_pending_max]DnsPending = @splat(.{});
var dns_pending_lock: abi.thread.Mutex = .{};
var dns_wake_seq: std.atomic.Value(u32) = .init(0);
var dns_timeout_count: u32 = 0;
var dns_cache_hit_count: u32 = 0;
var dns_resolve_ok_count: u32 = 0;
var arp_cache_hit_count: u32 = 0;
var ping_reply_count: u32 = 0;
var tcp_accept_count: u32 = 0;
var tcp_accept_waiter_full_count: u32 = 0;
var tcp_backlog_full_count: u32 = 0;

fn logNetdStats() void {
    log.info("netd: stats arp_timeouts={} dns_timeouts={} dhcp_timeouts={} dhcp_renew={} dhcp_rebind={} dhcp_expire={} tcp_accept_waiter_full={} tcp_backlog_full={} arp_cache_hits={} dns_cache_hits={} dns_resolves={} ping_replies={} tcp_accepts={}", .{
        arp_timeout_count,
        dns_timeout_count,
        dhcp_timeout_count,
        dhcp_renew_count,
        dhcp_rebind_count,
        dhcp_expire_count,
        tcp_accept_waiter_full_count,
        tcp_backlog_full_count,
        arp_cache_hit_count,
        dns_cache_hit_count,
        dns_resolve_ok_count,
        ping_reply_count,
        tcp_accept_count,
    });
}

fn dnsWake() void {
    _ = dns_wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&dns_wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn dnsWait(expected: u32, timeout_ns: u128) void {
    abi.sys.futexWaitTimeout(&dns_wake_seq.raw, expected, .{ .size = .bits32 }, timeout_ns) catch {};
}

fn dnsCacheLookup(name: []const u8) ?abi.net.Ipv4 {
    const now = nowNanos();

    dns_cache_lock.lock();
    defer dns_cache_lock.unlock();

    for (dns_cache) |maybe_entry| {
        const entry = maybe_entry orelse continue;
        const len = @as(usize, entry.name_len);
        if (len != name.len) continue;
        if (!std.mem.eql(u8, entry.name[0..len], name)) continue;
        if (entry.expires_ns <= now) continue;
        dns_cache_hit_count += 1;
        return entry.ip;
    }
    return null;
}

fn dnsCacheInsert(name: []const u8, ip: abi.net.Ipv4, ttl: u32) void {
    if (name.len > abi.net.dns.max_name_len or ttl == 0) return;

    const now = nowNanos();
    const expires = now +| @as(u128, ttl) * 1_000_000_000;

    dns_cache_lock.lock();
    defer dns_cache_lock.unlock();

    var target: ?*?DnsCacheEntry = null;
    for (&dns_cache) |*maybe_entry| {
        if (maybe_entry.*) |entry| {
            const len = @as(usize, entry.name_len);
            if (len == name.len and std.mem.eql(u8, entry.name[0..len], name)) {
                target = maybe_entry;
                break;
            }
        } else if (target == null) {
            target = maybe_entry;
        }
    }

    var entry: DnsCacheEntry = .{
        .name = @splat(0),
        .name_len = @intCast(name.len),
        .ip = ip,
        .expires_ns = expires,
    };
    @memcpy(entry.name[0..name.len], name);

    if (target) |slot| {
        slot.* = entry;
    } else {
        dns_cache[0] = entry;
    }
}

fn dnsSetPending(id: u16) bool {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();
    // Reuse free slot, or stale slot with same id.
    var free: ?*DnsPending = null;
    for (&dns_pending) |*slot| {
        if (slot.active and slot.id == id) {
            slot.replied = false;
            slot.reply_len = 0;
            return true;
        }
        if (!slot.active and free == null) free = slot;
    }
    const slot = free orelse return false;
    slot.* = .{ .active = true, .id = id, .replied = false, .reply_len = 0, .reply = undefined };
    return true;
}

fn dnsClearPending(id: u16) void {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();
    for (&dns_pending) |*slot| {
        if (slot.active and slot.id == id) {
            slot.active = false;
            slot.replied = false;
        }
    }
}

fn dnsTakeReply(id: u16, out: []u8) ?usize {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();
    for (&dns_pending) |*slot| {
        if (!slot.active or slot.id != id or !slot.replied) continue;
        const len = slot.reply_len;
        if (len > out.len) {
            slot.replied = false;
            return null;
        }
        @memcpy(out[0..len], slot.reply[0..len]);
        slot.replied = false;
        return len;
    }
    return null;
}

fn processDnsPacket(
    src_ip: abi.net.Ipv4,
    src_port: u16,
    payload: []const u8,
) void {
    if (src_port != 53) return;
    if (!ipEqual(src_ip, dns_server)) return;
    if (payload.len < abi.net.dns.header_len or
        payload.len > abi.net.dns.max_message_len) return;

    const id = (@as(u16, payload[0]) << 8) | payload[1];

    dns_pending_lock.lock();
    var matched = false;
    for (&dns_pending) |*slot| {
        if (!slot.active or slot.id != id) continue;
        @memcpy(slot.reply[0..payload.len], payload);
        slot.reply_len = payload.len;
        slot.replied = true;
        matched = true;
        break;
    }
    dns_pending_lock.unlock();
    if (matched) dnsWake();
}

fn resolveHost(raw_name: []const u8) abi.sys.Error!abi.net.Ipv4 {
    if (raw_name.len == 0 or raw_name.len > abi.net.dns.max_name_len) {
        return error.InvalidArgument;
    }

    var name_buf: [abi.net.dns.max_name_len]u8 = undefined;
    var name_len = raw_name.len;
    if (name_len > 1 and raw_name[name_len - 1] == '.') name_len -= 1;
    if (name_len == 0) return error.InvalidArgument;
    for (0..name_len) |i| {
        const c = raw_name[i];
        if (c <= 0x20 or c >= 0x7F) return error.InvalidArgument;
        name_buf[i] = std.ascii.toLower(c);
    }
    const name = name_buf[0..name_len];

    if (!ready) return error.NotFound;

    if (dnsCacheLookup(name)) |ip| {
        if (ip.isAny()) {
            log.info("DNS negative cache hit {s}", .{name});
            return error.NotFound;
        }
        log.info("DNS cache hit {s} -> {f}", .{ name, ip });
        return ip;
    }

    if (dns_server.isAny()) {
        log.warn("DNS: no resolver configured", .{});
        return error.NotFound;
    }

    const dst_mac = resolveMac(dns_server) orelse {
        log.warn("DNS: could not resolve MAC for {f}", .{dns_server});
        return error.NotFound;
    };

    var id: u16 = 0;
    var id_ok = false;
    {
        dns_pending_lock.lock();
        defer dns_pending_lock.unlock();
        var tries: usize = 0;
        find_id: while (tries < 65535) : (tries += 1) {
            dns_next_id +%= 1;
            if (dns_next_id == 0) dns_next_id = 1;
            for (&dns_pending) |slot| {
                if (slot.active and slot.id == dns_next_id) continue :find_id;
            }
            id = dns_next_id;
            id_ok = true;
            break;
        }
    }
    if (!id_ok) return error.Retry;

    var query: [abi.net.dns.max_message_len]u8 = undefined;
    const query_len = abi.net.dns.writeQuery(&query, id, name) catch |err| {
        log.warn("DNS: invalid name '{s}': {}", .{ name, err });
        return error.InvalidArgument;
    };

    var reply_buf: [abi.net.dns.max_message_len]u8 = undefined;
    if (!dnsSetPending(id)) {
        log.warn("DNS: no pending slot for {s}", .{name});
        return error.Retry;
    }
    defer dnsClearPending(id);

    for (0..3) |attempt| {
        sendUdp(dst_mac, dns_server, dns_client_port, 53, query[0..query_len]);
        log.info("DNS query {s} id=0x{x} -> {f}", .{ name, id, dns_server });

        var reply_len: ?usize = null;
        const deadline = nowNanos() + 1000 * std.time.ns_per_ms;
        while (nowNanos() < deadline) {
            if (dnsTakeReply(id, reply_buf[0..])) |len| {
                reply_len = len;
                break;
            }
            const seq = dns_wake_seq.load(.acquire);
            if (dnsTakeReply(id, reply_buf[0..])) |len| {
                reply_len = len;
                break;
            }
            const rem = if (deadline > nowNanos()) deadline - nowNanos() else 0;
            dnsWait(seq, @max(rem, 1));
        }

        if (reply_len) |len| {
            const resp = abi.net.dns.parseResponse(reply_buf[0..len]) catch |err| {
                log.warn("DNS: invalid response for {s}: {}", .{ name, err });
                continue;
            };
            if (resp.id != id) continue;
            if (resp.rcode != .no_error) {
                log.info("DNS: {s} failed with rcode={}", .{
                    name,
                    @intFromEnum(resp.rcode),
                });
                dnsCacheInsert(name, abi.net.Ipv4.any, 30);
                return error.NotFound;
            }
            const answer = resp.answer orelse {
                log.info("DNS: no A record for {s}", .{name});
                dnsCacheInsert(name, abi.net.Ipv4.any, 30);
                return error.NotFound;
            };
            log.info("DNS answer {s} -> {f} ttl={}", .{
                name,
                answer.addr,
                answer.ttl,
            });
            dnsCacheInsert(name, answer.addr, answer.ttl);
            dns_resolve_ok_count += 1;
            return answer.addr;
        }
        dns_timeout_count += 1;
        log.warn("DNS query {s} timed out (attempt {}, total_timeouts={})", .{
            name,
            attempt + 1,
            dns_timeout_count,
        });
    }
    return error.NotFound;
}

//

fn sameSubnet(a: abi.net.Ipv4, b: abi.net.Ipv4) bool {
    for (a.bytes, b.bytes, subnet_mask.bytes) |ab, bb, m| {
        if ((ab & m) != (bb & m)) return false;
    }
    return true;
}

fn routeMac(dst_ip: abi.net.Ipv4) ?abi.net.Mac {
    if (local_ip.isAny()) return null;
    const next_hop = if (sameSubnet(local_ip, dst_ip) or gateway.isAny())
        dst_ip
    else
        gateway;
    return resolveMac(next_hop);
}

fn resolveHostIp(host: []const u8) abi.sys.Error!abi.net.Ipv4 {
    if (abi.net.Ipv4.parse(host)) |ip| return ip else |_| {}
    return resolveHost(host);
}

const max_tcp_sockets = 8;
const tcp_rx_buf_len = 4096;
const TcpState = abi.net_tcp.State;

/// All TCP sockets, listeners and their fields are protected by `tcp_lock`.
///
/// Locking rules:
/// - `tcp_lock` is the only lock protecting TCP state; never acquire it while
///   holding another netd lock.
/// - Do not call routeMac/sendIpv4 or sleep while holding `tcp_lock`. Capture
///   or build outgoing packets under the lock and send them after unlocking.
/// - Functions suffixed `Locked` require `tcp_lock` to be held.
var tcp_lock: abi.thread.Mutex = .{};

const TcpOutgoing = struct {
    remote_ip: abi.net.Ipv4,
    local_port: u16,
    remote_port: u16,
    seq: u32,
    ack: u32,
    flags: abi.net.tcp.Flags = .{},
    window: u16 = 0,
};

const TcpOooSlot = struct {
    valid: bool = false,
    seq: u32 = 0,
    len: u16 = 0,
    fin: bool = false,
    data: [abi.net_tcp.default_mss]u8 = @splat(0),
};

const PendingSeg = struct {
    valid: bool = false,
    seq: u32 = 0,
    len: usize = 0,
    flags: abi.net.tcp.Flags = .{},
    payload: [abi.net_tcp.default_mss]u8 = @splat(0),
    last_ns: u128 = 0,
    retries: u8 = 0,
};

const TcpSocket = struct {
    in_use: bool = false,
    state: TcpState = .closed,
    local_port: u16 = 0,
    remote_ip: abi.net.Ipv4 = abi.net.Ipv4.any,
    remote_port: u16 = 0,
    snd_una: u32 = 0,
    snd_nxt: u32 = 0,
    rcv_nxt: u32 = 0,
    recv_buf: [tcp_rx_buf_len]u8 = @splat(0),
    recv_head: usize = 0,
    recv_count: usize = 0,
    recv_eof: bool = false,
    recv_rst: bool = false,
    state_since_ns: u128 = 0,
    last_syn_ack_ns: u128 = 0,
    syn_ack_retries: u8 = 0,
    wake_seq: std.atomic.Value(u32) = .init(0),

    // In-flight segments for retransmission (bounded sliding window).
    pending: [2]PendingSeg = @splat(.{}),
    rto: abi.net_tcp.Rto = .{},
    cc: abi.net_tcp.Congestion = .{},
    time_wait_since_ns: u128 = 0,
    peer_mss: u16 = @intCast(abi.net_tcp.default_mss),
    snd_wnd: u16 = 0,

    // Bounded out-of-order buffer (small fixed slots).
    ooo_slots: [4]TcpOooSlot = @splat(.{}),

    fn resetFields(self: *TcpSocket) void {
        self.in_use = false;
        self.state = .closed;
        self.local_port = 0;
        self.remote_ip = abi.net.Ipv4.any;
        self.remote_port = 0;
        self.snd_una = 0;
        self.snd_nxt = 0;
        self.rcv_nxt = 0;
        self.recv_head = 0;
        self.recv_count = 0;
        self.recv_eof = false;
        self.recv_rst = false;
        self.state_since_ns = 0;
        self.last_syn_ack_ns = 0;
        self.syn_ack_retries = 0;
        self.pending = @splat(.{});
        self.rto = .{};
        self.cc = .{};
        self.time_wait_since_ns = 0;
        self.peer_mss = @intCast(abi.net_tcp.default_mss);
        self.snd_wnd = 0;
        self.ooo_slots = @splat(.{});
        _ = self.wake_seq.fetchAdd(1, .release);
    }

    fn recvPush(self: *TcpSocket, data: []const u8) void {
        if (self.recv_count + data.len > self.recv_buf.len) return;
        for (data) |b| {
            const idx = (self.recv_head + self.recv_count) % self.recv_buf.len;
            self.recv_buf[idx] = b;
            self.recv_count += 1;
        }
    }

    fn recvPop(self: *TcpSocket, out: []u8) usize {
        const n = @min(out.len, self.recv_count);
        for (out[0..n], 0..) |*dst, i| {
            dst.* = self.recv_buf[(self.recv_head + i) % self.recv_buf.len];
        }
        self.recv_head = (self.recv_head + n) % self.recv_buf.len;
        self.recv_count -= n;
        return n;
    }
};

var tcp_sockets: [max_tcp_sockets]TcpSocket = @splat(.{});
var next_ephemeral_port: u16 = 49152;

fn tcpWindowLocked(sock: *const TcpSocket) u16 {
    return @intCast(@min(sock.recv_buf.len - sock.recv_count, @as(usize, 65535)));
}

fn tcpAllocSocketLocked(remote_ip: abi.net.Ipv4, remote_port: u16, iss: u32) ?*TcpSocket {
    var attempts: usize = 0;
    while (attempts < 16384) : (attempts += 1) {
        const port = next_ephemeral_port;
        next_ephemeral_port +%= 1;
        if (next_ephemeral_port < 49152) next_ephemeral_port = 49152;

        var used = false;
        for (&tcp_sockets) |*s| {
            if (s.in_use and s.local_port == port) {
                used = true;
                break;
            }
        }
        if (used) continue;

        for (&tcp_sockets) |*s| {
            if (!s.in_use) {
                s.resetFields();
                s.in_use = true;
                s.local_port = port;
                s.remote_ip = remote_ip;
                s.remote_port = remote_port;
                s.snd_nxt = iss;
                s.snd_una = iss;
                return s;
            }
        }
        return null;
    }
    return null;
}

fn tcpAllocSocket(remote_ip: abi.net.Ipv4, remote_port: u16) ?*TcpSocket {
    const iss: u32 = @truncate(nowNanos());
    tcp_lock.lock();
    defer tcp_lock.unlock();
    return tcpAllocSocketLocked(remote_ip, remote_port, iss);
}

fn tcpLookupLocked(local_port: u16, remote_ip: abi.net.Ipv4, remote_port: u16) ?*TcpSocket {
    for (&tcp_sockets) |*s| {
        if (s.in_use and s.local_port == local_port and s.remote_port == remote_port and ipEqual(s.remote_ip, remote_ip)) {
            return s;
        }
    }
    return null;
}

fn tcpRelease(sock: *TcpSocket) void {
    tcp_lock.lock();
    defer tcp_lock.unlock();
    if (sock.in_use) sock.resetFields();
}

const max_tcp_listeners = 4;
const tcp_accept_backlog = 8;
const tcp_accept_waiters_max = 8;

const AcceptWaiter = struct {
    in_use: bool = false,
    deadline_ns: u128 = 0, // 0 = no deadline
    reply: abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) = .{},
};

const TcpListener = struct {
    in_use: bool = false,
    port: u16 = 0,
    closed: bool = false,
    accept_queue: [tcp_accept_backlog]?*TcpSocket = @splat(null),
    accept_head: usize = 0,
    accept_count: usize = 0,
    accept_waiters: [tcp_accept_waiters_max]AcceptWaiter = @splat(.{}),
    wake_seq: std.atomic.Value(u32) = .init(0),

    fn resetLocked(self: *TcpListener) void {
        self.in_use = false;
        self.port = 0;
        self.closed = false;
        self.accept_queue = @splat(null);
        self.accept_head = 0;
        self.accept_count = 0;
        self.accept_waiters = @splat(.{});
        _ = self.wake_seq.fetchAdd(1, .release);
    }

    fn pushLocked(self: *TcpListener, sock: *TcpSocket) bool {
        if (self.closed or !self.in_use or self.accept_count >= self.accept_queue.len) return false;
        const idx = (self.accept_head + self.accept_count) % self.accept_queue.len;
        self.accept_queue[idx] = sock;
        self.accept_count += 1;
        return true;
    }

    fn popLocked(self: *TcpListener) ?*TcpSocket {
        if (self.accept_count == 0) return null;
        const sock = self.accept_queue[self.accept_head];
        self.accept_queue[self.accept_head] = null;
        self.accept_head = (self.accept_head + 1) % self.accept_queue.len;
        self.accept_count -= 1;
        return sock;
    }

    fn pushAcceptWaiterLocked(
        self: *TcpListener,
        reply: abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response),
        deadline_ns: u128,
    ) bool {
        for (&self.accept_waiters) |*w| {
            if (!w.in_use) {
                w.* = .{ .in_use = true, .deadline_ns = deadline_ns, .reply = reply };
                return true;
            }
        }
        return false;
    }

    fn popAcceptWaiterLocked(self: *TcpListener) ?abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) {
        for (&self.accept_waiters) |*w| {
            if (w.in_use) {
                w.in_use = false;
                const reply = w.reply;
                w.reply = .{};
                return reply;
            }
        }
        return null;
    }
};

var tcp_listeners: [max_tcp_listeners]TcpListener = @splat(.{});

fn tcpListenerLookupLocked(port: u16) ?*TcpListener {
    for (&tcp_listeners) |*l| {
        if (l.in_use and l.port == port) return l;
    }
    return null;
}

fn tcpListenAlloc(port: u16) ?*TcpListener {
    tcp_lock.lock();
    defer tcp_lock.unlock();
    for (&tcp_listeners) |*l| {
        if (l.in_use and l.port == port) return null;
    }
    for (&tcp_sockets) |*s| {
        if (s.in_use and s.local_port == port) return null;
    }
    for (&tcp_listeners) |*l| {
        if (!l.in_use) {
            l.resetLocked();
            l.in_use = true;
            l.port = port;
            return l;
        }
    }
    return null;
}

fn tcpWakeSock(sock: *TcpSocket) void {
    _ = sock.wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&sock.wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn tcpWakeSockTick(sock: *TcpSocket) void {
    // Wake without changing seq: lets deadline loops re-check timeouts.
    abi.sys.futexWake(&sock.wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn tcpWaitSock(sock: *TcpSocket, expected: u32, timeout_ns: u128) void {
    abi.sys.futexWaitTimeout(&sock.wake_seq.raw, expected, .{ .size = .bits32 }, timeout_ns) catch {};
}

fn tcpWakeListener(listener: *TcpListener) void {
    _ = listener.wake_seq.fetchAdd(1, .release);
    abi.sys.futexWake(&listener.wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn tcpWakeListenerTick(listener: *TcpListener) void {
    abi.sys.futexWake(&listener.wake_seq.raw, std.math.maxInt(usize), .{ .size = .bits32 }) catch {};
}

fn tcpListenerRelease(listener: *TcpListener) void {
    var drained: [tcp_accept_backlog]TcpOutgoing = undefined;
    var drained_n: usize = 0;
    var waiters: [tcp_accept_waiters_max]abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) = undefined;
    var waiters_n: usize = 0;

    tcp_lock.lock();
    if (!listener.in_use) {
        tcp_lock.unlock();
        return;
    }
    const port = listener.port;
    listener.closed = true;
    listener.in_use = false;

    while (listener.popAcceptWaiterLocked()) |w| {
        if (waiters_n < waiters.len) {
            waiters[waiters_n] = w;
            waiters_n += 1;
        }
    }

    // Queued connections were accepted by the handshake but never handed to an
    // application thread. Abort them with RST once the lock is released.
    while (listener.popLocked()) |sock| {
        if (drained_n < drained.len) {
            drained[drained_n] = .{
                .remote_ip = sock.remote_ip,
                .local_port = sock.local_port,
                .remote_port = sock.remote_port,
                .seq = sock.snd_nxt,
                .ack = sock.rcv_nxt,
                .flags = .{ .rst = true, .ack = true },
                .window = 0,
            };
            drained_n += 1;
        }
        sock.resetFields();
    }

    // Half-open passive sockets are not owned by any socket thread.
    for (&tcp_sockets) |*s| {
        if (s.in_use and s.local_port == port and s.state == .syn_received) {
            s.resetFields();
        }
    }

    listener.resetLocked();
    tcp_lock.unlock();

    for (waiters[0..waiters_n]) |*w| {
        fulfillAcceptWithError(w, .bad_handle);
    }
    for (drained[0..drained_n]) |reply| sendTcpOutgoing(reply);
}

fn tcpReapStaleSynReceivedLocked(now: u128) usize {
    var reaped: usize = 0;
    for (&tcp_sockets) |*s| {
        if (s.in_use and s.state == .syn_received and
            abi.net_tcp.isStale(now, s.state_since_ns, abi.net_tcp.syn_received_timeout_ns))
        {
            s.resetFields();
            reaped += 1;
        }
    }
    return reaped;
}

fn tcpAllocPassiveSocketLocked(
    listener_port: u16,
    remote_ip: abi.net.Ipv4,
    remote_port: u16,
    syn_seq: u32,
    now: u128,
) ?*TcpSocket {
    _ = tcpReapStaleSynReceivedLocked(now);

    for (&tcp_sockets) |*s| {
        if (!s.in_use) {
            s.resetFields();
            s.in_use = true;
            s.state = .syn_received;
            s.local_port = listener_port;
            s.remote_ip = remote_ip;
            s.remote_port = remote_port;
            const iss: u32 = @truncate(now);
            s.snd_una = iss;
            s.snd_nxt = iss +% 1;
            s.rcv_nxt = syn_seq +% 1;
            s.state_since_ns = now;
            s.last_syn_ack_ns = now;
            s.syn_ack_retries = 0;
            return s;
        }
    }
    return null;
}

fn sendTcpPacketMac(
    dst_mac: abi.net.Mac,
    remote_ip: abi.net.Ipv4,
    local_port: u16,
    remote_port: u16,
    seq: u32,
    ack: u32,
    flags: abi.net.tcp.Flags,
    window: u16,
    options: []const u8,
    payload: []const u8,
) void {
    var buf: [abi.net.max_frame]u8 = undefined;
    const opts_padded = (options.len + 3) & ~@as(usize, 3);
    const total = abi.net.tcp.min_header_len + opts_padded + payload.len;
    if (total > buf.len) return;
    _ = abi.net.tcp.writeWithOptions(buf[0..total], .{
        .src_port = local_port,
        .dst_port = remote_port,
        .seq = seq,
        .ack = ack,
        .flags = flags,
        .window = window,
    }, options, payload);
    abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, remote_ip);
    sendIpv4(dst_mac, remote_ip, .tcp, buf[0..total]);
}

fn sendTcpPacket(
    remote_ip: abi.net.Ipv4,
    local_port: u16,
    remote_port: u16,
    seq: u32,
    ack: u32,
    flags: abi.net.tcp.Flags,
    window: u16,
    options: []const u8,
    payload: []const u8,
) void {
    const dst_mac = routeMac(remote_ip) orelse return;
    sendTcpPacketMac(dst_mac, remote_ip, local_port, remote_port, seq, ack, flags, window, options, payload);
}

fn sendTcpOutgoing(reply: TcpOutgoing) void {
    var mss_buf: [4]u8 = undefined;
    const opts: []const u8 = if (reply.flags.syn and !reply.flags.ack)
        abi.net_tcp.writeMssOption(&mss_buf, @intCast(abi.net_tcp.default_mss))
    else
        &.{};
    sendTcpPacket(
        reply.remote_ip,
        reply.local_port,
        reply.remote_port,
        reply.seq,
        reply.ack,
        reply.flags,
        reply.window,
        opts,
        &.{},
    );
}

fn tcpAckReplyLocked(sock: *const TcpSocket) TcpOutgoing {
    return .{
        .remote_ip = sock.remote_ip,
        .local_port = sock.local_port,
        .remote_port = sock.remote_port,
        .seq = sock.snd_nxt,
        .ack = sock.rcv_nxt,
        .flags = .{ .ack = true },
        .window = tcpWindowLocked(sock),
    };
}

fn tcpSynAckReplyLocked(sock: *const TcpSocket) TcpOutgoing {
    return .{
        .remote_ip = sock.remote_ip,
        .local_port = sock.local_port,
        .remote_port = sock.remote_port,
        .seq = sock.snd_una,
        .ack = sock.rcv_nxt,
        .flags = .{ .syn = true, .ack = true },
        .window = tcpWindowLocked(sock),
    };
}

fn sendTcpReset(
    remote_ip: abi.net.Ipv4,
    remote_port: u16,
    local_port: u16,
    seq: u32,
    ack: u32,
    ack_flag: bool,
) void {
    sendTcpPacket(
        remote_ip,
        local_port,
        remote_port,
        seq,
        ack,
        .{ .rst = true, .ack = ack_flag },
        0,
        &.{},
        &.{},
    );
}

fn processTcp(src_ip: abi.net.Ipv4, dst_ip: abi.net.Ipv4, payload: []const u8) void {
    if (!ipEqual(dst_ip, local_ip)) return;
    const seg = abi.net.tcp.parseWithOptions(payload) catch return;
    if (!abi.net.tcp.verifyChecksum(payload, src_ip, dst_ip)) return;

    const flags = seg.header.flags;
    const now: u128 = if (abi.net_tcp.isValidSyn(flags)) nowNanos() else 0;

    var reply: ?TcpOutgoing = null;
    var pending_accept_waiter: ?abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) = null;
    var pending_accept_sock: ?*TcpSocket = null;
    tcp_lock.lock();

    if (tcpLookupLocked(seg.header.dst_port, src_ip, seg.header.src_port)) |sock| {
        switch (sock.state) {
            .syn_sent => {
                if (flags.rst) {
                    if (!flags.ack or abi.net_tcp.ackAcceptable(sock.snd_una, sock.snd_nxt, seg.header.ack)) {
                        sock.recv_rst = true;
                        sock.state = .closed;
                        sock.pending[0].valid = false;
                    }
                } else if (flags.ack and !abi.net_tcp.ackAcceptable(sock.snd_una, sock.snd_nxt, seg.header.ack)) {
                    reply = .{
                        .remote_ip = src_ip,
                        .local_port = seg.header.dst_port,
                        .remote_port = seg.header.src_port,
                        .seq = seg.header.ack,
                        .ack = 0,
                        .flags = .{ .rst = true },
                        .window = 0,
                    };
                } else if (flags.syn and flags.ack) {
                    sock.rcv_nxt = seg.header.seq +% 1;
                    sock.snd_una = seg.header.ack;
                    sock.snd_wnd = seg.header.window;
                    if (abi.net_tcp.parseMssOption(seg.options)) |mss| {
                        sock.peer_mss = @max(@as(u16, 536), @min(mss, @as(u16, abi.net_tcp.default_mss)));
                    }
                    if (sock.pending[0].valid and sock.pending[0].retries == 0 and sock.pending[0].last_ns != 0) {
                        sock.rto.sample(nowNanos() -% sock.pending[0].last_ns);
                    }
                    sock.pending[0].valid = false;
                    sock.state = .established;
                    reply = tcpAckReplyLocked(sock);
                } else if (flags.syn and !flags.ack) {
                    // Simultaneous open (rare). Treat as SYN-ACK-less SYN: record peer
                    // ISN and move to syn_received-like behavior by sending SYN-ACK.
                    // Minimal stack: accept by replying SYN-ACK and waiting for ACK.
                    sock.rcv_nxt = seg.header.seq +% 1;
                    if (abi.net_tcp.parseMssOption(seg.options)) |mss| {
                        sock.peer_mss = @max(@as(u16, 536), @min(mss, @as(u16, abi.net_tcp.default_mss)));
                    }
                    sock.state = .syn_received;
                    sock.state_since_ns = nowNanos();
                    sock.last_syn_ack_ns = sock.state_since_ns;
                    sock.syn_ack_retries = 0;
                    reply = tcpSynAckReplyLocked(sock);
                }
            },
            .syn_received => {
                const space = sock.recv_buf.len - sock.recv_count;
                const action = abi.net_tcp.onPassiveSegment(
                    flags,
                    seg.header.seq,
                    seg.header.ack,
                    sock.snd_nxt,
                    sock.rcv_nxt,
                    seg.payload.len,
                    space,
                );

                if (action.reset) {
                    // No application thread owns a SYN_RECEIVED socket.
                    sock.resetFields();
                } else if (action.send_syn_ack) {
                    sock.last_syn_ack_ns = now;
                    sock.syn_ack_retries = 0;
                    reply = tcpSynAckReplyLocked(sock);
                } else if (action.accept) {
                    const listener_opt = tcpListenerLookupLocked(sock.local_port);
                    var rejected = true;
                    var handoff_waiter: ?abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) = null;
                    if (listener_opt) |listener| {
                        handoff_waiter = listener.popAcceptWaiterLocked();
                        if (handoff_waiter != null) {
                            rejected = false;
                        } else if (listener.pushLocked(sock)) {
                            rejected = false;
                        }
                    }

                    if (rejected) {
                        // Listener closed or backlog full: reset the connection.
                        tcp_backlog_full_count += 1;
                        log.warn("tcp: passive handshake rejected (listener/backlog full) count={}", .{tcp_backlog_full_count});
                        reply = .{
                            .remote_ip = sock.remote_ip,
                            .local_port = sock.local_port,
                            .remote_port = sock.remote_port,
                            .seq = seg.header.ack,
                            .ack = 0,
                            .flags = .{ .rst = true },
                            .window = 0,
                        };
                        sock.resetFields();
                    } else {
                        sock.snd_una = seg.header.ack;
                        sock.state = action.next;
                        if (action.accept_data) {
                            sock.recvPush(seg.payload[0..action.data_len]);
                            sock.rcv_nxt +%= @intCast(action.data_len);
                        }
                        if (action.accept_fin) {
                            sock.rcv_nxt +%= 1;
                            sock.recv_eof = true;
                        }
                        if (action.send_ack) reply = tcpAckReplyLocked(sock);
                        if (handoff_waiter) |w| {
                            pending_accept_waiter = w;
                            pending_accept_sock = sock;
                            tcp_accept_count += 1;
                            if (tcp_accept_count == 5) logNetdStats();
                        } else {
                            tcp_accept_count += 1;
                            if (tcp_accept_count == 5) logNetdStats();
                        }
                    }
                }
            },
            .established, .fin_wait_1, .fin_wait_2, .close_wait, .last_ack => {
                const space = sock.recv_buf.len - sock.recv_count;
                const action = abi.net_tcp.onSynchronizedSegment(
                    sock.state,
                    flags,
                    seg.header.seq,
                    seg.header.ack,
                    sock.snd_una,
                    sock.snd_nxt,
                    sock.rcv_nxt,
                    seg.payload.len,
                    space,
                );

                if (action.reset) {
                    sock.recv_rst = true;
                    sock.state = .closed;
                    sock.pending[0].valid = false;
                } else {
                    if (action.accepted_ack) {
                        sock.snd_una = seg.header.ack;
                        sock.snd_wnd = seg.header.window;
                    }
                    for (&sock.pending) |*p| {
                        if (!p.valid) continue;
                        const end = p.seq +% @as(u32, @intCast(p.len)) +% @as(u32, @intFromBool(p.flags.syn or p.flags.fin));
                        if (end == sock.snd_una or !abi.net.tcp.seqBefore(sock.snd_una, end)) {
                            if (p.retries == 0 and p.last_ns != 0) {
                                sock.rto.sample(nowNanos() -% p.last_ns);
                            }
                            if (p.len > 0) sock.cc.onAck(sock.peer_mss);
                            p.valid = false;
                        }
                    }

                    // Bounded OOO buffer for future/overlapping in-window segments.
                    var ooo_trimmed_inorder = false;
                    var ooo_trimmed_len: usize = 0;
                    var ooo_trimmed_fin = false;
                    if (!action.accept_data and !action.accept_fin and !action.reset) {
                        if (abi.net_tcp.trimOoo(seg.header.seq, seg.payload.len, flags.fin, sock.rcv_nxt, tcpWindowLocked(sock))) |trim| {
                            if (trim.seq == sock.rcv_nxt) {
                                ooo_trimmed_inorder = true;
                                ooo_trimmed_len = trim.len;
                                ooo_trimmed_fin = trim.fin;
                                // apply in-order trimmed overlap now
                                const space_now = sock.recv_buf.len - sock.recv_count;
                                const take_now = @min(space_now, trim.len);
                                if (take_now > 0) {
                                    sock.recvPush(seg.payload[trim.off..][0..take_now]);
                                    sock.rcv_nxt +%= @intCast(take_now);
                                }
                                if (ooo_trimmed_fin and take_now == trim.len) {
                                    sock.rcv_nxt +%= 1;
                                    sock.recv_eof = true;
                                }
                            } else {
                                var exists = false;
                                var free: ?*TcpOooSlot = null;
                                for (&sock.ooo_slots) |*slot| {
                                    if (slot.valid) {
                                        if (slot.seq == trim.seq) {
                                            exists = true;
                                            break;
                                        }
                                    } else if (free == null) {
                                        free = slot;
                                    }
                                }
                                if (!exists) {
                                    if (free) |free_slot| {
                                        free_slot.* = .{};
                                        free_slot.valid = true;
                                        free_slot.seq = trim.seq;
                                        free_slot.len = @intCast(@min(trim.len, free_slot.data.len));
                                        free_slot.fin = trim.fin and free_slot.len == trim.len;
                                        @memcpy(free_slot.data[0..free_slot.len], seg.payload[trim.off..][0..free_slot.len]);
                                    }
                                }
                            }
                        }
                    }

                    if (action.accept_data) {
                        sock.recvPush(seg.payload[0..action.data_len]);
                        sock.rcv_nxt +%= @intCast(action.data_len);
                    }
                    if (action.accept_fin) {
                        sock.rcv_nxt +%= 1;
                        sock.recv_eof = true;
                    }

                    // Drain buffered OOO segments that are now in-order.
                    var progressed = true;
                    while (progressed) {
                        progressed = false;
                        for (&sock.ooo_slots) |*slot| {
                            if (!slot.valid or slot.seq != sock.rcv_nxt) continue;
                            const ooo_len: usize = slot.len;
                            const space2 = sock.recv_buf.len - sock.recv_count;
                            const take2 = @min(space2, ooo_len);
                            if (take2 > 0) {
                                sock.recvPush(slot.data[0..take2]);
                                sock.rcv_nxt +%= @intCast(take2);
                            }
                            const fin_ok = !slot.fin or take2 == ooo_len;
                            if (slot.fin and fin_ok) {
                                sock.rcv_nxt +%= 1;
                                sock.recv_eof = true;
                            }
                            if (take2 == ooo_len and fin_ok) {
                                slot.valid = false;
                                progressed = true;
                                break;
                            }
                        }
                    }

                    sock.state = action.next;
                    if (sock.state == .time_wait) {
                        sock.time_wait_since_ns = nowNanos();
                        sock.pending[0].valid = false;
                    }
                    if (action.send_ack or ooo_trimmed_inorder) reply = tcpAckReplyLocked(sock);
                }
            },
            .time_wait => {
                // Absorb; model keeps state in time_wait. Send ACK for in-window segments.
                const a = abi.net_tcp.onSynchronizedSegment(
                    .time_wait,
                    flags,
                    seg.header.seq,
                    seg.header.ack,
                    sock.snd_una,
                    sock.snd_nxt,
                    sock.rcv_nxt,
                    seg.payload.len,
                    sock.recv_buf.len - sock.recv_count,
                );
                if (a.reset) {
                    sock.state = .closed;
                    sock.pending[0].valid = false;
                } else if (a.send_ack) {
                    reply = tcpAckReplyLocked(sock);
                }
            },
            .closed, .listen => {},
        }
        tcp_lock.unlock();
        tcpWakeSock(sock);

        if (reply) |r| sendTcpOutgoing(r);
        if (pending_accept_waiter) |*w| {
            if (pending_accept_sock) |accepted_sock| {
                fulfillAcceptWithSocket(w, accepted_sock);
            }
        }
        return;
    }

    // No matching socket: start a passive open if a listener owns the port.
    if (abi.net_tcp.isValidSyn(flags)) {
        if (tcpListenerLookupLocked(seg.header.dst_port)) |listener| {
            if (tcpAllocPassiveSocketLocked(
                listener.port,
                src_ip,
                seg.header.src_port,
                seg.header.seq,
                now,
            )) |passive| {
                if (abi.net_tcp.parseMssOption(seg.options)) |mss| {
                    passive.peer_mss = @max(@as(u16, 536), @min(mss, @as(u16, abi.net_tcp.default_mss)));
                }
                reply = tcpSynAckReplyLocked(passive);
                tcp_lock.unlock();
                if (reply) |r| sendTcpOutgoing(r);
                return;
            } else {
                log.warn("tcp syn for listener port {} but no free socket", .{seg.header.dst_port});
            }
        } else {
            log.debug("tcp syn to closed port {} from {f}:{}", .{ seg.header.dst_port, src_ip, seg.header.src_port });
        }
    }

    if (!flags.rst) {
        const ack_val = seg.header.seq +% @as(u32, @intCast(seg.payload.len)) +%
            @intFromBool(flags.syn) +% @intFromBool(flags.fin);
        if (flags.ack) {
            reply = .{
                .remote_ip = src_ip,
                .local_port = seg.header.dst_port,
                .remote_port = seg.header.src_port,
                .seq = seg.header.ack,
                .ack = 0,
                .flags = .{ .rst = true },
                .window = 0,
            };
        } else {
            reply = .{
                .remote_ip = src_ip,
                .local_port = seg.header.dst_port,
                .remote_port = seg.header.src_port,
                .seq = 0,
                .ack = ack_val,
                .flags = .{ .rst = true, .ack = true },
                .window = 0,
            };
        }
    }
    tcp_lock.unlock();
    if (reply) |r| sendTcpOutgoing(r);
}

fn tcpConnectBlocking(sock: *TcpSocket) abi.sys.Error!void {
    const remote_ip = sock.remote_ip;
    const dst_mac = routeMac(remote_ip) orelse return error.NotFound;

    var local_port: u16 = undefined;
    var remote_port: u16 = undefined;
    var seq: u32 = undefined;
    var window: u16 = undefined;
    {
        tcp_lock.lock();
        defer tcp_lock.unlock();
        if (!sock.in_use) return error.NotConnected;
        sock.state = .syn_sent;
        sock.snd_una = sock.snd_nxt;
        local_port = sock.local_port;
        remote_port = sock.remote_port;
        seq = sock.snd_nxt;
        window = tcpWindowLocked(sock);
        sock.snd_nxt +%= 1;
    }

    {
        tcp_lock.lock();
        defer tcp_lock.unlock();
        sock.pending[0].valid = true;
        sock.pending[0].seq = seq;
        sock.pending[0].len = 0;
        sock.pending[0].flags = .{ .syn = true };
        sock.pending[0].last_ns = nowNanos();
        sock.pending[0].retries = 0;
    }

    var mss_buf: [4]u8 = undefined;
    const syn_opts = abi.net_tcp.writeMssOption(&mss_buf, @intCast(abi.net_tcp.default_mss));
    sendTcpPacketMac(dst_mac, remote_ip, local_port, remote_port, seq, 0, .{ .syn = true }, window, syn_opts, &.{});

    const deadline = nowNanos() + 3000 * std.time.ns_per_ms;
    while (true) {
        tcp_lock.lock();
        const st = sock.state;
        const rst = sock.recv_rst;
        const wake = sock.wake_seq.load(.acquire);
        tcp_lock.unlock();
        if (st == .established) return;
        if (rst or st == .closed) return error.ConnectionRefused;
        const now = nowNanos();
        if (now >= deadline) return error.TimedOut;
        tcpWaitSock(sock, wake, @max(deadline - now, 1));
    }
}

fn tcpSendBlocking(sock: *TcpSocket, data: []const u8) abi.sys.Error!u16 {
    if (data.len == 0) return 0;
    const remote_ip = sock.remote_ip;
    const dst_mac = routeMac(remote_ip) orelse return error.NotFound;

    const win_deadline = nowNanos() + 3000 * std.time.ns_per_ms;
    var chunk_len: usize = 0;
    while (true) {
        tcp_lock.lock();
        const peer_mss: u16 = sock.peer_mss;
        const snd_wnd: u16 = sock.snd_wnd;
        const snd_una = sock.snd_una;
        const snd_nxt = sock.snd_nxt;
        const cwnd: u32 = sock.cc.window();
        const bad = sock.recv_rst or sock.state == .closed;
        const wakew = sock.wake_seq.load(.acquire);
        tcp_lock.unlock();
        if (bad) return error.ConnectionReset;
        const eff_wnd: u16 = @intCast(@min(@as(u32, snd_wnd), @min(cwnd, @as(u32, std.math.maxInt(u16)))));
        const allowed = abi.net_tcp.sendAllowed(snd_una, snd_nxt, eff_wnd, peer_mss, data.len);
        if (allowed > 0) {
            chunk_len = allowed;
            break;
        }
        const noww = nowNanos();
        if (noww >= win_deadline) return error.TimedOut;
        tcpWaitSock(sock, wakew, @max(win_deadline - noww, 1));
    }

    // wait for a free pending slot (bounded multi-inflight queue)
    const ack_deadline0 = nowNanos() + 3000 * std.time.ns_per_ms;
    var slot_idx: usize = 0;
    while (true) {
        tcp_lock.lock();
        var found: ?usize = null;
        for (&sock.pending, 0..) |*p, idx| {
            if (!p.valid) {
                found = idx;
                break;
            }
        }
        const bad = sock.recv_rst or sock.state == .closed;
        const wake0 = sock.wake_seq.load(.acquire);
        tcp_lock.unlock();
        if (found) |idx| {
            slot_idx = idx;
            break;
        }
        if (bad) return error.ConnectionReset;
        const now0 = nowNanos();
        if (now0 >= ack_deadline0) return error.TimedOut;
        tcpWaitSock(sock, wake0, @max(ack_deadline0 - now0, 1));
    }

    var local_port: u16 = undefined;
    var remote_port: u16 = undefined;
    var seq: u32 = undefined;
    var ack: u32 = undefined;
    var window: u16 = undefined;
    {
        tcp_lock.lock();
        defer tcp_lock.unlock();
        if (!sock.in_use) return error.NotConnected;
        if (sock.pending[slot_idx].valid) return error.TimedOut;
        if (sock.state != .established and sock.state != .close_wait) return error.NotConnected;
        local_port = sock.local_port;
        remote_port = sock.remote_port;
        seq = sock.snd_nxt;
        ack = sock.rcv_nxt;
        window = tcpWindowLocked(sock);
        sock.snd_nxt +%= @intCast(chunk_len);
    }

    var buf: [abi.net.max_frame]u8 = undefined;
    const total = abi.net.tcp.min_header_len + chunk_len;
    _ = abi.net.tcp.write(buf[0..total], .{
        .src_port = local_port,
        .dst_port = remote_port,
        .seq = seq,
        .ack = ack,
        .flags = .{ .ack = true, .psh = true },
        .window = window,
    }, data[0..chunk_len]);
    abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, remote_ip);

    {
        tcp_lock.lock();
        defer tcp_lock.unlock();
        sock.pending[slot_idx].valid = true;
        sock.pending[slot_idx].seq = seq;
        sock.pending[slot_idx].len = chunk_len;
        sock.pending[slot_idx].flags = .{ .ack = true, .psh = true };
        @memcpy(sock.pending[slot_idx].payload[0..chunk_len], data[0..chunk_len]);
        sock.pending[slot_idx].last_ns = nowNanos();
        sock.pending[slot_idx].retries = 0;
    }

    sendIpv4(dst_mac, remote_ip, .tcp, buf[0..total]);

    // Pipelined: segment is queued for retransmit; return once transmitted.
    // Backpressure is applied by queue/window wait above.
    return @intCast(chunk_len);
}

fn tcpRecvBlocking(sock: *TcpSocket, max_len: usize) abi.sys.Error!abi.net.SocketProtocol.RecvResponse {
    var limit = max_len;
    if (limit > abi.net.SocketProtocol.max_chunk) limit = abi.net.SocketProtocol.max_chunk;

    const deadline = nowNanos() + 5000 * std.time.ns_per_ms;
    while (true) {
        tcp_lock.lock();
        if (!sock.in_use) {
            tcp_lock.unlock();
            return error.NotConnected;
        }
        if (sock.recv_count > 0) {
            var resp: abi.net.SocketProtocol.RecvResponse = .{};
            const n = sock.recvPop(resp.data[0..limit]);
            resp.len = @intCast(n);
            resp.eof = (sock.recv_count == 0 and (sock.recv_eof or sock.state == .close_wait or sock.state == .closed or sock.state == .time_wait));
            tcp_lock.unlock();
            return resp;
        }
        const eof = sock.recv_eof or sock.state == .close_wait or sock.state == .closed or sock.state == .time_wait;
        const rst = sock.recv_rst;
        const wake = sock.wake_seq.load(.acquire);
        tcp_lock.unlock();
        if (rst) return error.ConnectionReset;
        if (eof) return .{ .len = 0, .eof = true, .data = @splat(0) };
        const now = nowNanos();
        if (now >= deadline) return error.TimedOut;
        tcpWaitSock(sock, wake, @max(deadline - now, 1));
    }
}

fn tcpCloseBlocking(sock: *TcpSocket) void {
    const remote_ip = sock.remote_ip;
    const dst_mac = routeMac(remote_ip) orelse {
        tcp_lock.lock();
        if (sock.in_use) sock.state = .closed;
        tcp_lock.unlock();
        tcpWakeSock(sock);
        return;
    };

    var send_fin = false;
    var local_port: u16 = 0;
    var remote_port: u16 = 0;
    var seq: u32 = 0;
    var ack: u32 = 0;
    var window: u16 = 0;

    tcp_lock.lock();
    if (sock.in_use) {
        switch (sock.state) {
            .established, .close_wait => {
                send_fin = true;
                local_port = sock.local_port;
                remote_port = sock.remote_port;
                seq = sock.snd_nxt;
                ack = sock.rcv_nxt;
                window = tcpWindowLocked(sock);
                sock.snd_nxt +%= 1;
                sock.state = if (sock.state == .close_wait) .last_ack else .fin_wait_1;
            },
            .syn_sent => sock.state = .closed,
            else => {},
        }
    }
    tcp_lock.unlock();

    if (send_fin) {
        // drain in-flight data before FIN
        const drain_deadline = nowNanos() + 3000 * std.time.ns_per_ms;
        while (true) {
            tcp_lock.lock();
            var inflight = false;
            for (&sock.pending) |*p| {
                if (p.valid) {
                    inflight = true;
                    break;
                }
            }
            const bad = sock.recv_rst or sock.state == .closed;
            const wake0 = sock.wake_seq.load(.acquire);
            if (!inflight and !bad) {
                // use seq captured before drain (snd_nxt already incremented for FIN)
                ack = sock.rcv_nxt;
                window = tcpWindowLocked(sock);
                sock.pending[0].valid = true;
                sock.pending[0].seq = seq;
                sock.pending[0].len = 0;
                sock.pending[0].flags = .{ .fin = true, .ack = true };
                sock.pending[0].last_ns = nowNanos();
                sock.pending[0].retries = 0;
                tcp_lock.unlock();
                break;
            }
            tcp_lock.unlock();
            if (bad) return;
            const now0 = nowNanos();
            if (now0 >= drain_deadline) return;
            tcpWaitSock(sock, wake0, @max(drain_deadline - now0, 1));
        }
        sendTcpPacketMac(dst_mac, remote_ip, local_port, remote_port, seq, ack, .{ .fin = true, .ack = true }, window, &.{}, &.{});
    }

    const deadline = nowNanos() + 1000 * std.time.ns_per_ms;
    while (true) {
        tcp_lock.lock();
        const done = !sock.in_use or sock.state == .closed or sock.recv_rst or sock.state == .fin_wait_2 or sock.state == .time_wait;
        const wake = sock.wake_seq.load(.acquire);
        tcp_lock.unlock();
        if (done) break;
        const now = nowNanos();
        if (now >= deadline) break;
        tcpWaitSock(sock, wake, @max(deadline - now, 1));
    }
}

fn tcpTimerMain() void {
    const max_poll_ns: u128 = 250 * std.time.ns_per_ms;
    while (true) {
        const now0 = nowNanos();
        var next_ns: u128 = now0 + max_poll_ns;

        tcp_lock.lock();
        for (&tcp_sockets) |*s| {
            if (!s.in_use) continue;
            if (s.state == .syn_received) {
                const retransmit_at = s.last_syn_ack_ns +| abi.net_tcp.syn_ack_retransmit_interval_ns;
                const expire_at = s.state_since_ns +| abi.net_tcp.syn_received_timeout_ns;
                if (retransmit_at < next_ns) next_ns = retransmit_at;
                if (expire_at < next_ns) next_ns = expire_at;
            }
            if (s.state == .time_wait and s.time_wait_since_ns != 0) {
                const expire_at = s.time_wait_since_ns +| abi.net_tcp.time_wait_ns;
                if (expire_at < next_ns) next_ns = expire_at;
            }
            for (&s.pending) |*p| {
                if (p.valid and p.last_ns != 0) {
                    const interval = s.rto.current();
                    const retransmit_at = p.last_ns +| interval;
                    if (retransmit_at < next_ns) next_ns = retransmit_at;
                }
            }
        }
        for (&tcp_listeners) |*l| {
            if (!l.in_use) continue;
            for (&l.accept_waiters) |*w| {
                if (w.in_use and w.deadline_ns != 0 and w.deadline_ns < next_ns) next_ns = w.deadline_ns;
            }
        }
        tcp_lock.unlock();

        // DHCP lease renew/rebind/expire (state machine)
        if (leased and lease_secs != 0) {
            const action = dhcp_lease_sm.tick(now0, 30 * std.time.ns_per_s);
            switch (action) {
                .none => {},
                .renew, .rebind => {
                    if (action == .renew) dhcp_renew_count += 1 else dhcp_rebind_count += 1;
                    log.info("dhcp: lease action {s} (renew={} rebind={} expire={})", .{ @tagName(action), dhcp_renew_count, dhcp_rebind_count, dhcp_expire_count });
                    const ok = dhcpRenew(action == .rebind);
                    if (!ok) {
                        // On failure/NAK keep SM retry window; if lease already expired SM will restart_discover.
                        log.warn("dhcp: {s} failed (will retry/fallback)", .{@tagName(action)});
                        if (dhcp_lease_sm.state == .expired) {
                            leased = false;
                            ready = false;
                            _ = dhcpAcquire();
                        }
                    }
                },
                .restart_discover => {
                    dhcp_expire_count += 1;
                    log.warn("dhcp: lease expired, restarting discover (renew={} rebind={} expire={})", .{ dhcp_renew_count, dhcp_rebind_count, dhcp_expire_count });
                    leased = false;
                    ready = false;
                    if (!dhcpAcquire()) {
                        log.warn("dhcp: discover after expiry failed", .{});
                    }
                },
            }
        }

        if (next_ns > now0) sleepNanos(next_ns - now0);
        const now = nowNanos();
        var pending: [max_tcp_sockets]TcpOutgoing = undefined;
        var pending_n: usize = 0;
        var reaped: usize = 0;
        const PendingData = struct { out: TcpOutgoing, payload: [abi.net_tcp.default_mss]u8 = @splat(0), len: usize = 0 };
        var pending_data: [max_tcp_sockets]PendingData = undefined;
        var pending_data_n: usize = 0;

        var expired_accepts: [max_tcp_listeners * tcp_accept_waiters_max]abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response) = undefined;
        var expired_accepts_n: usize = 0;

        tcp_lock.lock();
        for (&tcp_sockets) |*s| {
            if (!s.in_use) continue;
            if (s.state == .syn_received) {
                if (abi.net_tcp.isStale(now, s.state_since_ns, abi.net_tcp.syn_received_timeout_ns)) {
                    s.resetFields();
                    reaped += 1;
                    continue;
                }
                if (abi.net_tcp.shouldRetransmitSynAck(
                    now,
                    s.last_syn_ack_ns,
                    s.syn_ack_retries,
                    abi.net_tcp.syn_ack_retransmit_interval_ns,
                    abi.net_tcp.syn_ack_max_retries,
                )) {
                    s.last_syn_ack_ns = now;
                    s.syn_ack_retries += 1;
                    pending[pending_n] = tcpSynAckReplyLocked(s);
                    pending_n += 1;
                }
                continue;
            }
            if (s.state == .time_wait) {
                if (abi.net_tcp.shouldExpireTimeWait(now, s.time_wait_since_ns)) {
                    s.resetFields();
                }
                continue;
            }

            for (&s.pending) |*p| {
                if (!p.valid) continue;
                switch (abi.net_tcp.retransmitAction(
                    now,
                    p.last_ns,
                    p.retries,
                    s.rto.current(),
                    abi.net_tcp.data_max_retries,
                )) {
                    .none => {},
                    .retransmit => {
                        p.last_ns = now;
                        p.retries += 1;
                        s.rto.backoff();
                        s.cc.onLoss(s.peer_mss);
                        pending_data[pending_data_n] = .{
                            .out = .{
                                .remote_ip = s.remote_ip,
                                .local_port = s.local_port,
                                .remote_port = s.remote_port,
                                .seq = p.seq,
                                .ack = s.rcv_nxt,
                                .flags = p.flags,
                                .window = tcpWindowLocked(s),
                            },
                            .len = p.len,
                        };
                        @memcpy(pending_data[pending_data_n].payload[0..p.len], p.payload[0..p.len]);
                        pending_data_n += 1;
                    },
                    .give_up => {
                        s.cc.onLoss(s.peer_mss);
                        p.valid = false;
                        s.recv_rst = true;
                        s.state = .closed;
                    },
                }
            }
        }
        for (&tcp_listeners) |*l| {
            if (!l.in_use) continue;
            for (&l.accept_waiters) |*w| {
                if (!w.in_use) continue;
                if (w.deadline_ns != 0 and now >= w.deadline_ns) {
                    if (expired_accepts_n < expired_accepts.len) {
                        expired_accepts[expired_accepts_n] = w.reply;
                        expired_accepts_n += 1;
                    }
                    w.* = .{};
                }
            }
        }
        tcp_lock.unlock();

        // Tick-wake blocked socket/listener threads so deadline-based waits
        // observe timeouts even when no state transition happens.
        for (&tcp_sockets) |*s| {
            if (s.in_use) tcpWakeSockTick(s);
        }
        for (&tcp_listeners) |*l| {
            if (l.in_use) tcpWakeListenerTick(l);
        }
        arpWake();
        dnsWake();
        dhcpWake();
        pingWake();

        for (expired_accepts[0..expired_accepts_n]) |*w| {
            fulfillAcceptWithError(w, .timed_out);
        }
        if (reaped > 0) log.info("tcp reaped {} stale syn_received socket(s)", .{reaped});
        for (pending[0..pending_n]) |reply| sendTcpOutgoing(reply);
        for (pending_data[0..pending_data_n]) |pd| {
            var mss_buf2: [4]u8 = undefined;
            const opts: []const u8 = if (pd.out.flags.syn and !pd.out.flags.ack)
                abi.net_tcp.writeMssOption(&mss_buf2, @intCast(abi.net_tcp.default_mss))
            else
                &.{};
            sendTcpPacket(
                pd.out.remote_ip,
                pd.out.local_port,
                pd.out.remote_port,
                pd.out.seq,
                pd.out.ack,
                pd.out.flags,
                pd.out.window,
                opts,
                pd.payload[0..pd.len],
            );
        }
    }
}

const SocketServer = struct {
    recv: caps.Receiver,
    sock: *TcpSocket,
    closed: bool = false,

    pub const routes = .{
        socketSend,
        socketRecv,
        socketClose,
    };
    pub const Request = abi.net.SocketProtocol.Request;
};

fn socketSend(
    daemon: *abi.lpc.Daemon(SocketServer),
    handler: abi.lpc.Handler(abi.net.SocketProtocol.SendRequest),
) !void {
    const n = tcpSendBlocking(daemon.ctx.sock, handler.req.slice()) catch |err| {
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };
    handler.reply.send(.{ .ok = n });
}

fn socketRecv(
    daemon: *abi.lpc.Daemon(SocketServer),
    handler: abi.lpc.Handler(abi.net.SocketProtocol.RecvRequest),
) !void {
    const max_len = @min(@as(usize, handler.req.max_len), @as(usize, abi.net.SocketProtocol.max_chunk));
    const resp = tcpRecvBlocking(daemon.ctx.sock, max_len) catch |err| {
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };
    handler.reply.send(.{ .ok = resp });
}

fn socketClose(
    daemon: *abi.lpc.Daemon(SocketServer),
    handler: abi.lpc.Handler(abi.net.SocketProtocol.CloseRequest),
) !void {
    tcpCloseBlocking(daemon.ctx.sock);
    tcpRelease(daemon.ctx.sock);
    daemon.ctx.closed = true;
    handler.reply.send(.{ .ok = {} });
}

fn socketThreadMain(sock: *TcpSocket, recv: caps.Receiver) void {
    var server: abi.lpc.Daemon(SocketServer) = .init(.{
        .recv = recv,
        .sock = sock,
    });
    var msg: ?abi.sys.Message = null;
    while (!server.ctx.closed) {
        server.runOnce(&msg) catch |err| switch (err) {
            error.ChannelClosed, error.BadHandle => break,
            else => log.warn("socket handler error: {}", .{err}),
        };
    }
    recv.close();
    if (!server.ctx.closed) {
        tcpCloseBlocking(sock);
        tcpRelease(sock);
    }
}

const ListenerServer = struct {
    recv: caps.Receiver,
    listener: *TcpListener,
    closed: bool = false,

    pub const routes = .{
        listenerAccept,
        listenerAcceptTimeout,
        listenerClose,
    };
    pub const Request = abi.net.ListenerProtocol.Request;
};

fn fulfillAcceptWithSocket(
    waiter: *abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response),
    sock: *TcpSocket,
) void {
    const rx, const tx = caps.channel() catch |err| {
        tcpCloseBlocking(sock);
        tcpRelease(sock);
        waiter.send(.{ .err = abi.sys.errorToEnum(err) }) catch {};
        return;
    };

    const thread = caps.Thread.create(caps.Process.self) catch |err| {
        rx.close();
        tx.close();
        tcpCloseBlocking(sock);
        tcpRelease(sock);
        waiter.send(.{ .err = abi.sys.errorToEnum(err) }) catch {};
        return;
    };

    abi.thread.spawnOptions(socketThreadMain, .{ sock, rx }, .{ .thread = thread, .stack_size = 1024 * 1024 }) catch |err| {
        rx.close();
        tx.close();
        tcpCloseBlocking(sock);
        tcpRelease(sock);
        waiter.send(.{ .err = abi.sys.errorToEnum(err) }) catch {};
        return;
    };

    log.info("tcp accepted {f}:{} -> local {}", .{ sock.remote_ip, sock.remote_port, sock.local_port });
    waiter.send(.{ .ok = tx }) catch {};
}

fn fulfillAcceptWithError(
    waiter: *abi.lpc.DetachedReply(abi.net.ListenerProtocol.Accept.Response),
    err: abi.sys.ErrorEnum,
) void {
    waiter.send(.{ .err = err }) catch {};
}

fn listenerAcceptCommon(
    listener: *TcpListener,
    reply: *abi.lpc.Reply(abi.net.ListenerProtocol.Accept.Response),
    timeout_ms: ?u32,
) !void {
    // Fast path: a connection is already queued.
    tcp_lock.lock();
    const pop_result = listener.popLocked();
    const closed_now = listener.closed or !listener.in_use;
    tcp_lock.unlock();

    if (pop_result) |sock| {
        var detached = reply.detach() catch {
            tcpCloseBlocking(sock);
            tcpRelease(sock);
            return;
        };
        fulfillAcceptWithSocket(&detached, sock);
        return;
    }
    if (closed_now) {
        reply.send(.{ .err = .bad_handle });
        return;
    }

    const deadline_ns: u128 = if (timeout_ms) |ms|
        nowNanos() + @as(u128, ms) * std.time.ns_per_ms
    else
        0;

    // No pending connection: park the reply until processTcp enqueues one,
    // the listener is closed, or the timeout expires.
    var detached = reply.detach() catch {
        reply.send(.{ .err = .internal });
        return;
    };

    tcp_lock.lock();
    if (listener.closed or !listener.in_use) {
        tcp_lock.unlock();
        fulfillAcceptWithError(&detached, .bad_handle);
        return;
    }
    if (listener.popLocked()) |sock| {
        tcp_lock.unlock();
        fulfillAcceptWithSocket(&detached, sock);
        return;
    }
    if (timeout_ms != null and timeout_ms.? == 0) {
        tcp_lock.unlock();
        fulfillAcceptWithError(&detached, .timed_out);
        return;
    }
    if (!listener.pushAcceptWaiterLocked(detached, deadline_ns)) {
        tcp_accept_waiter_full_count += 1;
        tcp_lock.unlock();
        log.warn("tcp: accept waiter queue full count={}", .{tcp_accept_waiter_full_count});
        fulfillAcceptWithError(&detached, .retry);
        return;
    }
    tcp_lock.unlock();
}

fn listenerAccept(
    daemon: *abi.lpc.Daemon(ListenerServer),
    handler: abi.lpc.Handler(abi.net.ListenerProtocol.Accept),
) !void {
    try listenerAcceptCommon(daemon.ctx.listener, handler.reply, null);
}

fn listenerAcceptTimeout(
    daemon: *abi.lpc.Daemon(ListenerServer),
    handler: abi.lpc.Handler(abi.net.ListenerProtocol.AcceptTimeout),
) !void {
    try listenerAcceptCommon(daemon.ctx.listener, handler.reply, handler.req.timeout_ms);
}

fn listenerClose(
    daemon: *abi.lpc.Daemon(ListenerServer),
    handler: abi.lpc.Handler(abi.net.ListenerProtocol.CloseRequest),
) !void {
    tcpListenerRelease(daemon.ctx.listener);
    daemon.ctx.closed = true;
    handler.reply.send(.{ .ok = {} });
}

fn listenerThreadMain(listener: *TcpListener, recv: caps.Receiver) void {
    var server: abi.lpc.Daemon(ListenerServer) = .init(.{
        .recv = recv,
        .listener = listener,
    });
    var msg: ?abi.sys.Message = null;
    while (!server.ctx.closed) {
        server.runOnce(&msg) catch |err| switch (err) {
            error.ChannelClosed, error.BadHandle => break,
            else => log.warn("listener handler error: {}", .{err}),
        };
    }
    recv.close();
    if (!server.ctx.closed) tcpListenerRelease(listener);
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

    const dst_ip = parsed.header.dst;
    if (!ipEqual(dst_ip, local_ip) and
        !dst_ip.isBroadcast() and
        !local_ip.isAny()) return;

    switch (parsed.header.protocol) {
        .icmp => processIcmp(parsed.header.src, parsed.payload),
        .udp => processUdp(parsed.header.src, dst_ip, parsed.payload),
        .tcp => processTcp(parsed.header.src, dst_ip, parsed.payload),
        else => {},
    }
}

fn processUdp(
    src_ip: abi.net.Ipv4,
    dst_ip: abi.net.Ipv4,
    payload: []const u8,
) void {
    const parsed = abi.net.udp.parse(payload) catch |err| {
        log.warn("invalid UDP packet: {}", .{err});
        return;
    };
    const datagram = payload[0..parsed.header.len];
    if (!abi.net.udp.verifyChecksum(datagram, src_ip, dst_ip)) {
        log.warn("dropping UDP packet with invalid checksum", .{});
        return;
    }
    udpDispatch(src_ip, parsed.header.src_port, parsed.header.dst_port, parsed.payload);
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
            var matched = false;
            ping_lock.lock();
            if (echo.id == ping_id) {
                for (&ping_slots) |*slot| {
                    if (slot.in_use and slot.seq == echo.seq) {
                        slot.replied = true;
                        matched = true;
                        break;
                    }
                }
            }
            ping_lock.unlock();
            if (matched) {
                ping_reply_count += 1;
                pingWake();
            }
            log.info("echo reply from {f} id={} seq={}", .{ src_ip, echo.id, echo.seq });
        },
        else => {},
    }
}

//

var arp_pending: abi.net.arp.PendingTable = .{};
var arp_req_lock: abi.thread.Mutex = .{};
var arp_timeout_count: u32 = 0;

fn resolveMac(ip: abi.net.Ipv4) ?abi.net.Mac {
    if (arpLookup(ip)) |m| return m;
    if (local_ip.isAny()) return null;

    for (0..5) |_| {
        const now = nowNanos();
        arp_req_lock.lock();
        const do_send = arp_pending.shouldSend(ip, now, 200 * std.time.ns_per_ms);
        arp_req_lock.unlock();
        if (do_send) sendArpRequest(ip);

        const deadline = nowNanos() + 500 * std.time.ns_per_ms;
        while (nowNanos() < deadline) {
            if (arpLookup(ip)) |m| {
                arp_req_lock.lock();
                arp_pending.clear(ip);
                arp_req_lock.unlock();
                return m;
            }
            const seq = arp_wake_seq.load(.acquire);
            if (arpLookup(ip)) |m| {
                arp_req_lock.lock();
                arp_pending.clear(ip);
                arp_req_lock.unlock();
                return m;
            }
            const rem = if (deadline > nowNanos()) deadline - nowNanos() else 0;
            arpWait(seq, @max(rem, 1));
        }
        if (arpLookup(ip)) |m| {
            arp_req_lock.lock();
            arp_pending.clear(ip);
            arp_req_lock.unlock();
            return m;
        }
    }
    arp_timeout_count += 1;
    arp_req_lock.lock();
    arp_pending.clear(ip);
    arp_req_lock.unlock();
    log.warn("ARP: resolve timeout for {f} (total_timeouts={})", .{ ip, arp_timeout_count });
    return null;
}

fn pingRegister(seq: u16) bool {
    ping_lock.lock();
    defer ping_lock.unlock();
    for (&ping_slots) |*slot| {
        if (!slot.in_use) {
            slot.* = .{ .in_use = true, .seq = seq, .replied = false };
            return true;
        }
    }
    return false;
}

fn pingTakeReply(seq: u16) bool {
    ping_lock.lock();
    defer ping_lock.unlock();
    for (&ping_slots) |*slot| {
        if (slot.in_use and slot.seq == seq) {
            if (slot.replied) {
                slot.in_use = false;
                return true;
            }
            return false;
        }
    }
    return false;
}

fn pingClear(seq: u16) void {
    ping_lock.lock();
    defer ping_lock.unlock();
    for (&ping_slots) |*slot| {
        if (slot.in_use and slot.seq == seq) slot.in_use = false;
    }
}

fn waitForPingReply(seq: u16) bool {
    const deadline = nowNanos() + 1000 * std.time.ns_per_ms;
    while (nowNanos() < deadline) {
        if (pingTakeReply(seq)) return true;
        const wake = ping_wake_seq.load(.acquire);
        if (pingTakeReply(seq)) return true;
        const now = nowNanos();
        const rem = if (deadline > now) deadline - now else 0;
        pingWait(wake, @max(rem, 1));
    }
    if (pingTakeReply(seq)) return true;
    log.warn("ping: timeout seq={} ", .{seq});
    pingClear(seq);
    return false;
}

//

const NetdServer = struct {
    recv: caps.Receiver,

    pub const routes = .{
        connectRequest,
        pingRequest,
        resolveRequest,
        infoRequest,
        listenRequest,
    };
    pub const Request = abi.net.NetdProtocol.Request;
};

fn connectRequest(
    _: *abi.lpc.Daemon(NetdServer),
    handler: abi.lpc.Handler(abi.net.NetdProtocol.Connect),
) !void {
    if (!ready) {
        handler.reply.send(.{ .err = .not_found });
        return;
    }

    const host = handler.req.hostSlice();
    const port = handler.req.port;
    if (port == 0 or host.len == 0) {
        handler.reply.send(.{ .err = .invalid_argument });
        return;
    }

    const ip = resolveHostIp(host) catch |err| {
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    const sock = tcpAllocSocket(ip, port) orelse {
        handler.reply.send(.{ .err = .out_of_memory });
        return;
    };

    tcpConnectBlocking(sock) catch |err| {
        tcpRelease(sock);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    const rx, const tx = caps.channel() catch |err| {
        tcpRelease(sock);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    const thread = caps.Thread.create(caps.Process.self) catch |err| {
        rx.close();
        tx.close();
        tcpRelease(sock);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    abi.thread.spawnOptions(socketThreadMain, .{ sock, rx }, .{ .thread = thread, .stack_size = 1024 * 1024 }) catch |err| {
        rx.close();
        tx.close();
        tcpRelease(sock);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    log.info("tcp connected {f}:{} -> local {}", .{ ip, port, sock.local_port });
    handler.reply.send(.{ .ok = tx });
}

fn listenRequest(
    _: *abi.lpc.Daemon(NetdServer),
    handler: abi.lpc.Handler(abi.net.NetdProtocol.Listen),
) !void {
    if (!ready) {
        handler.reply.send(.{ .err = .not_found });
        return;
    }
    const port = handler.req.port;
    if (port == 0) {
        handler.reply.send(.{ .err = .invalid_argument });
        return;
    }

    const listener = tcpListenAlloc(port) orelse {
        handler.reply.send(.{ .err = .invalid_argument });
        return;
    };

    const rx, const tx = caps.channel() catch |err| {
        tcpListenerRelease(listener);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    const thread = caps.Thread.create(caps.Process.self) catch |err| {
        rx.close();
        tx.close();
        tcpListenerRelease(listener);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    abi.thread.spawnOptions(listenerThreadMain, .{ listener, rx }, .{ .thread = thread, .stack_size = 1024 * 1024 }) catch |err| {
        rx.close();
        tx.close();
        tcpListenerRelease(listener);
        handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
        return;
    };

    log.info("tcp listening on port {}", .{port});
    handler.reply.send(.{ .ok = tx });
}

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

    // Pipelined: send all (bounded) then collect replies.
    var seqs: [ping_pending_max]u16 = @splat(0);
    var n: usize = 0;
    var i: u16 = 1;
    while (i <= req.count and n < seqs.len) : (i += 1) {
        if (!pingRegister(i)) break;
        sendEchoRequest(dst_mac, req.dst, i);
        seqs[n] = i;
        n += 1;
        sent += 1;
    }
    for (seqs[0..n]) |seq| {
        if (waitForPingReply(seq)) {
            received += 1;
            log.info("ping {f}: seq={} received", .{ req.dst, seq });
        } else {
            log.info("ping {f}: seq={} timed out", .{ req.dst, seq });
        }
    }

    handler.reply.send(.{ .ok = .{ .sent = sent, .received = received } });
}

fn resolveRequest(
    _: *abi.lpc.Daemon(NetdServer),
    handler: abi.lpc.Handler(abi.net.NetdProtocol.Resolve),
) !void {
    const result = abi.Result(abi.net.Ipv4, abi.sys.ErrorEnum).fromErrorUnion(
        resolveHost(handler.req.nameSlice()),
    );
    handler.reply.send(result);
}

fn infoRequest(
    _: *abi.lpc.Daemon(NetdServer),
    handler: abi.lpc.Handler(abi.net.NetdProtocol.Info),
) !void {
    handler.reply.send(.{ .ok = .{
        .mac = mac,
        .ip = local_ip,
        .subnet_mask = subnet_mask,
        .gateway = gateway,
        .dns = dns_server,
        .lease_secs = lease_secs,
        .leased = leased,
        .ready = ready,
    } });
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
        }
    } else |err| {
        log.warn("could not reach the NIC driver: {}", .{err});
    }

    if (ready) {
        if (!udpBind(abi.net.dhcp.client_port, processDhcpPacket)) {
            log.err("could not bind the DHCP client port", .{});
        }
        if (!udpBind(dns_client_port, processDnsPacket)) {
            log.err("could not bind the DNS client port", .{});
        }

        const rx_thread = try caps.Thread.create(caps.Process.self);
        try abi.thread.spawnOptions(rxThreadMain, .{}, .{ .thread = rx_thread });

        const tcp_timer_thread = try caps.Thread.create(caps.Process.self);
        try abi.thread.spawnOptions(tcpTimerMain, .{}, .{ .thread = tcp_timer_thread });

        if (!dhcpAcquire()) {
            log.warn("DHCP failed, using static configuration", .{});
            local_ip = fallback_ip;
            subnet_mask = fallback_mask;
            gateway = fallback_gateway;
            dns_server = fallback_dns;
            lease_secs = 0;
            leased = false;
        }

        log.info("netd ready: mac={f} ip={f} mask={f} gateway={f} dns={f}", .{
            mac,
            local_ip,
            subnet_mask,
            gateway,
            dns_server,
        });
        logNetdStats();
    } else {
        log.warn("netd: no NIC available", .{});
    }

    abi.lpc.daemon(NetdServer{
        .recv = .{ .cap = export_ep.handle },
    });
}
