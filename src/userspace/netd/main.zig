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

fn sendDhcp(req: abi.net.dhcp.Request) void {
    var buf: [abi.net.dhcp.min_message_len]u8 = undefined;
    const len = abi.net.dhcp.write(&buf, req) catch |err| {
        log.err("could not build DHCP message: {}", .{err});
        return;
    };
    sendUdpFrom(
        abi.net.Ipv4.any,
        abi.net.Mac.broadcast,
        abi.net.Ipv4.broadcast,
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
    {
        dhcp_lock.lock();
        defer dhcp_lock.unlock();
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
    }
    if (accepted) {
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
    var waited: u32 = 0;
    while (waited <= timeout_ms) : (waited += 10) {
        {
            dhcp_lock.lock();
            defer dhcp_lock.unlock();
            if (dhcp_reply.valid and dhcp_reply.xid == xid and
                (dhcp_reply.msg_type == want or dhcp_reply.msg_type == .nak))
            {
                const reply = dhcp_reply;
                dhcp_reply.valid = false;
                return reply;
            }
        }
        if (waited < timeout_ms) sleepNanos(10_000_000);
    }
    return null;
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
        lease_secs = ack.lease_time orelse 0;
        leased = true;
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

const DnsPending = struct {
    active: bool = false,
    id: u16 = 0,
    replied: bool = false,
    reply_len: usize = 0,
    reply: [abi.net.dns.max_message_len]u8 = undefined,
};

var dns_pending: DnsPending = .{};
var dns_pending_lock: abi.thread.Mutex = .{};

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

fn dnsSetPending(id: u16) void {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();

    dns_pending.active = true;
    dns_pending.id = id;
    dns_pending.replied = false;
    dns_pending.reply_len = 0;
}

fn dnsClearPending() void {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();

    dns_pending.active = false;
    dns_pending.replied = false;
}

fn dnsTakeReply(id: u16, out: []u8) ?usize {
    dns_pending_lock.lock();
    defer dns_pending_lock.unlock();

    if (!dns_pending.active or dns_pending.id != id or !dns_pending.replied) {
        return null;
    }
    const len = dns_pending.reply_len;
    if (len > out.len) {
        dns_pending.replied = false;
        return null;
    }
    @memcpy(out[0..len], dns_pending.reply[0..len]);
    dns_pending.replied = false;
    return len;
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
    defer dns_pending_lock.unlock();

    if (!dns_pending.active or dns_pending.id != id) return;
    @memcpy(dns_pending.reply[0..payload.len], payload);
    dns_pending.reply_len = payload.len;
    dns_pending.replied = true;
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

    var id: u16 = undefined;
    {
        dns_pending_lock.lock();
        defer dns_pending_lock.unlock();
        dns_next_id +%= 1;
        id = dns_next_id;
    }

    var query: [abi.net.dns.max_message_len]u8 = undefined;
    const query_len = abi.net.dns.writeQuery(&query, id, name) catch |err| {
        log.warn("DNS: invalid name '{s}': {}", .{ name, err });
        return error.InvalidArgument;
    };

    var reply_buf: [abi.net.dns.max_message_len]u8 = undefined;
    for (0..3) |attempt| {
        dnsSetPending(id);
        sendUdp(dst_mac, dns_server, dns_client_port, 53, query[0..query_len]);
        log.info("DNS query {s} id=0x{x} -> {f}", .{ name, id, dns_server });

        var reply_len: ?usize = null;
        var waited: u32 = 0;
        while (waited <= 1000) : (waited += 10) {
            if (dnsTakeReply(id, reply_buf[0..])) |len| {
                reply_len = len;
                break;
            }
            if (waited < 1000) sleepNanos(10_000_000);
        }

        if (reply_len) |len| {
            dnsClearPending();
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
                return error.NotFound;
            }
            const answer = resp.answer orelse {
                log.info("DNS: no A record for {s}", .{name});
                return error.NotFound;
            };
            log.info("DNS answer {s} -> {f} ttl={}", .{
                name,
                answer.addr,
                answer.ttl,
            });
            dnsCacheInsert(name, answer.addr, answer.ttl);
            return answer.addr;
        }
        log.warn("DNS query {s} timed out (attempt {})", .{
            name,
            attempt + 1,
        });
    }
    dnsClearPending();
    return error.NotFound;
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
        resolveRequest,
        infoRequest,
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
    } else {
        log.warn("netd: no NIC available", .{});
    }

    abi.lpc.daemon(NetdServer{
        .recv = .{ .cap = export_ep.handle },
    });
}
