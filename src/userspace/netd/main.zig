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

const TcpState = enum(u8) {
    closed,
    listen,
    syn_sent,
    syn_received,
    established,
    close_wait,
    fin_wait_1,
    fin_wait_2,
    last_ack,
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
    lock: abi.thread.Mutex = .{},

    fn reset(self: *TcpSocket) void {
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
var tcp_lock: abi.thread.Mutex = .{};
var next_ephemeral_port: u16 = 49152;

fn tcpAllocSocket(remote_ip: abi.net.Ipv4, remote_port: u16) ?*TcpSocket {
    tcp_lock.lock();
    defer tcp_lock.unlock();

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
                s.reset();
                s.in_use = true;
                s.local_port = port;
                s.remote_ip = remote_ip;
                s.remote_port = remote_port;
                // simple ISS from timestamp
                s.snd_nxt = @truncate(nowNanos());
                s.snd_una = s.snd_nxt;
                return s;
            }
        }
        return null;
    }
    return null;
}

fn tcpLookup(local_port: u16, remote_ip: abi.net.Ipv4, remote_port: u16) ?*TcpSocket {
    tcp_lock.lock();
    defer tcp_lock.unlock();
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
    if (sock.in_use) sock.reset();
}

const max_tcp_listeners = 4;
const tcp_accept_backlog = 4;

const TcpListener = struct {
    in_use: bool = false,
    port: u16 = 0,
    closed: bool = false,
    accept_queue: [tcp_accept_backlog]?*TcpSocket = @splat(null),
    accept_head: usize = 0,
    accept_count: usize = 0,
    lock: abi.thread.Mutex = .{},

    fn reset(self: *TcpListener) void {
        self.in_use = false;
        self.port = 0;
        self.closed = false;
        self.accept_queue = @splat(null);
        self.accept_head = 0;
        self.accept_count = 0;
    }

    fn push(self: *TcpListener, sock: *TcpSocket) bool {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.closed or self.accept_count >= self.accept_queue.len) return false;
        const idx = (self.accept_head + self.accept_count) % self.accept_queue.len;
        self.accept_queue[idx] = sock;
        self.accept_count += 1;
        return true;
    }

    fn pop(self: *TcpListener) ?*TcpSocket {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.accept_count == 0) return null;
        const sock = self.accept_queue[self.accept_head];
        self.accept_queue[self.accept_head] = null;
        self.accept_head = (self.accept_head + 1) % self.accept_queue.len;
        self.accept_count -= 1;
        return sock;
    }
};

var tcp_listeners: [max_tcp_listeners]TcpListener = @splat(.{});

fn tcpListenerLookup(port: u16) ?*TcpListener {
    tcp_lock.lock();
    defer tcp_lock.unlock();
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
            l.reset();
            l.in_use = true;
            l.port = port;
            return l;
        }
    }
    return null;
}

fn tcpListenerRelease(listener: *TcpListener) void {
    tcp_lock.lock();
    const port = listener.port;
    const was_in_use = listener.in_use;
    if (was_in_use) listener.in_use = false;
    tcp_lock.unlock();
    if (!was_in_use) return;

    listener.lock.lock();
    listener.closed = true;
    listener.lock.unlock();

    while (listener.pop()) |sock| {
        tcpCloseBlocking(sock);
        tcpRelease(sock);
    }

    for (&tcp_sockets) |*s| {
        s.lock.lock();
        const match = s.in_use and s.local_port == port and s.state == .syn_received;
        if (match) s.reset();
        s.lock.unlock();
    }

    listener.lock.lock();
    listener.reset();
    listener.lock.unlock();
}

fn tcpReapStaleSynReceived() void {
    const now = nowNanos();
    const timeout_ns: u128 = 10 * std.time.ns_per_s;
    for (&tcp_sockets) |*s| {
        s.lock.lock();
        if (s.in_use and s.state == .syn_received and s.state_since_ns != 0 and now -% s.state_since_ns > timeout_ns) {
            log.info("tcp reap stale syn_received {f}:{} -> local {}", .{ s.remote_ip, s.remote_port, s.local_port });
            s.reset();
        }
        s.lock.unlock();
    }
}

fn tcpAllocPassiveSocket(listener: *TcpListener, remote_ip: abi.net.Ipv4, remote_port: u16) ?*TcpSocket {
    tcpReapStaleSynReceived();
    tcp_lock.lock();
    defer tcp_lock.unlock();
    // do not create duplicate SYN_RCVD/established slot for same 4-tuple
    for (&tcp_sockets) |*s| {
        if (s.in_use and s.local_port == listener.port and s.remote_port == remote_port and ipEqual(s.remote_ip, remote_ip)) {
            return s;
        }
    }
    for (&tcp_sockets) |*s| {
        if (!s.in_use) {
            s.reset();
            s.in_use = true;
            s.state = .syn_received;
            s.local_port = listener.port;
            s.remote_ip = remote_ip;
            s.remote_port = remote_port;
            s.snd_nxt = @truncate(nowNanos());
            s.snd_una = s.snd_nxt;
            s.state_since_ns = nowNanos();
            return s;
        }
    }
    return null;
}

fn sendTcpSegment(sock: *TcpSocket, flags: abi.net.tcp.Flags, payload: []const u8) void {
    const dst_mac = routeMac(sock.remote_ip) orelse return;
    var buf: [abi.net.max_frame]u8 = undefined;
    const total = abi.net.tcp.min_header_len + payload.len;
    if (total > buf.len) return;

    const seq = sock.snd_nxt;
    const ack = sock.rcv_nxt;
    _ = abi.net.tcp.write(buf[0..total], .{
        .src_port = sock.local_port,
        .dst_port = sock.remote_port,
        .seq = seq,
        .ack = ack,
        .flags = flags,
        .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
    }, payload);
    abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
    sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
}

fn sendTcpReset(remote_ip: abi.net.Ipv4, remote_port: u16, local_port: u16, seq: u32, ack: u32, ack_flag: bool) void {
    const dst_mac = routeMac(remote_ip) orelse return;
    var buf: [abi.net.max_frame]u8 = undefined;
    const total = abi.net.tcp.min_header_len;
    _ = abi.net.tcp.write(buf[0..total], .{
        .src_port = local_port,
        .dst_port = remote_port,
        .seq = seq,
        .ack = ack,
        .flags = .{ .rst = true, .ack = ack_flag },
        .window = 0,
    }, &.{});
    abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, remote_ip);
    sendIpv4(dst_mac, remote_ip, .tcp, buf[0..total]);
}

fn processTcp(src_ip: abi.net.Ipv4, dst_ip: abi.net.Ipv4, payload: []const u8) void {
    if (!ipEqual(dst_ip, local_ip)) return;
    const seg = abi.net.tcp.parse(payload) catch return;
    if (!abi.net.tcp.verifyChecksum(payload, src_ip, dst_ip)) return;

    const sock = tcpLookup(seg.header.dst_port, src_ip, seg.header.src_port) orelse {
        if (seg.header.flags.syn and !seg.header.flags.ack and !seg.header.flags.rst) {
            if (tcpListenerLookup(seg.header.dst_port)) |listener| {
                if (tcpAllocPassiveSocket(listener, src_ip, seg.header.src_port)) |passive| {
                    passive.lock.lock();
                    passive.rcv_nxt = seg.header.seq +% 1;
                    passive.state = .syn_received;
                    passive.state_since_ns = nowNanos();
                    const syn_ack_seq = passive.snd_nxt;
                    const ack_n = passive.rcv_nxt;
                    const local_port = passive.local_port;
                    const remote_port = passive.remote_port;
                    passive.snd_nxt +%= 1; // SYN consumes one seq
                    passive.lock.unlock();

                    // send SYN-ACK
                    const dst_mac = routeMac(src_ip) orelse {
                        tcpRelease(passive);
                        return;
                    };
                    var buf: [abi.net.max_frame]u8 = undefined;
                    const total = abi.net.tcp.min_header_len;
                    _ = abi.net.tcp.write(buf[0..total], .{
                        .src_port = local_port,
                        .dst_port = remote_port,
                        .seq = syn_ack_seq,
                        .ack = ack_n,
                        .flags = .{ .syn = true, .ack = true },
                        .window = @intCast(@min(passive.recv_buf.len, 65535)),
                    }, &.{});
                    abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, src_ip);
                    sendIpv4(dst_mac, src_ip, .tcp, buf[0..total]);
                    return;
                }
            }
        }
        if (!seg.header.flags.rst) {
            const ack_val = seg.header.seq +% @as(u32, @intCast(seg.payload.len)) +%
                @intFromBool(seg.header.flags.syn) +% @intFromBool(seg.header.flags.fin);
            if (seg.header.flags.ack) {
                sendTcpReset(src_ip, seg.header.src_port, seg.header.dst_port, seg.header.ack, 0, false);
            } else {
                sendTcpReset(src_ip, seg.header.src_port, seg.header.dst_port, 0, ack_val, true);
            }
        }
        return;
    };

    sock.lock.lock();
    var sock_locked = true;
    defer if (sock_locked) sock.lock.unlock();

    const flags = seg.header.flags;

    switch (sock.state) {
        .syn_sent => {
            if (flags.ack) {
                if (seg.header.ack != sock.snd_nxt) {
                    if (!flags.rst) {
                        sendTcpReset(src_ip, seg.header.src_port, seg.header.dst_port, seg.header.ack, 0, false);
                    }
                    return;
                }
            }
            if (flags.rst) {
                if (flags.ack) {
                    sock.recv_rst = true;
                    sock.state = .closed;
                }
                return;
            }
            if (flags.syn) {
                sock.rcv_nxt = seg.header.seq +% 1;
                if (flags.ack) sock.snd_una = seg.header.ack;
                sock.state = .established;
                // ACK the SYN
                var buf: [abi.net.max_frame]u8 = undefined;
                const total = abi.net.tcp.min_header_len;
                _ = abi.net.tcp.write(buf[0..total], .{
                    .src_port = sock.local_port,
                    .dst_port = sock.remote_port,
                    .seq = sock.snd_nxt,
                    .ack = sock.rcv_nxt,
                    .flags = .{ .ack = true },
                    .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
                }, &.{});
                abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
                if (routeMac(sock.remote_ip)) |dst_mac| {
                    sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
                }
            }
        },
        .syn_received => {
            if (flags.rst) {
                sock.recv_rst = true;
                sock.state = .closed;
                return;
            }
            if (flags.syn and !flags.ack) {
                // retransmitted SYN: resend SYN-ACK
                const dst_mac = routeMac(sock.remote_ip) orelse return;
                var buf: [abi.net.max_frame]u8 = undefined;
                const total = abi.net.tcp.min_header_len;
                _ = abi.net.tcp.write(buf[0..total], .{
                    .src_port = sock.local_port,
                    .dst_port = sock.remote_port,
                    .seq = sock.snd_una,
                    .ack = sock.rcv_nxt,
                    .flags = .{ .syn = true, .ack = true },
                    .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
                }, &.{});
                abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
                sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
                return;
            }
            if (flags.ack) {
                if (seg.header.ack == sock.snd_nxt) {
                    sock.snd_una = seg.header.ack;
                    sock.state = .established;
                    if (tcpListenerLookup(sock.local_port)) |listener| {
                        if (!listener.push(sock)) {
                            // backlog full: drop connection
                            const dst_mac = routeMac(sock.remote_ip);
                            const local_port = sock.local_port;
                            const remote_port = sock.remote_port;
                            const remote_ip_ = sock.remote_ip;
                            const rst_seq = seg.header.ack;
                            sock.reset();
                            sock_locked = false;
                            sock.lock.unlock();
                            tcp_lock.lock();
                            // slot already reset; ensure in_use stays false
                            sock.in_use = false;
                            tcp_lock.unlock();
                            if (dst_mac) |m| {
                                var buf: [abi.net.max_frame]u8 = undefined;
                                const total = abi.net.tcp.min_header_len;
                                _ = abi.net.tcp.write(buf[0..total], .{
                                    .src_port = local_port,
                                    .dst_port = remote_port,
                                    .seq = rst_seq,
                                    .ack = 0,
                                    .flags = .{ .rst = true },
                                    .window = 0,
                                }, &.{});
                                abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, remote_ip_);
                                sendIpv4(m, remote_ip_, .tcp, buf[0..total]);
                            }
                            return;
                        }
                    }
                    // established; may carry data/FIN in same ACK - fall through by handling below
                    if (seg.payload.len == 0 and !flags.fin) return;
                    // handle possible data/fin piggybacked
                    if (seg.payload.len > 0 and seg.header.seq == sock.rcv_nxt) {
                        const space = sock.recv_buf.len - sock.recv_count;
                        const take = @min(space, seg.payload.len);
                        if (take > 0) {
                            sock.recvPush(seg.payload[0..take]);
                            sock.rcv_nxt +%= @intCast(take);
                        }
                    }
                    if (flags.fin and seg.header.seq +% @as(u32, @intCast(seg.payload.len)) == sock.rcv_nxt) {
                        sock.rcv_nxt +%= 1;
                        sock.recv_eof = true;
                        sock.state = .close_wait;
                    }
                    if (seg.payload.len > 0 or flags.fin) {
                        const dst_mac = routeMac(sock.remote_ip) orelse return;
                        var buf: [abi.net.max_frame]u8 = undefined;
                        const total = abi.net.tcp.min_header_len;
                        _ = abi.net.tcp.write(buf[0..total], .{
                            .src_port = sock.local_port,
                            .dst_port = sock.remote_port,
                            .seq = sock.snd_nxt,
                            .ack = sock.rcv_nxt,
                            .flags = .{ .ack = true },
                            .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
                        }, &.{});
                        abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
                        sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
                    }
                }
            }
        },
        .established, .fin_wait_1, .fin_wait_2, .close_wait, .last_ack => {
            if (flags.rst) {
                sock.recv_rst = true;
                sock.state = .closed;
                return;
            }

            const acceptable = seg.header.seq == sock.rcv_nxt;
            if (!acceptable) {
                // out of order/duplicate: send ACK
                var buf: [abi.net.max_frame]u8 = undefined;
                const total = abi.net.tcp.min_header_len;
                _ = abi.net.tcp.write(buf[0..total], .{
                    .src_port = sock.local_port,
                    .dst_port = sock.remote_port,
                    .seq = sock.snd_nxt,
                    .ack = sock.rcv_nxt,
                    .flags = .{ .ack = true },
                    .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
                }, &.{});
                abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
                if (routeMac(sock.remote_ip)) |dst_mac| {
                    sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
                }
                return;
            }

            if (flags.ack) {
                // accept ack if it advances snd_una and does not exceed snd_nxt
                if ((abi.net.tcp.seqBefore(sock.snd_una, seg.header.ack) or seg.header.ack == sock.snd_una) and
                    !abi.net.tcp.seqBefore(sock.snd_nxt, seg.header.ack))
                {
                    sock.snd_una = seg.header.ack;
                }
                if (sock.state == .fin_wait_1 and seg.header.ack == sock.snd_nxt) {
                    sock.state = .fin_wait_2;
                } else if (sock.state == .last_ack and seg.header.ack == sock.snd_nxt) {
                    sock.state = .closed;
                    return;
                }
            }

            var need_ack = false;

            if (seg.payload.len > 0) {
                const space = sock.recv_buf.len - sock.recv_count;
                const take = @min(space, seg.payload.len);
                if (take > 0) {
                    sock.recvPush(seg.payload[0..take]);
                    sock.rcv_nxt +%= @intCast(take);
                    need_ack = true;
                } else {
                    need_ack = true; // window full, re-ack
                }
            }

            if (flags.fin) {
                sock.rcv_nxt +%= 1;
                sock.recv_eof = true;
                need_ack = true;
                switch (sock.state) {
                    .established => sock.state = .close_wait,
                    .fin_wait_1 => {
                        if (seg.header.ack == sock.snd_nxt) {
                            sock.state = .closed;
                        } else {
                            // FIN received but our FIN not acked yet -> CLOSING simplified to close_wait-ish
                            sock.state = .last_ack;
                        }
                    },
                    .fin_wait_2 => sock.state = .closed,
                    else => {},
                }
            }

            if (need_ack) {
                var buf: [abi.net.max_frame]u8 = undefined;
                const total = abi.net.tcp.min_header_len;
                _ = abi.net.tcp.write(buf[0..total], .{
                    .src_port = sock.local_port,
                    .dst_port = sock.remote_port,
                    .seq = sock.snd_nxt,
                    .ack = sock.rcv_nxt,
                    .flags = .{ .ack = true },
                    .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
                }, &.{});
                abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
                if (routeMac(sock.remote_ip)) |dst_mac| {
                    sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
                }
            }
        },
        .listen, .closed => {},
    }
}

fn tcpConnectBlocking(sock: *TcpSocket) abi.sys.Error!void {
    const dst_mac = routeMac(sock.remote_ip) orelse return error.NotFound;

    // send SYN
    {
        sock.lock.lock();
        defer sock.lock.unlock();
        sock.state = .syn_sent;
        var buf: [abi.net.max_frame]u8 = undefined;
        const total = abi.net.tcp.min_header_len;
        _ = abi.net.tcp.write(buf[0..total], .{
            .src_port = sock.local_port,
            .dst_port = sock.remote_port,
            .seq = sock.snd_nxt,
            .ack = 0,
            .flags = .{ .syn = true },
            .window = @intCast(@min(sock.recv_buf.len, 65535)),
        }, &.{});
        abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
        sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
        sock.snd_nxt +%= 1;
    }

    var waited: u32 = 0;
    while (waited < 3000) : (waited += 10) {
        {
            sock.lock.lock();
            defer sock.lock.unlock();
            if (sock.state == .established) return;
            if (sock.recv_rst or sock.state == .closed) return error.ConnectionRefused;
        }
        sleepNanos(10 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn tcpSendBlocking(sock: *TcpSocket, data: []const u8) abi.sys.Error!u16 {
    if (data.len == 0) return 0;
    const dst_mac = routeMac(sock.remote_ip) orelse return error.NotFound;

    const chunk_len: usize = @min(data.len, 1200);
    var buf: [abi.net.max_frame]u8 = undefined;

    // wait for previous data to be acked
    var waited0: u32 = 0;
    while (waited0 < 3000) : (waited0 += 10) {
        sock.lock.lock();
        const ok = sock.snd_una == sock.snd_nxt;
        const bad = sock.recv_rst or sock.state == .closed;
        sock.lock.unlock();
        if (ok) break;
        if (bad) return error.ConnectionReset;
        sleepNanos(10 * std.time.ns_per_ms);
    }
    {
        sock.lock.lock();
        defer sock.lock.unlock();
        if (sock.snd_una != sock.snd_nxt) return error.TimedOut;
        if (sock.state != .established and sock.state != .close_wait) return error.NotConnected;
    }

    {
        sock.lock.lock();
        defer sock.lock.unlock();
        const seq = sock.snd_nxt;
        const total = abi.net.tcp.min_header_len + chunk_len;
        _ = abi.net.tcp.write(buf[0..total], .{
            .src_port = sock.local_port,
            .dst_port = sock.remote_port,
            .seq = seq,
            .ack = sock.rcv_nxt,
            .flags = .{ .ack = true, .psh = true },
            .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
        }, data[0..chunk_len]);
        abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
        sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
        sock.snd_nxt +%= @intCast(chunk_len);
    }

    // wait for ACK (simple)
    var waited: u32 = 0;
    while (waited < 3000) : (waited += 10) {
        sock.lock.lock();
        const done = (sock.snd_una == sock.snd_nxt);
        const bad = sock.recv_rst or sock.state == .closed;
        sock.lock.unlock();
        if (done) return @intCast(chunk_len);
        if (bad) return error.ConnectionReset;
        sleepNanos(10 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn tcpRecvBlocking(sock: *TcpSocket, max_len: usize) abi.sys.Error!abi.net.SocketProtocol.RecvResponse {
    var limit = max_len;
    if (limit > abi.net.SocketProtocol.max_chunk) limit = abi.net.SocketProtocol.max_chunk;

    var waited: u32 = 0;
    while (waited < 5000) : (waited += 10) {
        sock.lock.lock();
        if (sock.recv_count > 0) {
            var resp: abi.net.SocketProtocol.RecvResponse = .{};
            const n = sock.recvPop(resp.data[0..limit]);
            resp.len = @intCast(n);
            resp.eof = (sock.recv_count == 0 and (sock.recv_eof or sock.state == .close_wait or sock.state == .closed));
            sock.lock.unlock();
            return resp;
        }
        const eof = sock.recv_eof or sock.state == .close_wait or sock.state == .closed;
        const rst = sock.recv_rst;
        sock.lock.unlock();
        if (rst) return error.ConnectionReset;
        if (eof) return .{ .len = 0, .eof = true, .data = @splat(0) };
        sleepNanos(10 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn tcpCloseBlocking(sock: *TcpSocket) void {
    const dst_mac = routeMac(sock.remote_ip) orelse return;

    sock.lock.lock();
    switch (sock.state) {
        .established, .close_wait => {
            var buf: [abi.net.max_frame]u8 = undefined;
            const total = abi.net.tcp.min_header_len;
            _ = abi.net.tcp.write(buf[0..total], .{
                .src_port = sock.local_port,
                .dst_port = sock.remote_port,
                .seq = sock.snd_nxt,
                .ack = sock.rcv_nxt,
                .flags = .{ .fin = true, .ack = true },
                .window = @intCast(@min(sock.recv_buf.len - sock.recv_count, 65535)),
            }, &.{});
            abi.net.tcp.finishChecksum(buf[0..total], total, local_ip, sock.remote_ip);
            sendIpv4(dst_mac, sock.remote_ip, .tcp, buf[0..total]);
            sock.snd_nxt +%= 1;
            sock.state = if (sock.state == .close_wait) .last_ack else .fin_wait_1;
            sock.lock.unlock();
        },
        .syn_sent => {
            sock.state = .closed;
            sock.lock.unlock();
        },
        else => {
            sock.lock.unlock();
        },
    }

    var waited: u32 = 0;
    while (waited < 1000) : (waited += 10) {
        sock.lock.lock();
        const done = sock.state == .closed or sock.recv_rst or sock.state == .fin_wait_2;
        sock.lock.unlock();
        if (done) break;
        sleepNanos(10 * std.time.ns_per_ms);
    }
}

const SocketServer = struct {
    recv: caps.Receiver,
    sock: *TcpSocket,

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
    handler.reply.send(.{ .ok = {} });
}

fn socketThreadMain(sock: *TcpSocket, recv: caps.Receiver) void {
    var server: abi.lpc.Daemon(SocketServer) = .init(.{
        .recv = recv,
        .sock = sock,
    });
    var msg: ?abi.sys.Message = null;
    while (true) {
        server.runOnce(&msg) catch |err| switch (err) {
            error.ChannelClosed, error.BadHandle => break,
            else => log.warn("socket handler error: {}", .{err}),
        };
        if (!sock.in_use) break;
    }
    recv.close();
    tcpRelease(sock);
}

const ListenerServer = struct {
    recv: caps.Receiver,
    listener: *TcpListener,

    pub const routes = .{
        listenerAccept,
        listenerClose,
    };
    pub const Request = abi.net.ListenerProtocol.Request;
};

fn listenerAccept(
    daemon: *abi.lpc.Daemon(ListenerServer),
    handler: abi.lpc.Handler(abi.net.ListenerProtocol.Accept),
) !void {
    const listener = daemon.ctx.listener;

    if (listener.pop()) |sock| {
        const rx, const tx = caps.channel() catch |err| {
            tcpCloseBlocking(sock);
            tcpRelease(sock);
            handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
            return;
        };

        const thread = caps.Thread.create(caps.Process.self) catch |err| {
            rx.close();
            tx.close();
            tcpCloseBlocking(sock);
            tcpRelease(sock);
            handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
            return;
        };

        abi.thread.spawnOptions(socketThreadMain, .{ sock, rx }, .{ .thread = thread, .stack_size = 1024 * 1024 }) catch |err| {
            rx.close();
            tx.close();
            tcpCloseBlocking(sock);
            tcpRelease(sock);
            handler.reply.send(.{ .err = abi.sys.errorToEnum(err) });
            return;
        };

        log.info("tcp accepted {f}:{} -> local {}", .{ sock.remote_ip, sock.remote_port, sock.local_port });
        handler.reply.send(.{ .ok = tx });
        return;
    }

    listener.lock.lock();
    const closed = listener.closed or !listener.in_use;
    listener.lock.unlock();
    if (closed) {
        handler.reply.send(.{ .err = .bad_handle });
        return;
    }
    handler.reply.send(.{ .err = .retry });
}

fn listenerClose(
    daemon: *abi.lpc.Daemon(ListenerServer),
    handler: abi.lpc.Handler(abi.net.ListenerProtocol.CloseRequest),
) !void {
    tcpListenerRelease(daemon.ctx.listener);
    handler.reply.send(.{ .ok = {} });
}

fn listenerThreadMain(listener: *TcpListener, recv: caps.Receiver) void {
    var server: abi.lpc.Daemon(ListenerServer) = .init(.{
        .recv = recv,
        .listener = listener,
    });
    var msg: ?abi.sys.Message = null;
    while (true) {
        server.runOnce(&msg) catch |err| switch (err) {
            error.ChannelClosed, error.BadHandle => break,
            else => log.warn("listener handler error: {}", .{err}),
        };
        if (!listener.in_use) break;
    }
    recv.close();
    tcpListenerRelease(listener);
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
