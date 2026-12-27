//! Network address and packet types shared by `netd`, the NIC drivers and
//! applications. Pure parsing/building code: no I/O here.

const std = @import("std");

const abi = @import("lib.zig");
const caps = @import("caps.zig");
const lpc = @import("lpc.zig");
const sys = @import("sys.zig");

//

fn readU16(bytes: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, bytes[offset..][0..2], .big);
}

fn readU32(bytes: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, bytes[offset..][0..4], .big);
}

fn writeU16(bytes: []u8, offset: usize, value: u16) void {
    std.mem.writeInt(u16, bytes[offset..][0..2], value, .big);
}

fn writeU32(bytes: []u8, offset: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[offset..][0..4], value, .big);
}

/// one's complement sum checksum (RFC 1071)
pub fn checksum(data: []const u8) u16 {
    var sum: u32 = 0;

    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += readU16(data, i);
    }
    if (i < data.len) {
        // odd byte is the high half of a zero padded word
        sum += @as(u32, data[i]) << 8;
    }

    while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
    return @truncate(~sum);
}

//

pub const Mac = extern struct {
    bytes: [6]u8,

    pub const broadcast: Mac = .{ .bytes = @splat(0xFF) };
    pub const zero: Mac = .{ .bytes = @splat(0) };

    pub fn parse(str: []const u8) !Mac {
        var mac: Mac = undefined;
        var it = std.mem.splitScalar(u8, str, ':');
        for (&mac.bytes) |*byte| {
            const part = it.next() orelse return error.InvalidMac;
            byte.* = std.fmt.parseInt(u8, part, 16) catch return error.InvalidMac;
        }
        if (it.next() != null) return error.InvalidMac;
        return mac;
    }

    pub fn isBroadcast(self: Mac) bool {
        return std.mem.eql(u8, &self.bytes, &broadcast.bytes);
    }

    pub fn format(self: Mac, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{
            self.bytes[0], self.bytes[1], self.bytes[2],
            self.bytes[3], self.bytes[4], self.bytes[5],
        });
    }
};

pub const Ipv4 = extern struct {
    bytes: [4]u8,

    pub const any: Ipv4 = .{ .bytes = @splat(0) };
    pub const broadcast: Ipv4 = .{ .bytes = @splat(0xFF) };

    pub fn parse(str: []const u8) !Ipv4 {
        var ip_addr: Ipv4 = undefined;
        var it = std.mem.splitScalar(u8, str, '.');
        for (&ip_addr.bytes) |*byte| {
            const part = it.next() orelse return error.InvalidIp;
            byte.* = std.fmt.parseInt(u8, part, 10) catch return error.InvalidIp;
        }
        if (it.next() != null) return error.InvalidIp;
        return ip_addr;
    }

    pub fn isAny(self: Ipv4) bool {
        return std.mem.eql(u8, &self.bytes, &any.bytes);
    }

    pub fn isBroadcast(self: Ipv4) bool {
        return std.mem.eql(u8, &self.bytes, &broadcast.bytes);
    }

    pub fn format(self: Ipv4, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{}.{}.{}.{}", .{
            self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3],
        });
    }
};

/// transport address (IP + port, host byte order)
pub const Address = struct {
    ip: Ipv4,
    port: u16,
};

//

pub const EtherType = enum(u16) {
    ipv4 = 0x0800,
    arp = 0x0806,
    ipv6 = 0x86DD,
    _,
};

pub const eth = struct {
    pub const header_len = 14;

    pub const Header = struct {
        dst: Mac,
        src: Mac,
        ethertype: EtherType,
    };

    pub fn parse(bytes: []const u8) !Header {
        if (bytes.len < header_len) return error.Truncated;
        return .{
            .dst = .{ .bytes = bytes[0..6].* },
            .src = .{ .bytes = bytes[6..12].* },
            .ethertype = @enumFromInt(readU16(bytes, 12)),
        };
    }

    pub fn write(out: []u8, header: Header) void {
        std.debug.assert(out.len >= header_len);
        out[0..6].* = header.dst.bytes;
        out[6..12].* = header.src.bytes;
        writeU16(out, 12, @intFromEnum(header.ethertype));
    }
};

//

pub const arp = struct {
    pub const packet_len = 28;

    pub const Pending = struct {
        ip: Ipv4 = Ipv4.any,
        last_sent_ns: u128 = 0,
        active: bool = false,
    };

    pub const PendingTable = struct {
        slots: [4]Pending = @splat(.{}),

        pub fn shouldSend(self: *PendingTable, target: Ipv4, now_ns: u128, interval_ns: u128) bool {
            for (&self.slots) |*s| {
                if (s.active and ipv4Eql(s.ip, target)) {
                    if (now_ns -% s.last_sent_ns < interval_ns) return false;
                    s.last_sent_ns = now_ns;
                    return true;
                }
            }
            // new entry: reuse inactive or oldest
            var victim: usize = 0;
            var oldest: u128 = std.math.maxInt(u128);
            for (&self.slots, 0..) |*s, i| {
                if (!s.active) {
                    victim = i;
                    oldest = 0;
                    break;
                }
                if (s.last_sent_ns < oldest) {
                    oldest = s.last_sent_ns;
                    victim = i;
                }
            }
            self.slots[victim] = .{ .ip = target, .last_sent_ns = now_ns, .active = true };
            return true;
        }

        pub fn clear(self: *PendingTable, target: Ipv4) void {
            for (&self.slots) |*s| {
                if (s.active and ipv4Eql(s.ip, target)) s.active = false;
            }
        }
    };

    fn ipv4Eql(a: Ipv4, b: Ipv4) bool {
        return std.mem.eql(u8, &a.bytes, &b.bytes);
    }
    pub const Opcode = enum(u16) {
        request = 1,
        reply = 2,
        _,
    };

    pub const Packet = struct {
        opcode: Opcode,
        sender_mac: Mac,
        sender_ip: Ipv4,
        target_mac: Mac,
        target_ip: Ipv4,
    };

    pub fn parse(bytes: []const u8) !Packet {
        if (bytes.len < packet_len) return error.Truncated;
        // ethernet/ipv4 hardware and protocol types with 6/4 byte addresses
        if (readU16(bytes, 0) != 1) return error.Unsupported;
        if (readU16(bytes, 2) != 0x0800) return error.Unsupported;
        if (bytes[4] != 6 or bytes[5] != 4) return error.Unsupported;

        return .{
            .opcode = @enumFromInt(readU16(bytes, 6)),
            .sender_mac = .{ .bytes = bytes[8..14].* },
            .sender_ip = .{ .bytes = bytes[14..18].* },
            .target_mac = .{ .bytes = bytes[18..24].* },
            .target_ip = .{ .bytes = bytes[24..28].* },
        };
    }

    pub fn write(out: []u8, packet: Packet) void {
        std.debug.assert(out.len >= packet_len);
        writeU16(out, 0, 1); // ethernet
        writeU16(out, 2, 0x0800); // ipv4
        out[4] = 6;
        out[5] = 4;
        writeU16(out, 6, @intFromEnum(packet.opcode));
        out[8..14].* = packet.sender_mac.bytes;
        out[14..18].* = packet.sender_ip.bytes;
        out[18..24].* = packet.target_mac.bytes;
        out[24..28].* = packet.target_ip.bytes;
    }
};

//

pub const ip = struct {
    pub const Protocol = enum(u8) {
        icmp = 1,
        tcp = 6,
        udp = 17,
        _,
    };

    pub const min_header_len = 20;

    pub const Header = struct {
        dscp: u8 = 0,
        ident: u16 = 0,
        /// flags (3 bits) and fragment offset (13 bits), network order value
        flags_fragment: u16 = 0,
        ttl: u8 = 64,
        protocol: Protocol,
        src: Ipv4,
        dst: Ipv4,

        pub fn headerLen(self: Header) usize {
            _ = self;
            return min_header_len; // no options are ever generated
        }

        pub fn totalLen(self: Header, payload_len: usize) usize {
            return self.headerLen() + payload_len;
        }
    };

    pub fn parse(bytes: []const u8) !struct { header: Header, payload: []const u8 } {
        if (bytes.len < min_header_len) return error.Truncated;
        if (bytes[0] >> 4 != 4) return error.NotIpv4;

        const header_len = @as(usize, bytes[0] & 0xF) * 4;
        if (header_len < min_header_len) return error.InvalidHeader;
        if (bytes.len < header_len) return error.Truncated;

        const total_len = readU16(bytes, 2);
        if (total_len < header_len) return error.InvalidHeader;
        if (bytes.len < total_len) return error.Truncated;

        return .{
            .header = .{
                .dscp = bytes[1],
                .ident = readU16(bytes, 4),
                .flags_fragment = readU16(bytes, 6),
                .ttl = bytes[8],
                .protocol = @enumFromInt(bytes[9]),
                .src = .{ .bytes = bytes[12..16].* },
                .dst = .{ .bytes = bytes[16..20].* },
            },
            .payload = bytes[header_len..total_len],
        };
    }

    /// writes a header and returns the checksummed header bytes
    pub fn write(out: []u8, header: Header, payload_len: usize) void {
        std.debug.assert(out.len >= min_header_len);
        out[0] = 0x45; // ipv4, 5 words
        out[1] = header.dscp;
        writeU16(out, 2, @intCast(header.totalLen(payload_len)));
        writeU16(out, 4, header.ident);
        writeU16(out, 6, header.flags_fragment);
        out[8] = header.ttl;
        out[9] = @intFromEnum(header.protocol);
        writeU16(out, 10, 0);
        out[12..16].* = header.src.bytes;
        out[16..20].* = header.dst.bytes;

        writeU16(out, 10, checksum(out[0..min_header_len]));
    }

    /// pseudo header used by the transport checksums (RFC 793/768)
    fn pseudoHeaderSum(src: Ipv4, dst: Ipv4, protocol: Protocol, len: u16) u32 {
        var sum: u32 = 0;
        sum += readU16(&src.bytes, 0);
        sum += readU16(&src.bytes, 2);
        sum += readU16(&dst.bytes, 0);
        sum += readU16(&dst.bytes, 2);
        sum += @intFromEnum(protocol);
        sum += len;
        return sum;
    }
};

//

pub const icmp = struct {
    pub const echo_header_len = 8;

    pub const Type = enum(u8) {
        echo_reply = 0,
        echo_request = 8,
        _,
    };

    pub const Echo = struct {
        ty: Type,
        id: u16,
        seq: u16,
        payload: []const u8,
    };

    pub fn parseEcho(bytes: []const u8) !Echo {
        if (bytes.len < echo_header_len) return error.Truncated;
        return .{
            .ty = @enumFromInt(bytes[0]),
            .id = readU16(bytes, 4),
            .seq = readU16(bytes, 6),
            .payload = bytes[echo_header_len..],
        };
    }

    /// writes an echo request/reply and returns its length
    pub fn writeEcho(
        out: []u8,
        ty: Type,
        id: u16,
        seq: u16,
        payload: []const u8,
    ) usize {
        const len = echo_header_len + payload.len;
        std.debug.assert(out.len >= len);

        out[0] = @intFromEnum(ty);
        out[1] = 0;
        writeU16(out, 2, 0);
        writeU16(out, 4, id);
        writeU16(out, 6, seq);
        @memcpy(out[echo_header_len..len], payload);
        writeU16(out, 2, checksum(out[0..len]));
        return len;
    }
};

//

pub const udp = struct {
    pub const header_len = 8;

    pub const Header = struct {
        src_port: u16,
        dst_port: u16,
        len: u16,
        checksum: u16,
    };

    pub fn parse(bytes: []const u8) !struct { header: Header, payload: []const u8 } {
        if (bytes.len < header_len) return error.Truncated;
        const len = readU16(bytes, 4);
        if (len < header_len or bytes.len < len) return error.Truncated;

        return .{
            .header = .{
                .src_port = readU16(bytes, 0),
                .dst_port = readU16(bytes, 2),
                .len = len,
                .checksum = readU16(bytes, 6),
            },
            .payload = bytes[header_len..len],
        };
    }

    pub fn write(out: []u8, header: Header, payload: []const u8) void {
        const len = header_len + payload.len;
        std.debug.assert(out.len >= len);

        writeU16(out, 0, header.src_port);
        writeU16(out, 2, header.dst_port);
        writeU16(out, 4, @intCast(len));
        writeU16(out, 6, 0);
        @memcpy(out[header_len..len], payload);
    }

    /// the checksum needs the ip addresses of the pseudo header
    pub fn finishChecksum(out: []u8, payload_len: usize, src: Ipv4, dst: Ipv4) void {
        const len = header_len + payload_len;
        var sum = ip.pseudoHeaderSum(src, dst, .udp, @intCast(len));

        var i: usize = 0;
        while (i + 1 < len) : (i += 2) {
            sum += readU16(out, i);
        }
        if (i < len) sum += @as(u32, out[i]) << 8;

        while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
        // a zero checksum means "no checksum" for udp: send all ones instead
        const result: u16 = @truncate(~sum);
        writeU16(out, 6, if (result == 0) 0xFFFF else result);
    }

    /// verify the udp checksum using the ip pseudo header; a zero checksum
    /// means "no checksum" and is accepted (IPv4 only)
    pub fn verifyChecksum(bytes: []const u8, src: Ipv4, dst: Ipv4) bool {
        if (bytes.len < header_len) return false;
        const len = readU16(bytes, 4);
        if (len < header_len or bytes.len < len) return false;
        if (readU16(bytes, 6) == 0) return true;

        var sum = ip.pseudoHeaderSum(src, dst, .udp, len);
        var i: usize = 0;
        while (i + 1 < len) : (i += 2) {
            sum += readU16(bytes, i);
        }
        if (i < len) sum += @as(u32, bytes[i]) << 8;

        while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
        return sum == 0xFFFF;
    }
};

//

pub const dhcp = struct {
    pub const client_port = 68;
    pub const server_port = 67;

    pub fn renewAtNs(acquired_ns: u128, lease_secs: u32) u128 {
        if (lease_secs == 0) return 0;
        return acquired_ns +| (@as(u128, lease_secs) * std.time.ns_per_s / 2);
    }

    pub fn rebindAtNs(acquired_ns: u128, lease_secs: u32) u128 {
        if (lease_secs == 0) return 0;
        return acquired_ns +| (@as(u128, lease_secs) * std.time.ns_per_s * 7 / 8);
    }

    pub fn expireAtNs(acquired_ns: u128, lease_secs: u32) u128 {
        if (lease_secs == 0) return 0;
        return acquired_ns +| (@as(u128, lease_secs) * std.time.ns_per_s);
    }

    pub const LeaseAction = enum { none, renew, rebind, expire };

    pub fn nextLeaseAction(acquired_ns: u128, lease_secs: u32, now: u128) LeaseAction {
        if (lease_secs == 0) return .none;
        if (now >= expireAtNs(acquired_ns, lease_secs)) return .expire;
        if (now >= rebindAtNs(acquired_ns, lease_secs)) return .rebind;
        if (now >= renewAtNs(acquired_ns, lease_secs)) return .renew;
        return .none;
    }

    pub const LeaseState = enum { none, bound, renewing, rebinding, expired };

    pub const LeaseMachine = struct {
        state: LeaseState = .none,
        acquired_ns: u128 = 0,
        lease_secs: u32 = 0,
        last_attempt_ns: u128 = 0,
        retry_count: u8 = 0,

        pub fn onBound(self: *LeaseMachine, now: u128, lease: u32) void {
            self.state = .bound;
            self.acquired_ns = now;
            self.lease_secs = lease;
            self.last_attempt_ns = 0;
            self.retry_count = 0;
        }

        pub fn onNakOrExpire(self: *LeaseMachine) void {
            self.state = .expired;
            self.acquired_ns = 0;
            self.lease_secs = 0;
            self.last_attempt_ns = 0;
            self.retry_count = 0;
        }

        pub const Action = enum { none, renew, rebind, restart_discover };

        fn backoffNs(base_ns: u128, retry_count: u8) u128 {
            var ns = base_ns;
            var i: u8 = 0;
            while (i < retry_count and i < 4) : (i += 1) {
                ns = @min(ns *| 2, 120 * std.time.ns_per_s);
            }
            return ns;
        }

        pub fn tick(self: *LeaseMachine, now: u128, min_retry_ns: u128) Action {
            if (self.state == .none or self.state == .expired) return .none;
            const action = nextLeaseAction(self.acquired_ns, self.lease_secs, now);
            switch (action) {
                .none => {
                    if (self.state == .renewing or self.state == .rebinding) {
                        self.state = .bound;
                        self.retry_count = 0;
                    }
                    return .none;
                },
                .renew => {
                    if (self.state == .rebinding) return .none; // already escalated
                    const wait_ns = backoffNs(min_retry_ns, self.retry_count);
                    if (self.last_attempt_ns != 0 and now -% self.last_attempt_ns < wait_ns) return .none;
                    self.state = .renewing;
                    self.last_attempt_ns = now;
                    self.retry_count +|= 1;
                    return .renew;
                },
                .rebind => {
                    // escalation resets backoff window
                    if (self.state != .rebinding) self.retry_count = 0;
                    const wait_ns = backoffNs(min_retry_ns, self.retry_count);
                    if (self.last_attempt_ns != 0 and self.state == .rebinding and now -% self.last_attempt_ns < wait_ns) return .none;
                    self.state = .rebinding;
                    self.last_attempt_ns = now;
                    self.retry_count +|= 1;
                    return .rebind;
                },
                .expire => {
                    self.onNakOrExpire();
                    return .restart_discover;
                },
            }
        }
    };

    pub const fixed_header_len = 236;
    pub const cookie_offset = 236;
    pub const options_offset = 240;
    /// DHCP messages are padded to at least 300 bytes (RFC 2131)
    pub const min_message_len = 300;

    const magic_cookie_u32: u32 = 0x6382_5363; // 99.130.83.99

    pub const Opcode = enum(u8) {
        request = 1,
        reply = 2,
        _,
    };

    pub const MessageType = enum(u8) {
        discover = 1,
        offer = 2,
        request = 3,
        decline = 4,
        ack = 5,
        nak = 6,
        release = 7,
        inform = 8,
        _,
    };

    pub const OptionCode = enum(u8) {
        pad = 0,
        subnet_mask = 1,
        router = 3,
        dns = 6,
        hostname = 12,
        requested_ip = 50,
        lease_time = 51,
        message_type = 53,
        server_id = 54,
        parameter_list = 55,
        end = 255,
        _,
    };

    pub const Message = struct {
        op: Opcode,
        xid: u32,
        flags: u16,
        ciaddr: Ipv4,
        yiaddr: Ipv4,
        siaddr: Ipv4,
        giaddr: Ipv4,
        chaddr: Mac,
        message_type: ?MessageType = null,
        subnet_mask: ?Ipv4 = null,
        router: ?Ipv4 = null,
        dns: ?Ipv4 = null,
        requested_ip: ?Ipv4 = null,
        lease_time: ?u32 = null,
        server_id: ?Ipv4 = null,
    };

    pub const Request = struct {
        message_type: MessageType,
        xid: u32,
        client_mac: Mac,
        flags: u16 = 0x8000, // broadcast
        ciaddr: Ipv4 = Ipv4.any,
        requested_ip: ?Ipv4 = null,
        server_id: ?Ipv4 = null,
    };

    fn writeOption(out: []u8, offset: usize, code: OptionCode, data: []const u8) usize {
        out[offset] = @intFromEnum(code);
        out[offset + 1] = @intCast(data.len);
        @memcpy(out[offset + 2 ..][0..data.len], data);
        return offset + 2 + data.len;
    }

    /// pad to a fixed 300-byte BOOTP/DHCP frame and return its length
    pub fn write(out: []u8, req: Request) !usize {
        if (out.len < min_message_len) return error.Truncated;
        @memset(out[0..min_message_len], 0);

        out[0] = @intFromEnum(Opcode.request);
        out[1] = 1; // ethernet
        out[2] = 6; // hlen
        out[3] = 0; // hops
        writeU32(out, 4, req.xid);
        // secs = 0
        writeU16(out, 10, req.flags);
        out[12..16].* = req.ciaddr.bytes;
        // yiaddr, siaddr, giaddr stay zero
        out[28..34].* = req.client_mac.bytes;
        // sname (64) and file (128) stay zero
        writeU32(out, cookie_offset, magic_cookie_u32);

        var i: usize = options_offset;
        i = writeOption(out, i, .message_type, &.{
            @intFromEnum(req.message_type),
        });
        if (req.requested_ip) |ipaddr| {
            i = writeOption(out, i, .requested_ip, &ipaddr.bytes);
        }
        if (req.server_id) |ipaddr| {
            i = writeOption(out, i, .server_id, &ipaddr.bytes);
        }
        i = writeOption(out, i, .parameter_list, &.{
            @intFromEnum(OptionCode.subnet_mask),
            @intFromEnum(OptionCode.router),
            @intFromEnum(OptionCode.dns),
            @intFromEnum(OptionCode.lease_time),
            @intFromEnum(OptionCode.server_id),
        });
        out[i] = @intFromEnum(OptionCode.end);
        return min_message_len;
    }

    pub fn parse(bytes: []const u8) !Message {
        if (bytes.len < options_offset) return error.Truncated;
        if (readU32(bytes, cookie_offset) != magic_cookie_u32) return error.InvalidMagic;

        var msg: Message = .{
            .op = @enumFromInt(bytes[0]),
            .xid = readU32(bytes, 4),
            .flags = readU16(bytes, 10),
            .ciaddr = .{ .bytes = bytes[12..16].* },
            .yiaddr = .{ .bytes = bytes[16..20].* },
            .siaddr = .{ .bytes = bytes[20..24].* },
            .giaddr = .{ .bytes = bytes[24..28].* },
            .chaddr = .{ .bytes = bytes[28..34].* },
        };

        var i: usize = options_offset;
        while (i < bytes.len) {
            const code: OptionCode = @enumFromInt(bytes[i]);
            i += 1;
            switch (code) {
                .pad => continue,
                .end => break,
                else => {},
            }
            if (i >= bytes.len) return error.Truncated;
            const len = bytes[i];
            i += 1;
            if (i + len > bytes.len) return error.Truncated;
            const data = bytes[i .. i + len];
            i += len;

            switch (code) {
                .subnet_mask => if (len == 4) {
                    msg.subnet_mask = .{ .bytes = data[0..4].* };
                },
                .router => if (len >= 4) {
                    msg.router = .{ .bytes = data[0..4].* };
                },
                .dns => if (len >= 4) {
                    msg.dns = .{ .bytes = data[0..4].* };
                },
                .requested_ip => if (len == 4) {
                    msg.requested_ip = .{ .bytes = data[0..4].* };
                },
                .lease_time => if (len == 4) {
                    msg.lease_time = readU32(data, 0);
                },
                .message_type => if (len == 1) {
                    msg.message_type = @enumFromInt(data[0]);
                },
                .server_id => if (len == 4) {
                    msg.server_id = .{ .bytes = data[0..4].* };
                },
                else => {},
            }
        }
        return msg;
    }
};

//

pub const dns = struct {
    pub const header_len = 12;

    pub const PendingSlot = struct {
        active: bool = false,
        id: u16 = 0,
        replied: bool = false,
    };

    pub const PendingTable = struct {
        slots: [4]PendingSlot = @splat(.{}),
        timeouts: u32 = 0,
        saturations: u32 = 0,

        pub fn reserve(self: *PendingTable, id: u16) bool {
            var free: ?*PendingSlot = null;
            for (&self.slots) |*s| {
                if (s.active and s.id == id) {
                    s.replied = false;
                    return true;
                }
                if (!s.active and free == null) free = s;
            }
            const s = free orelse {
                self.saturations += 1;
                return false;
            };
            s.* = .{ .active = true, .id = id, .replied = false };
            return true;
        }

        pub fn markReplied(self: *PendingTable, id: u16) bool {
            for (&self.slots) |*s| {
                if (s.active and s.id == id) {
                    s.replied = true;
                    return true;
                }
            }
            return false;
        }

        pub fn takeReply(self: *PendingTable, id: u16) bool {
            for (&self.slots) |*s| {
                if (s.active and s.id == id and s.replied) {
                    s.replied = false;
                    s.active = false;
                    return true;
                }
            }
            return false;
        }

        pub fn clear(self: *PendingTable, id: u16) void {
            for (&self.slots) |*s| {
                if (s.active and s.id == id) s.* = .{};
            }
        }
    };
    pub const max_name_len = 128;
    pub const max_message_len = 512;

    pub const RecordType = enum(u16) {
        a = 1,
        cname = 5,
        aaaa = 28,
        _,
    };

    pub const RecordClass = enum(u16) {
        in = 1,
        _,
    };

    pub const RCode = enum(u4) {
        no_error = 0,
        form_error = 1,
        server_failure = 2,
        name_error = 3,
        not_implemented = 4,
        refused = 5,
        _,
    };

    pub const Answer = struct {
        addr: Ipv4,
        ttl: u32,
    };

    pub const Response = struct {
        id: u16,
        rcode: RCode,
        answer: ?Answer = null,
    };

    /// encode an A/IN query with a single question and recursion desired
    pub fn writeQuery(out: []u8, id: u16, name: []const u8) !usize {
        if (out.len < header_len) return error.Truncated;
        if (name.len == 0) return error.InvalidName;

        var trimmed = name;
        if (trimmed.len > 1 and trimmed[trimmed.len - 1] == '.') {
            trimmed = trimmed[0 .. trimmed.len - 1];
        }
        if (trimmed.len > 253) return error.InvalidName;

        @memset(out[0..header_len], 0);
        writeU16(out, 0, id);
        writeU16(out, 2, 0x0100); // recursion desired
        writeU16(out, 4, 1); // qdcount

        var i: usize = header_len;
        var labels = std.mem.splitScalar(u8, trimmed, '.');
        while (labels.next()) |label| {
            if (label.len == 0 or label.len > 63) return error.InvalidName;
            if (i + 1 + label.len > out.len) return error.Truncated;
            out[i] = @intCast(label.len);
            i += 1;
            @memcpy(out[i..][0..label.len], label);
            i += label.len;
        }
        if (i + 5 > out.len) return error.Truncated;
        out[i] = 0; // root label
        i += 1;
        writeU16(out, i, @intFromEnum(RecordType.a));
        i += 2;
        writeU16(out, i, @intFromEnum(RecordClass.in));
        i += 2;
        return i;
    }

    fn skipName(bytes: []const u8, start: usize) !usize {
        var i = start;
        var count: usize = 0;
        while (true) {
            if (i >= bytes.len) return error.Truncated;
            const len = bytes[i];
            if (len == 0) return i + 1;
            if (len & 0xC0 == 0xC0) {
                if (i + 1 >= bytes.len) return error.Truncated;
                const ptr = (@as(usize, len & 0x3F) << 8) | bytes[i + 1];
                if (ptr >= bytes.len) return error.InvalidName;
                return i + 2;
            }
            if (len & 0xC0 != 0) return error.InvalidName;
            i += 1;
            if (i + len > bytes.len) return error.Truncated;
            i += len;
            count += 1;
            if (count > 127) return error.InvalidName;
        }
    }

    /// parse a DNS response and return the first A/IN answer, if any
    pub fn parseResponse(bytes: []const u8) !Response {
        if (bytes.len < header_len) return error.Truncated;

        const id = readU16(bytes, 0);
        const flags = readU16(bytes, 2);
        if (flags & 0x8000 == 0) return error.NotResponse;
        const rcode: RCode = @enumFromInt(@as(u4, @truncate(flags)));
        const qdcount = readU16(bytes, 4);
        const ancount = readU16(bytes, 6);

        var i: usize = header_len;
        var q: usize = 0;
        while (q < qdcount) : (q += 1) {
            i = try skipName(bytes, i);
            if (i + 4 > bytes.len) return error.Truncated;
            i += 4; // qtype + qclass
        }

        var answer: ?Answer = null;
        var a: usize = 0;
        while (a < ancount) : (a += 1) {
            i = try skipName(bytes, i);
            if (i + 10 > bytes.len) return error.Truncated;
            const record_type: RecordType = @enumFromInt(readU16(bytes, i));
            const record_class: RecordClass = @enumFromInt(readU16(bytes, i + 2));
            const ttl = readU32(bytes, i + 4);
            const rdlength = readU16(bytes, i + 8);
            i += 10;
            if (i + rdlength > bytes.len) return error.Truncated;
            if (answer == null and record_type == .a and record_class == .in and rdlength == 4) {
                answer = .{
                    .addr = .{ .bytes = bytes[i..][0..4].* },
                    .ttl = ttl,
                };
            }
            i += rdlength;
        }

        return .{ .id = id, .rcode = rcode, .answer = answer };
    }
};

//

pub const tcp = struct {
    pub const min_header_len = 20;

    pub const Flags = packed struct(u16) {
        fin: bool = false,
        syn: bool = false,
        rst: bool = false,
        psh: bool = false,
        ack: bool = false,
        urg: bool = false,
        ece: bool = false,
        cwr: bool = false,
        ns: bool = false,
        reserved: u7 = 0,

        pub fn toInt(self: Flags) u16 {
            return @bitCast(self);
        }
    };

    pub const Header = struct {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: Flags = .{},
        window: u16,
        urgent: u16 = 0,
    };

    pub fn parse(bytes: []const u8) !struct { header: Header, payload: []const u8 } {
        const parsed = try parseWithOptions(bytes);
        return .{ .header = parsed.header, .payload = parsed.payload };
    }

    pub fn parseWithOptions(bytes: []const u8) !struct {
        header: Header,
        options: []const u8,
        payload: []const u8,
    } {
        if (bytes.len < min_header_len) return error.Truncated;

        const data_offset = @as(usize, bytes[12] >> 4) * 4;
        if (data_offset < min_header_len) return error.InvalidHeader;
        if (bytes.len < data_offset) return error.Truncated;

        return .{
            .header = .{
                .src_port = readU16(bytes, 0),
                .dst_port = readU16(bytes, 2),
                .seq = readU32(bytes, 4),
                .ack = readU32(bytes, 8),
                .flags = @bitCast(readU16(bytes, 12) & 0x1FF),
                .window = readU16(bytes, 14),
                .urgent = readU16(bytes, 18),
            },
            .options = bytes[min_header_len..data_offset],
            .payload = bytes[data_offset..],
        };
    }

    pub fn write(out: []u8, header: Header, payload: []const u8) usize {
        return writeWithOptions(out, header, &.{}, payload);
    }

    pub fn writeWithOptions(out: []u8, header: Header, options: []const u8, payload: []const u8) usize {
        const opts_padded = (options.len + 3) & ~@as(usize, 3);
        const header_len = min_header_len + opts_padded;
        std.debug.assert(header_len <= 60);
        std.debug.assert(header_len % 4 == 0);
        const len = header_len + payload.len;
        std.debug.assert(out.len >= len);

        writeU16(out, 0, header.src_port);
        writeU16(out, 2, header.dst_port);
        writeU32(out, 4, header.seq);
        writeU32(out, 8, header.ack);
        const data_offset_words: u16 = @intCast(header_len / 4);
        writeU16(out, 12, (data_offset_words << 12) | header.flags.toInt());
        writeU16(out, 14, header.window);
        writeU16(out, 16, 0); // checksum
        writeU16(out, 18, header.urgent);
        if (options.len > 0) @memcpy(out[min_header_len..][0..options.len], options);
        if (opts_padded > options.len) @memset(out[min_header_len + options.len .. header_len], 0);
        @memcpy(out[header_len..len], payload);
        return len;
    }

    pub fn finishChecksum(out: []u8, len: usize, src: Ipv4, dst: Ipv4) void {
        var sum = ip.pseudoHeaderSum(src, dst, .tcp, @intCast(len));

        var i: usize = 0;
        while (i + 1 < len) : (i += 2) {
            sum += readU16(out, i);
        }
        if (i < len) sum += @as(u32, out[i]) << 8;

        while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
        writeU16(out, 16, @truncate(~sum));
    }

    /// verify the tcp checksum using the ip pseudo header
    pub fn verifyChecksum(bytes: []const u8, src: Ipv4, dst: Ipv4) bool {
        if (bytes.len < min_header_len) return false;

        var sum = ip.pseudoHeaderSum(src, dst, .tcp, @intCast(bytes.len));
        var i: usize = 0;
        while (i + 1 < bytes.len) : (i += 2) {
            sum += readU16(bytes, i);
        }
        if (i < bytes.len) sum += @as(u32, bytes[i]) << 8;

        while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
        return sum == 0xFFFF;
    }

    /// sequence numbers wrap around: `a` is before `b` in the window sense
    pub fn seqBefore(a: u32, b: u32) bool {
        return @as(i32, @bitCast(a -% b)) < 0;
    }

    pub fn seqAfter(a: u32, b: u32) bool {
        return seqBefore(b, a);
    }
};

/// parse `host:port` (IPv4 literal or hostname) used by `tcp://` URIs
pub fn parseHostPort(input: []const u8) !struct {
    host: []const u8,
    port: u16,
} {
    if (input.len == 0) return error.InvalidAddress;
    const colon = std.mem.lastIndexOfScalar(u8, input, ':') orelse
        return error.InvalidAddress;
    const host = input[0..colon];
    const port_text = input[colon + 1 ..];
    if (host.len == 0 or host.len > dns.max_name_len or port_text.len == 0)
        return error.InvalidAddress;
    for (host) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ':') return error.InvalidAddress;
    }
    const port = std.fmt.parseInt(u16, port_text, 10) catch
        return error.InvalidAddress;
    if (port == 0) return error.InvalidAddress;
    return .{ .host = host, .port = port };
}

//

/// socket API between applications and `netd`.
///
/// An open socket is a `caps.Sender` to a per-socket IPC endpoint owned by
/// `netd`; this protocol is spoken on that sender. Data is copied in chunks
/// carried inline by the IPC message (at most `max_chunk` bytes per call).
pub const SocketProtocol = struct {
    pub const max_chunk = 128;

    pub const SendRequest = struct {
        len: u16 = 0,
        data: [max_chunk]u8 = @splat(0),

        pub const Response = abi.Result(u16, sys.ErrorEnum);
        pub const Union = Request;

        pub fn fromSlice(bytes: []const u8) !SendRequest {
            if (bytes.len > max_chunk) return error.InvalidArgument;
            var req: SendRequest = .{};
            @memcpy(req.data[0..bytes.len], bytes);
            req.len = @intCast(bytes.len);
            return req;
        }

        pub fn slice(self: *const SendRequest) []const u8 {
            const len = @min(@as(usize, self.len), max_chunk);
            return self.data[0..len];
        }
    };

    pub const RecvResponse = struct {
        len: u16 = 0,
        eof: bool = false,
        data: [max_chunk]u8 = @splat(0),

        pub fn slice(self: *const RecvResponse) []const u8 {
            const len = @min(@as(usize, self.len), max_chunk);
            return self.data[0..len];
        }
    };

    pub const RecvRequest = struct {
        max_len: u16 = max_chunk,

        pub const Response = abi.Result(RecvResponse, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const CloseRequest = struct {
        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const Request = lpc.Request(&.{
        SendRequest, RecvRequest, CloseRequest,
    });
};

//

test "mac and ipv4 parsing" {
    const mac = try Mac.parse("52:54:00:12:34:56");
    try std.testing.expect(mac.bytes[0] == 0x52 and mac.bytes[5] == 0x56);
    try std.testing.expectError(error.InvalidMac, Mac.parse("52:54:00:12:34"));
    try std.testing.expectError(error.InvalidMac, Mac.parse("52:54:00:12:34:56:78"));

    const ipaddr = try Ipv4.parse("10.0.2.15");
    try std.testing.expect(ipaddr.bytes[0] == 10 and ipaddr.bytes[3] == 15);
    try std.testing.expectError(error.InvalidIp, Ipv4.parse("10.0.2"));
    try std.testing.expectError(error.InvalidIp, Ipv4.parse("10.0.2.256"));
}

test "ethernet round-trip" {
    var buf: [eth.header_len]u8 = undefined;
    const header: eth.Header = .{
        .dst = Mac.broadcast,
        .src = try Mac.parse("52:54:00:12:34:56"),
        .ethertype = .arp,
    };
    eth.write(&buf, header);

    const parsed = try eth.parse(&buf);
    try std.testing.expect(parsed.ethertype == .arp);
    try std.testing.expectEqualSlices(u8, &header.src.bytes, &parsed.src.bytes);
    try std.testing.expect(parsed.dst.isBroadcast());

    try std.testing.expectError(error.Truncated, eth.parse(buf[0..13]));
}

test "arp round-trip" {
    var buf: [arp.packet_len]u8 = undefined;
    const packet: arp.Packet = .{
        .opcode = .request,
        .sender_mac = try Mac.parse("52:54:00:12:34:56"),
        .sender_ip = try Ipv4.parse("10.0.2.15"),
        .target_mac = Mac.zero,
        .target_ip = try Ipv4.parse("10.0.2.2"),
    };
    arp.write(&buf, packet);

    const parsed = try arp.parse(&buf);
    try std.testing.expect(parsed.opcode == .request);
    try std.testing.expectEqualSlices(u8, &packet.sender_ip.bytes, &parsed.sender_ip.bytes);
    try std.testing.expectEqualSlices(u8, &packet.target_ip.bytes, &parsed.target_ip.bytes);
}

test "ipv4 header checksum is valid" {
    var buf: [28]u8 = undefined;
    @memset(&buf, 0);
    const header: ip.Header = .{
        .protocol = .icmp,
        .src = try Ipv4.parse("10.0.2.15"),
        .dst = try Ipv4.parse("10.0.2.2"),
    };
    ip.write(&buf, header, 8);

    // the checksum over the header including the checksum field is zero
    try std.testing.expectEqual(@as(u16, 0), checksum(buf[0..ip.min_header_len]));

    const parsed = try ip.parse(&buf);
    try std.testing.expect(parsed.header.protocol == .icmp);
    try std.testing.expectEqualSlices(u8, &header.src.bytes, &parsed.header.src.bytes);
    try std.testing.expect(parsed.payload.len == 8);
}

test "icmp echo round-trip" {
    var buf: [64]u8 = undefined;
    const len = icmp.writeEcho(&buf, .echo_request, 0x1234, 7, "hello");

    const echo = try icmp.parseEcho(buf[0..len]);
    try std.testing.expect(echo.ty == .echo_request);
    try std.testing.expect(echo.id == 0x1234);
    try std.testing.expect(echo.seq == 7);
    try std.testing.expectEqualStrings("hello", echo.payload);

    // the checksum over the whole message is zero
    try std.testing.expectEqual(@as(u16, 0), checksum(buf[0..len]));
}

test "udp checksum validates" {
    const src = try Ipv4.parse("10.0.2.15");
    const dst = try Ipv4.parse("10.0.2.3");

    var buf: [64]u8 = undefined;
    const payload = "dns query";
    udp.write(&buf, .{
        .src_port = 1000,
        .dst_port = 53,
        .len = 0,
        .checksum = 0,
    }, payload);
    udp.finishChecksum(&buf, payload.len, src, dst);

    const len = udp.header_len + payload.len;
    const parsed = try udp.parse(buf[0..len]);
    try std.testing.expect(parsed.header.checksum != 0);

    // verifying the checksum (including the pseudo header) yields no ones
    var sum = ip.pseudoHeaderSum(src, dst, .udp, @intCast(len));
    var i: usize = 0;
    while (i + 1 < len) : (i += 2) sum += readU16(buf[0..len], i);
    if (i < len) sum += @as(u32, buf[i]) << 8;
    while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
    try std.testing.expectEqual(@as(u32, 0xFFFF), sum);

    try std.testing.expect(udp.verifyChecksum(buf[0..len], src, dst));
    buf[udp.header_len] ^= 0x01;
    try std.testing.expect(!udp.verifyChecksum(buf[0..len], src, dst));
}

test "dhcp discover/request round-trip" {
    const mac = try Mac.parse("52:54:00:12:34:56");
    const requested = try Ipv4.parse("10.0.2.15");
    const server = try Ipv4.parse("10.0.2.2");

    var buf: [dhcp.min_message_len]u8 = undefined;
    const len = try dhcp.write(&buf, .{
        .message_type = .request,
        .xid = 0x1122_3344,
        .client_mac = mac,
        .requested_ip = requested,
        .server_id = server,
    });
    try std.testing.expectEqual(@as(usize, dhcp.min_message_len), len);

    const msg = try dhcp.parse(buf[0..len]);
    try std.testing.expect(msg.op == .request);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), msg.xid);
    try std.testing.expectEqual(@as(u16, 0x8000), msg.flags);
    try std.testing.expectEqualSlices(u8, &mac.bytes, &msg.chaddr.bytes);
    try std.testing.expect(msg.message_type.? == .request);
    try std.testing.expectEqualSlices(u8, &requested.bytes, &msg.requested_ip.?.bytes);
    try std.testing.expectEqualSlices(u8, &server.bytes, &msg.server_id.?.bytes);

    var bad = buf;
    bad[dhcp.cookie_offset] = 0;
    try std.testing.expectError(error.InvalidMagic, dhcp.parse(&bad));
    try std.testing.expectError(error.Truncated, dhcp.parse(buf[0 .. dhcp.options_offset - 1]));
}

test "dhcp reply options parse" {
    var buf: [dhcp.min_message_len]u8 = @splat(0);
    buf[0] = 2; // reply
    buf[1] = 1;
    buf[2] = 6;
    writeU32(&buf, 4, 0xCAFE_BABE);
    writeU32(&buf, dhcp.cookie_offset, 0x6382_5363);
    // yiaddr 10.0.2.15
    buf[16..20].* = .{ 10, 0, 2, 15 };

    var i: usize = dhcp.options_offset;
    const options = [_]struct { code: u8, data: []const u8 }{
        .{ .code = 53, .data = &.{2} }, // offer
        .{ .code = 1, .data = &.{ 255, 255, 255, 0 } },
        .{ .code = 3, .data = &.{ 10, 0, 2, 2 } },
        .{ .code = 6, .data = &.{ 10, 0, 2, 3 } },
        .{ .code = 51, .data = &.{ 0, 0, 0x15, 0x18 } }, // 5400
        .{ .code = 54, .data = &.{ 10, 0, 2, 2 } },
    };
    for (options) |opt| {
        buf[i] = opt.code;
        buf[i + 1] = @intCast(opt.data.len);
        @memcpy(buf[i + 2 ..][0..opt.data.len], opt.data);
        i += 2 + opt.data.len;
    }
    buf[i] = 255;

    const msg = try dhcp.parse(&buf);
    try std.testing.expect(msg.op == .reply);
    try std.testing.expectEqual(@as(u32, 0xCAFE_BABE), msg.xid);
    try std.testing.expect(msg.message_type.? == .offer);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 2, 15 }, &msg.yiaddr.bytes);
    try std.testing.expectEqualSlices(u8, &.{ 255, 255, 255, 0 }, &msg.subnet_mask.?.bytes);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 2, 2 }, &msg.router.?.bytes);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 2, 3 }, &msg.dns.?.bytes);
    try std.testing.expectEqual(@as(u32, 5400), msg.lease_time.?);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 2, 2 }, &msg.server_id.?.bytes);
}

test "dns query encoding and response parsing" {
    var query: [dns.max_message_len]u8 = undefined;
    const len = try dns.writeQuery(&query, 0x1234, "example.com");
    try std.testing.expectEqualStrings(
        &.{
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7,    'e',  'x',  'a',  'm',  'p',  'l',  'e',  3,    'c',  'o',  'm',
            0,    0x00, 0x01, 0x00, 0x01,
        },
        query[0..len],
    );
    try std.testing.expectError(error.InvalidName, dns.writeQuery(&query, 1, "a..b"));
    _ = try dns.writeQuery(&query, 1, "example.com.");

    const response_bytes = [_]u8{
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        7,    'e',  'x',  'a',  'm',  'p',  'l',  'e',  3,    'c',  'o',  'm',
        0,    0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00,
        0x00, 0x01, 0x2C, 0x00, 0x04, 93,   184,  216,  34,
    };
    const resp = try dns.parseResponse(&response_bytes);
    try std.testing.expectEqual(@as(u16, 0x1234), resp.id);
    try std.testing.expect(resp.rcode == .no_error);
    try std.testing.expectEqualSlices(u8, &.{ 93, 184, 216, 34 }, &resp.answer.?.addr.bytes);
    try std.testing.expectEqual(@as(u32, 300), resp.answer.?.ttl);

    // truncated answer is rejected
    try std.testing.expectError(
        error.Truncated,
        dns.parseResponse(response_bytes[0 .. response_bytes.len - 1]),
    );
    // a response with NXDOMAIN has no A answer
    var nx = response_bytes;
    nx[3] = 0x83; // rcode 3
    nx[7] = 0; // ancount 0
    const nx_resp = try dns.parseResponse(nx[0 .. 12 + 18]);
    try std.testing.expect(nx_resp.rcode == .name_error);
    try std.testing.expect(nx_resp.answer == null);
}

test "tcp header round-trip and checksum" {
    const src = try Ipv4.parse("10.0.2.15");
    const dst = try Ipv4.parse("10.0.2.2");

    var buf: [128]u8 = undefined;
    const payload = "GET / HTTP/1.1\r\n\r\n";
    const len = tcp.write(&buf, .{
        .src_port = 49153,
        .dst_port = 80,
        .seq = 0x1234_5678,
        .ack = 0x9ABC_DEF0,
        .flags = .{ .ack = true, .psh = true },
        .window = 8192,
    }, payload);
    try std.testing.expectEqual(tcp.min_header_len + payload.len, len);
    tcp.finishChecksum(&buf, len, src, dst);
    try std.testing.expect(tcp.verifyChecksum(buf[0..len], src, dst));

    const parsed = try tcp.parse(buf[0..len]);
    try std.testing.expectEqual(@as(u16, 49153), parsed.header.src_port);
    try std.testing.expectEqual(@as(u16, 80), parsed.header.dst_port);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), parsed.header.seq);
    try std.testing.expectEqual(@as(u32, 0x9ABC_DEF0), parsed.header.ack);
    try std.testing.expect(parsed.header.flags.ack and parsed.header.flags.psh);
    try std.testing.expectEqual(@as(u16, 8192), parsed.header.window);
    try std.testing.expectEqualStrings(payload, parsed.payload);

    buf[0] ^= 0x01;
    try std.testing.expect(!tcp.verifyChecksum(buf[0..len], src, dst));
}

test "tcp sequence comparison wraps around" {
    try std.testing.expect(tcp.seqBefore(1, 2));
    try std.testing.expect(!tcp.seqBefore(2, 1));
    try std.testing.expect(tcp.seqBefore(0xFFFF_FFFF, 0));
    try std.testing.expect(!tcp.seqBefore(0, 0xFFFF_FFFF));
    try std.testing.expect(tcp.seqAfter(2, 1));
    try std.testing.expect(tcp.seqAfter(0, 0xFFFF_FFFF));
}

test "host:port parsing for tcp URIs" {
    const parsed = try parseHostPort("10.0.2.2:8080");
    try std.testing.expectEqualStrings("10.0.2.2", parsed.host);
    try std.testing.expectEqual(@as(u16, 8080), parsed.port);

    const named = try parseHostPort("example.com:80");
    try std.testing.expectEqualStrings("example.com", named.host);
    try std.testing.expectEqual(@as(u16, 80), named.port);

    try std.testing.expectError(error.InvalidAddress, parseHostPort("example.com"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort(":80"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("example.com:0"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("example.com:http"));
}

test "arp pending table: per-ip dedupe and multi-ip" {
    var t = arp.PendingTable{};
    const a = Ipv4{ .bytes = .{ 10, 0, 2, 2 } };
    const b = Ipv4{ .bytes = .{ 10, 0, 2, 3 } };
    try std.testing.expect(t.shouldSend(a, 100, 50));
    try std.testing.expect(!t.shouldSend(a, 120, 50)); // deduped
    try std.testing.expect(t.shouldSend(a, 160, 50)); // interval passed
    try std.testing.expect(t.shouldSend(b, 161, 50)); // different IP independent
    try std.testing.expect(!t.shouldSend(b, 170, 50));
    t.clear(a);
    try std.testing.expect(t.shouldSend(a, 171, 50)); // cleared
}

test "dns pending table: reserve/reply/saturation" {
    var t = dns.PendingTable{};
    try std.testing.expect(t.reserve(1));
    try std.testing.expect(t.reserve(2));
    try std.testing.expect(t.reserve(3));
    try std.testing.expect(t.reserve(4));
    // saturation
    try std.testing.expect(!t.reserve(5));
    try std.testing.expectEqual(@as(u32, 1), t.saturations);
    // duplicate reserve same id is ok
    try std.testing.expect(t.reserve(2));
    // reply flow
    try std.testing.expect(t.markReplied(2));
    try std.testing.expect(t.takeReply(2));
    try std.testing.expect(!t.takeReply(2));
    // slot was freed, can reserve new
    try std.testing.expect(t.reserve(5));
    t.clear(1);
    try std.testing.expect(!t.markReplied(1));
}

test "arp pending table: bounded slots reuse oldest" {
    var t = arp.PendingTable{};
    const ips = [_]Ipv4{
        .{ .bytes = .{ 1, 0, 0, 1 } },
        .{ .bytes = .{ 1, 0, 0, 2 } },
        .{ .bytes = .{ 1, 0, 0, 3 } },
        .{ .bytes = .{ 1, 0, 0, 4 } },
        .{ .bytes = .{ 1, 0, 0, 5 } },
    };
    for (ips[0..4], 0..) |ip_addr, i| {
        try std.testing.expect(t.shouldSend(ip_addr, @intCast(100 + i), 1000));
    }
    // table full (4 slots), new IP reuses oldest (ip[0], ts 100)
    try std.testing.expect(t.shouldSend(ips[4], 200, 1000));
    // ip[0] was evicted, so it can be sent again (will take a slot)
    try std.testing.expect(t.shouldSend(ips[0], 201, 1000));
}

test "dhcp lease timers" {
    try std.testing.expectEqual(@as(u128, 0), dhcp.renewAtNs(100, 0));
    const a: u128 = 1_000;
    const lease: u32 = 100;
    try std.testing.expectEqual(a + 50 * std.time.ns_per_s, dhcp.renewAtNs(a, lease));
    try std.testing.expectEqual(a + 87 * std.time.ns_per_s + (500 * std.time.ns_per_ms), dhcp.rebindAtNs(a, lease));
    try std.testing.expectEqual(a + 100 * std.time.ns_per_s, dhcp.expireAtNs(a, lease));

    try std.testing.expectEqual(dhcp.LeaseAction.none, dhcp.nextLeaseAction(a, lease, a + 10 * std.time.ns_per_s));
    try std.testing.expectEqual(dhcp.LeaseAction.renew, dhcp.nextLeaseAction(a, lease, a + 50 * std.time.ns_per_s));
    try std.testing.expectEqual(dhcp.LeaseAction.rebind, dhcp.nextLeaseAction(a, lease, a + 88 * std.time.ns_per_s));
    try std.testing.expectEqual(dhcp.LeaseAction.expire, dhcp.nextLeaseAction(a, lease, a + 100 * std.time.ns_per_s));
    try std.testing.expectEqual(dhcp.LeaseAction.none, dhcp.nextLeaseAction(0, lease, a));
}

test "dhcp lease state machine transitions" {
    var m = dhcp.LeaseMachine{};
    const a: u128 = 1_000;
    const lease: u32 = 100;
    const retry: u128 = 10 * std.time.ns_per_s;
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.none, m.tick(a, retry));

    m.onBound(a, lease);
    try std.testing.expectEqual(dhcp.LeaseState.bound, m.state);
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.none, m.tick(a + 10 * std.time.ns_per_s, retry));

    // T1 renew
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.renew, m.tick(a + 50 * std.time.ns_per_s, retry));
    try std.testing.expectEqual(dhcp.LeaseState.renewing, m.state);
    // rate-limited retry (backoff)
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.none, m.tick(a + 55 * std.time.ns_per_s, retry));
    // retry after backoff interval (20s after first attempt)
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.renew, m.tick(a + 70 * std.time.ns_per_s, retry));

    // T2 rebind escalation (resets retry backoff on escalation)
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.rebind, m.tick(a + 88 * std.time.ns_per_s, retry));
    try std.testing.expectEqual(dhcp.LeaseState.rebinding, m.state);

    // expire
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.restart_discover, m.tick(a + 100 * std.time.ns_per_s, retry));
    try std.testing.expectEqual(dhcp.LeaseState.expired, m.state);
}

test "dhcp renew/rebind request encoding" {
    var out: [dhcp.min_message_len]u8 = undefined;
    const len = try dhcp.write(&out, .{
        .message_type = .request,
        .xid = 0x11223344,
        .client_mac = .{ .bytes = .{ 1, 2, 3, 4, 5, 6 } },
        .flags = 0,
        .ciaddr = .{ .bytes = .{ 10, 0, 2, 15 } },
    });
    try std.testing.expectEqual(@as(usize, dhcp.min_message_len), len);
    const msg = try dhcp.parse(out[0..len]);
    try std.testing.expectEqual(dhcp.MessageType.request, msg.message_type.?);
    try std.testing.expectEqual(@as(u32, 0x11223344), msg.xid);
    try std.testing.expect(std.mem.eql(u8, &msg.ciaddr.bytes, &.{ 10, 0, 2, 15 }));
    try std.testing.expect(msg.requested_ip == null);
    try std.testing.expect(msg.server_id == null);
}

test "dhcp lease state machine nak/expire resets" {
    var m = dhcp.LeaseMachine{};
    m.onBound(1000, 100);
    m.onNakOrExpire();
    try std.testing.expectEqual(dhcp.LeaseState.expired, m.state);
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.none, m.tick(2000, 1));
}

test "dhcp lease state machine bound clears renewing" {
    var m = dhcp.LeaseMachine{};
    const a: u128 = 0;
    const lease: u32 = 100;
    m.onBound(a, lease);
    _ = m.tick(a + 50 * std.time.ns_per_s, 1);
    try std.testing.expectEqual(dhcp.LeaseState.renewing, m.state);
    // ACK after renew brings us back to bound
    m.onBound(a + 51 * std.time.ns_per_s, lease);
    try std.testing.expectEqual(dhcp.LeaseState.bound, m.state);
    try std.testing.expectEqual(dhcp.LeaseMachine.Action.none, m.tick(a + 52 * std.time.ns_per_s, 1));
}

test "socket send request helpers" {
    const req = try SocketProtocol.SendRequest.fromSlice("hello");
    try std.testing.expectEqualStrings("hello", req.slice());
    try std.testing.expectError(
        error.InvalidArgument,
        SocketProtocol.SendRequest.fromSlice(&@as([SocketProtocol.max_chunk + 1]u8, @splat(0))),
    );
}

/// maximum ethernet frame carried by the driver/stack rings
pub const max_frame = 1536;

/// item carried by the packet rings shared between a NIC driver and `netd`
pub const FrameData = extern struct {
    len: u16 = 0,
    data: [max_frame]u8 = undefined,
};

/// API between applications and `netd`
pub const NetdProtocol = struct {
    /// open a TCP connection to `host:port` (DNS resolved if needed) and
    /// return the connected socket capability (a per-socket IPC sender)
    pub const Connect = struct {
        host: [dns.max_name_len]u8 = @splat(0),
        host_len: u16 = 0,
        port: u16 = 0,

        pub const Response = abi.Result(caps.Sender, sys.ErrorEnum);
        pub const Union = Request;

        pub fn fromHostPort(host: []const u8, port: u16) !Connect {
            if (host.len == 0 or host.len > dns.max_name_len or port == 0)
                return error.InvalidArgument;
            var req: Connect = .{};
            @memcpy(req.host[0..host.len], host);
            req.host_len = @intCast(host.len);
            req.port = port;
            return req;
        }

        pub fn hostSlice(self: *const Connect) []const u8 {
            const len = @min(@as(usize, self.host_len), self.host.len);
            return self.host[0..len];
        }
    };

    /// listen for inbound TCP connections on `port` and return a listener
    /// capability (a per-listener IPC sender) speaking `ListenerProtocol`
    pub const Listen = struct {
        port: u16 = 0,

        pub const Response = abi.Result(caps.Sender, sys.ErrorEnum);
        pub const Union = Request;
    };

    /// send ICMP echo requests and wait for the replies
    pub const Ping = struct {
        dst: Ipv4,
        count: u16,

        pub const Response = abi.Result(PingResult, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const PingResult = struct {
        sent: u16,
        received: u16,
    };

    /// resolve a host name to an IPv4 address via the configured DNS server
    pub const Resolve = struct {
        name: [dns.max_name_len]u8 = @splat(0),
        name_len: u16 = 0,

        pub const Response = abi.Result(Ipv4, sys.ErrorEnum);
        pub const Union = Request;

        pub fn fromName(name: []const u8) !Resolve {
            if (name.len == 0 or name.len > dns.max_name_len) return error.InvalidName;
            var req: Resolve = .{};
            @memcpy(req.name[0..name.len], name);
            req.name_len = @intCast(name.len);
            return req;
        }

        pub fn nameSlice(self: *const Resolve) []const u8 {
            const len = @min(@as(usize, self.name_len), self.name.len);
            return self.name[0..len];
        }
    };

    pub const InfoResponse = struct {
        mac: Mac,
        ip: Ipv4,
        subnet_mask: Ipv4,
        gateway: Ipv4,
        dns: Ipv4,
        lease_secs: u32,
        leased: bool,
        ready: bool,
    };

    /// current network configuration (lease or static fallback)
    pub const Info = struct {
        pub const Response = abi.Result(InfoResponse, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const Request = lpc.Request(&.{
        Connect,
        Ping,
        Resolve,
        Info,
        Listen,
    });
};

/// API between applications and a listening TCP endpoint returned by
/// `NetdProtocol.Listen`. `Accept` waits for the next inbound connection and
/// returns a connected socket capability speaking `SocketProtocol`.
/// `AcceptTimeout` is the same but returns `timed_out` after `timeout_ms`.
pub const ListenerProtocol = struct {
    pub const Accept = struct {
        pub const Response = abi.Result(caps.Sender, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const AcceptTimeout = struct {
        timeout_ms: u32 = 0,

        pub const Response = abi.Result(caps.Sender, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const CloseRequest = struct {
        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const Request = lpc.Request(&.{
        Accept,
        AcceptTimeout,
        CloseRequest,
    });
};

/// device protocol between a NIC driver server and the protocol stack (`netd`)
///
/// `netd` owns the two packet rings (one per direction, in shared memory) and
/// asks the driver to bind them to the NIC. The driver still owns the hardware
/// descriptor rings and the DMA buffers, and moves frames between those and
/// the shared rings.
pub const DeviceProtocol = struct {
    /// netd -> driver: bind the NIC to the shared packet rings
    pub const Setup = struct {
        /// driver -> netd frames
        rx: abi.ring.SharedRing,
        /// netd -> driver frames
        tx: abi.ring.SharedRing,

        pub const Response = abi.Result(SetupResponse, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const SetupResponse = struct {
        mac: Mac,
    };

    pub const Request = lpc.Request(&.{
        Setup,
    });
};

test "net parsers reject random input without panicking" {
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const random = prng.random();
    var buf: [256]u8 = undefined;

    for (0..4000) |_| {
        const len = random.uintLessThan(usize, buf.len + 1);
        random.bytes(buf[0..len]);
        const slice = buf[0..len];

        _ = Mac.parse(slice) catch {};
        _ = Ipv4.parse(slice) catch {};
        _ = eth.parse(slice) catch {};
        _ = arp.parse(slice) catch {};
        _ = ip.parse(slice) catch {};
        _ = icmp.parseEcho(slice) catch {};
        _ = udp.parse(slice) catch {};
        _ = tcp.parse(slice) catch {};
        _ = dns.parseResponse(slice) catch {};
        _ = dhcp.parse(slice) catch {};
        _ = checksum(slice);

        // exercise query builder with random but bounded input
        const max_name = @min(slice.len, dns.max_name_len);
        if (max_name > 0) {
            const name_len = random.uintLessThan(usize, max_name);
            var qbuf: [dns.max_message_len]u8 = undefined;
            _ = dns.writeQuery(&qbuf, 0x1234, slice[0..name_len]) catch {};
        }
    }
}

test "tcp server handshake flag cases" {
    const syn = tcp.Flags{ .syn = true };
    try std.testing.expect(syn.syn and !syn.ack and !syn.rst);

    const syn_ack = tcp.Flags{ .syn = true, .ack = true };
    try std.testing.expect(syn_ack.syn and syn_ack.ack);

    const ack = tcp.Flags{ .ack = true };
    try std.testing.expect(ack.ack and !ack.syn and !ack.fin);

    const rst = tcp.Flags{ .rst = true };
    try std.testing.expect(rst.rst and !rst.ack);

    const fin_ack = tcp.Flags{ .fin = true, .ack = true };
    try std.testing.expect(fin_ack.fin and fin_ack.ack);
}

test "tcp passive handshake sequence arithmetic" {
    const client_isn: u32 = 1000;
    const server_isn: u32 = 5000;
    const syn_rcv_nxt = client_isn +% 1;
    const syn_ack_seq = server_isn;
    const syn_ack_next = server_isn +% 1;
    try std.testing.expectEqual(@as(u32, 1001), syn_rcv_nxt);
    try std.testing.expectEqual(@as(u32, 5000), syn_ack_seq);
    try std.testing.expectEqual(@as(u32, 5001), syn_ack_next);
    // ACK completing handshake must ack server SYN
    try std.testing.expect(tcp.seqBefore(server_isn, syn_ack_next) or syn_ack_next == server_isn);
}

test "listener protocol request types are distinct" {
    const listen = NetdProtocol.Listen{ .port = 8080 };
    try std.testing.expectEqual(@as(u16, 8080), listen.port);
    const accept: ListenerProtocol.Accept = .{};
    _ = accept;
    const close: ListenerProtocol.CloseRequest = .{};
    _ = close;
}

test "net parsers reject truncated headers" {
    var frame: [96]u8 = @splat(0);
    // valid-looking ethertype/lengths but truncated
    for (0..frame.len) |n| {
        _ = eth.parse(frame[0..n]) catch {};
        _ = arp.parse(frame[0..n]) catch {};
        _ = ip.parse(frame[0..n]) catch {};
        _ = icmp.parseEcho(frame[0..n]) catch {};
        _ = udp.parse(frame[0..n]) catch {};
        _ = tcp.parse(frame[0..n]) catch {};
        _ = dhcp.parse(frame[0..n]) catch {};
        _ = dns.parseResponse(frame[0..n]) catch {};
    }
}
