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
            .payload = bytes[data_offset..],
        };
    }

    pub fn write(out: []u8, header: Header, payload: []const u8) usize {
        const len = min_header_len + payload.len;
        std.debug.assert(out.len >= len);

        writeU16(out, 0, header.src_port);
        writeU16(out, 2, header.dst_port);
        writeU32(out, 4, header.seq);
        writeU32(out, 8, header.ack);
        out[12] = 5 << 4; // data offset, reserved
        writeU16(out, 12, (5 << 12) | header.flags.toInt());
        writeU16(out, 14, header.window);
        writeU16(out, 16, 0); // checksum
        writeU16(out, 18, header.urgent);
        @memcpy(out[min_header_len..len], payload);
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

    /// sequence numbers wrap around: `a` is before `b` in the window sense
    pub fn seqBefore(a: u32, b: u32) bool {
        return @as(i32, @bitCast(a -% b)) < 0;
    }
};

//

/// socket API between applications and `netd`
pub const SocketProtocol = struct {
    pub const SocketType = enum(u8) {
        stream,
        dgram,
    };

    pub const SocketRequest = struct {
        ty: SocketType,

        pub const Response = abi.Result(caps.Handle, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const ConnectRequest = struct {
        socket: caps.Handle,
        addr: Address,

        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const BindRequest = struct {
        socket: caps.Handle,
        addr: Address,

        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const ListenRequest = struct {
        socket: caps.Handle,
        backlog: u16,

        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const AcceptRequest = struct {
        socket: caps.Handle,

        pub const Response = abi.Result(caps.Handle, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const SendRequest = struct {
        socket: caps.Handle,
        data: abi.ring.SharedRing,

        pub const Response = abi.Result(usize, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const RecvRequest = struct {
        socket: caps.Handle,
        data: abi.ring.SharedRing,

        pub const Response = abi.Result(usize, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const CloseRequest = struct {
        socket: caps.Handle,

        pub const Response = abi.Result(void, sys.ErrorEnum);
        pub const Union = Request;
    };

    pub const Request = lpc.Request(&.{
        SocketRequest, ConnectRequest, BindRequest, ListenRequest,
        AcceptRequest, SendRequest,    RecvRequest, CloseRequest,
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
}

test "tcp sequence comparison wraps around" {
    try std.testing.expect(tcp.seqBefore(1, 2));
    try std.testing.expect(!tcp.seqBefore(2, 1));
    try std.testing.expect(tcp.seqBefore(0xFFFF_FFFF, 0));
    try std.testing.expect(!tcp.seqBefore(0, 0xFFFF_FFFF));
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

    pub const Request = lpc.Request(&.{
        Ping,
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
