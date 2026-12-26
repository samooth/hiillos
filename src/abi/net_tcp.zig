const std = @import("std");
const net = @import("net.zig");

pub const State = enum(u8) {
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

pub const Action = struct {
    send_syn_ack: bool = false,
    send_ack: bool = false,
    send_rst: bool = false,
    send_fin_ack: bool = false,
    reset: bool = false,
    accept: bool = false,
    accept_data: bool = false,
    data_len: u16 = 0,
    data_fin: bool = false,
    next: State,
};

/// Pure decision for a passive socket in SYN_RECEIVED state.
/// `ack` is the incoming segment ACK; `snd_nxt` is the server's snd_nxt (ISN+1).
pub fn onPassiveSegment(
    flags: net.tcp.Flags,
    seq: u32,
    ack: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    payload_len: usize,
) Action {
    if (flags.rst) return .{ .reset = true, .next = .closed };

    // retransmitted SYN
    if (flags.syn and !flags.ack) {
        return .{ .send_syn_ack = true, .next = .syn_received };
    }

    if (!flags.ack) return .{ .next = .syn_received };

    // ACK must acknowledge our SYN
    if (ack != snd_nxt) return .{ .next = .syn_received };

    // valid handshake completion
    if (flags.fin) {
        // FIN piggybacked on handshake ACK: accept then move to close_wait
        if (seq +% @as(u32, @intCast(payload_len)) == rcv_nxt) {
            return .{
                .accept = true,
                .send_ack = true,
                .data_fin = payload_len > 0,
                .accept_data = payload_len > 0,
                .data_len = @intCast(@min(payload_len, std.math.maxInt(u16))),
                .next = .close_wait,
            };
        }
        return .{ .accept = true, .next = .established, .accept_data = false };
    }

    if (payload_len > 0) {
        if (seq == rcv_nxt) {
            return .{
                .accept = true,
                .accept_data = true,
                .data_len = @intCast(@min(payload_len, std.math.maxInt(u16))),
                .send_ack = true,
                .next = .established,
            };
        }
        // out of order data piggybacked on handshake ACK: accept but don't consume
        return .{ .accept = true, .next = .established };
    }

    return .{ .accept = true, .next = .established };
}

/// Whether an ACK is acceptable for synchronized states (RFC 9293 simplified).
pub fn ackAcceptable(snd_una: u32, snd_nxt: u32, ack: u32) bool {
    return (net.tcp.seqBefore(snd_una, ack) or ack == snd_una) and
        !net.tcp.seqBefore(snd_nxt, ack);
}

/// Passive open input sanity for a new SYN.
pub fn isValidSyn(flags: net.tcp.Flags) bool {
    return flags.syn and !flags.ack and !flags.rst and !flags.fin;
}

test "isValidSyn" {
    try std.testing.expect(isValidSyn(.{ .syn = true }));
    try std.testing.expect(!isValidSyn(.{ .syn = true, .ack = true }));
    try std.testing.expect(!isValidSyn(.{ .syn = true, .rst = true }));
    try std.testing.expect(!isValidSyn(.{ .ack = true }));
    try std.testing.expect(!isValidSyn(.{ .fin = true, .syn = true }));
}

test "ackAcceptable normal and boundaries" {
    try std.testing.expect(ackAcceptable(100, 200, 100));
    try std.testing.expect(ackAcceptable(100, 200, 150));
    try std.testing.expect(ackAcceptable(100, 200, 200));
    try std.testing.expect(!ackAcceptable(100, 200, 99));
    try std.testing.expect(!ackAcceptable(100, 200, 201));
}

test "ackAcceptable wraparound" {
    const una: u32 = std.math.maxInt(u32) - 2;
    const nxt: u32 = 3;
    try std.testing.expect(ackAcceptable(una, nxt, una));
    try std.testing.expect(ackAcceptable(una, nxt, 0));
    try std.testing.expect(ackAcceptable(una, nxt, nxt));
    try std.testing.expect(!ackAcceptable(una, nxt, 4));
}

test "passive syn_received: rst resets" {
    const a = onPassiveSegment(.{ .rst = true }, 0, 0, 101, 501, 0);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "passive syn_received: duplicate syn resends syn-ack" {
    const a = onPassiveSegment(.{ .syn = true }, 500, 0, 101, 501, 0);
    try std.testing.expect(a.send_syn_ack);
    try std.testing.expect(!a.accept);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: valid ack completes handshake" {
    const a = onPassiveSegment(.{ .ack = true }, 501, 101, 101, 501, 0);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.reset);
    try std.testing.expect(!a.send_syn_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: wrong ack ignored" {
    const a = onPassiveSegment(.{ .ack = true }, 501, 999, 101, 501, 0);
    try std.testing.expect(!a.accept);
    try std.testing.expect(!a.reset);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: no-ack non-syn ignored" {
    const a = onPassiveSegment(.{}, 501, 0, 101, 501, 0);
    try std.testing.expect(!a.accept);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: ack with in-order data" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true }, 501, 101, 101, 501, 5);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(@as(u16, 5), a.data_len);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: ack with out-of-order data is not consumed" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true }, 999, 101, 101, 501, 5);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(!a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: fin piggyback on handshake ack" {
    const a = onPassiveSegment(.{ .ack = true, .fin = true }, 501, 101, 101, 501, 0);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}
