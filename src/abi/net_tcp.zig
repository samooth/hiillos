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
    reset: bool = false,
    accept: bool = false,
    accept_data: bool = false,
    data_len: u16 = 0,
    data_fin: bool = false,
    next: State,
};

pub fn isValidSyn(flags: net.tcp.Flags) bool {
    return flags.syn and !flags.ack and !flags.rst and !flags.fin;
}

pub fn ackAcceptable(snd_una: u32, snd_nxt: u32, ack: u32) bool {
    return (net.tcp.seqBefore(snd_una, ack) or ack == snd_una) and
        !net.tcp.seqBefore(snd_nxt, ack);
}

/// Pure decision for a passive socket in SYN_RECEIVED state.
pub fn onPassiveSegment(
    flags: net.tcp.Flags,
    seq: u32,
    ack: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    payload_len: usize,
) Action {
    if (flags.rst) return .{ .reset = true, .next = .closed };

    if (flags.syn and !flags.ack) {
        return .{ .send_syn_ack = true, .next = .syn_received };
    }

    if (!flags.ack) return .{ .next = .syn_received };
    if (ack != snd_nxt) return .{ .next = .syn_received };

    if (flags.fin) {
        if (seq +% @as(u32, @intCast(payload_len)) == rcv_nxt) {
            return .{
                .accept = true,
                .send_ack = true,
                .data_fin = true,
                .accept_data = payload_len > 0,
                .data_len = @intCast(@min(payload_len, std.math.maxInt(u16))),
                .next = .close_wait,
            };
        }
        return .{ .accept = true, .next = .established };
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
        return .{ .accept = true, .next = .established };
    }

    return .{ .accept = true, .next = .established };
}

pub const EstabAction = struct {
    send_ack: bool = false,
    send_rst: bool = false,
    reset: bool = false,
    accept_data: bool = false,
    data_len: u16 = 0,
    ack_data: bool = false,
    fin: bool = false,
    next: State,
};

/// Simplified decision for synchronized states.
pub fn onEstablishedSegment(
    state: State,
    flags: net.tcp.Flags,
    seq: u32,
    ack: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    payload_len: usize,
    recv_space: usize,
) EstabAction {
    if (flags.rst) return .{ .reset = true, .next = .closed };

    // only exact in-order segment accepted (simplified)
    if (seq != rcv_nxt) return .{ .send_ack = true, .next = state };

    var next = state;
    var fin = false;
    var accept_data = false;
    var data_len: u16 = 0;
    var need_ack = false;

    if (flags.ack and ackAcceptable(snd_una, snd_nxt, ack)) {
        if (state == .fin_wait_1 and ack == snd_nxt) next = .fin_wait_2;
        if (state == .last_ack and ack == snd_nxt) return .{ .next = .closed };
    }

    if (payload_len > 0) {
        const take = @min(recv_space, payload_len);
        if (take > 0) {
            accept_data = true;
            data_len = @intCast(@min(take, std.math.maxInt(u16)));
            need_ack = true;
        } else {
            need_ack = true; // window full
        }
    }

    if (flags.fin) {
        fin = true;
        need_ack = true;
        next = switch (state) {
            .established => .close_wait,
            .fin_wait_1 => if (flags.ack and ack == snd_nxt) .closed else .last_ack,
            .fin_wait_2 => .closed,
            .close_wait, .last_ack => next,
            else => next,
        };
    }

    return .{
        .send_ack = need_ack,
        .accept_data = accept_data,
        .data_len = data_len,
        .ack_data = accept_data,
        .fin = fin,
        .next = next,
    };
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

test "established: rst resets" {
    const a = onEstablishedSegment(.established, .{ .rst = true }, 1, 0, 0, 0, 1, 0, 100);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "established: in-order data acked" {
    const a = onEstablishedSegment(.established, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(u16, 3), a.data_len);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "established: out-of-order data not accepted" {
    const a = onEstablishedSegment(.established, .{ .ack = true, .psh = true }, 11, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(a.send_ack);
}

test "established: fin moves to close_wait" {
    const a = onEstablishedSegment(.established, .{ .ack = true, .fin = true }, 10, 5, 1, 5, 10, 0, 100);
    try std.testing.expect(a.fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "fin_wait_1: ack of fin moves to fin_wait_2" {
    const a = onEstablishedSegment(.fin_wait_1, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expectEqual(State.fin_wait_2, a.next);
}

test "fin_wait_1: fin+ack of fin closes" {
    const a = onEstablishedSegment(.fin_wait_1, .{ .ack = true, .fin = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expectEqual(State.closed, a.next);
}

test "fin_wait_2: fin closes" {
    const a = onEstablishedSegment(.fin_wait_2, .{ .ack = true, .fin = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.fin);
    try std.testing.expectEqual(State.closed, a.next);
}

test "last_ack: ack of fin closes" {
    const a = onEstablishedSegment(.last_ack, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expectEqual(State.closed, a.next);
}

test "last_ack: rst resets" {
    const a = onEstablishedSegment(.last_ack, .{ .rst = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "close_wait: rst resets" {
    const a = onEstablishedSegment(.close_wait, .{ .rst = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "close_wait: in-order data still acked" {
    const a = onEstablishedSegment(.close_wait, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 4, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "established: window full data triggers ack without accept" {
    const a = onEstablishedSegment(.established, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 4, 0);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "established: fin with data" {
    const a = onEstablishedSegment(.established, .{ .ack = true, .psh = true, .fin = true }, 10, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expect(a.fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "fin_wait_1: fin without ack moves to last_ack (simplified)" {
    const a = onEstablishedSegment(.fin_wait_1, .{ .ack = true, .fin = true }, 10, 5, 5, 6, 10, 0, 100);
    // ack is 5, snd_nxt is 6 => not acking our FIN
    try std.testing.expectEqual(State.last_ack, a.next);
}
