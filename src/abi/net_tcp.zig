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
    time_wait,
};

/// Passive handshake timeout and SYN-ACK retransmission policy.
pub const syn_ack_retransmit_interval_ns: u128 = 1 * std.time.ns_per_s;
pub const syn_received_timeout_ns: u128 = 10 * std.time.ns_per_s;
pub const syn_ack_max_retries: u8 = 5;

/// Active/data retransmission policy (stop-and-wait, minimal).
pub const data_retransmit_interval_ns: u128 = 500 * std.time.ns_per_ms;
pub const data_max_retries: u8 = 6;
pub const time_wait_ns: u128 = 2 * std.time.ns_per_s;
pub const default_mss: usize = 1200;

pub fn sendWindowLen(peer_window: u16, peer_mss: u16, pending_len: usize) usize {
    const wnd: usize = peer_window;
    const mss: usize = @max(@as(usize, 1), peer_mss);
    return @min(@min(wnd, mss), pending_len);
}

pub const SendSlot = struct {
    valid: bool = false,
    seq: u32 = 0,
    len: u16 = 0,
    flags: net.tcp.Flags = .{},
    sent_ns: u128 = 0,
    retries: u8 = 0,
};

pub const SendQueue = struct {
    slots: [2]SendSlot = @splat(.{}),

    pub fn inflight(self: *const SendQueue) usize {
        var n: usize = 0;
        for (self.slots) |s| if (s.valid) {
            n += 1;
        };
        return n;
    }

    pub fn push(self: *SendQueue, slot: SendSlot) bool {
        for (&self.slots) |*s| {
            if (!s.valid) {
                s.* = slot;
                s.valid = true;
                return true;
            }
        }
        return false;
    }

    pub fn ackThrough(self: *SendQueue, snd_una: u32) usize {
        var acked: usize = 0;
        for (&self.slots) |*s| {
            if (!s.valid) continue;
            const end = s.seq +% @as(u32, s.len) +% @as(u32, @intFromBool(s.flags.syn or s.flags.fin));
            // fully acked when end <= snd_una in seq space
            if (end == snd_una or !net.tcp.seqBefore(snd_una, end)) {
                s.valid = false;
                acked += 1;
            }
        }
        return acked;
    }
};

pub fn sendAllowed(snd_una: u32, snd_nxt: u32, peer_window: u16, peer_mss: u16, queued_len: usize) usize {
    const inflight: u32 = snd_nxt -% snd_una;
    const wnd: usize = peer_window;
    if (wnd <= inflight) return 0;
    const avail = wnd - @as(usize, inflight);
    return @min(@min(avail, @max(@as(usize, 1), @as(usize, peer_mss))), queued_len);
}

pub fn writeMssOption(out: *[4]u8, mss: u16) []const u8 {
    out[0] = 2;
    out[1] = 4;
    out[2] = @intCast(mss >> 8);
    out[3] = @truncate(mss);
    return out[0..4];
}

pub fn parseMssOption(options: []const u8) ?u16 {
    var i: usize = 0;
    while (i < options.len) {
        const kind = options[i];
        if (kind == 0) break; // EOL
        if (kind == 1) { // NOP
            i += 1;
            continue;
        }
        if (i + 1 >= options.len) break;
        const len = options[i + 1];
        if (len < 2 or i + len > options.len) break;
        if (kind == 2 and len == 4) {
            return (@as(u16, options[i + 2]) << 8) | options[i + 3];
        }
        i += len;
    }
    return null;
}

pub const RetransmitAction = enum {
    none,
    retransmit,
    give_up,
};

pub fn retransmitAction(
    now: u128,
    last_sent: u128,
    retries: u8,
    interval_ns: u128,
    max_retries: u8,
) RetransmitAction {
    if (last_sent == 0) return .none;
    if (now -% last_sent < interval_ns) return .none;
    if (retries >= max_retries) return .give_up;
    return .retransmit;
}

pub fn shouldEnterTimeWait(state: State) bool {
    return state == .time_wait;
}

pub fn shouldExpireTimeWait(now: u128, entered_ns: u128) bool {
    return entered_ns != 0 and now -% entered_ns >= time_wait_ns;
}

pub fn rtoBackoffNs(base_interval_ns: u128, retries: u8) u128 {
    // Exponential backoff (cap at 8x) for simple RTO behavior.
    const shift: u3 = @intCast(@min(@as(u8, retries), @as(u8, 3)));
    return base_interval_ns * (@as(u128, 1) << shift);
}

pub const Congestion = struct {
    cwnd: u32 = default_mss,
    ssthresh: u32 = 64 * 1024,

    pub fn onAck(self: *Congestion, mss: u16) void {
        const m = @max(@as(u32, 1), @as(u32, mss));
        if (self.cwnd < self.ssthresh) {
            // slow start
            self.cwnd = @min(self.cwnd +| m, 256 * 1024);
        } else {
            // congestion avoidance (additive increase)
            const inc = @max(@as(u32, 1), (m * m) / @max(self.cwnd, 1));
            self.cwnd = @min(self.cwnd +| inc, 256 * 1024);
        }
    }

    pub fn onLoss(self: *Congestion, mss: u16) void {
        const m = @max(@as(u32, 1), @as(u32, mss));
        self.ssthresh = @max(self.cwnd / 2, 2 * m);
        self.cwnd = @max(m, self.ssthresh);
    }

    pub fn window(self: *const Congestion) u32 {
        return self.cwnd;
    }
};

pub const Rto = struct {
    srtt_ns: ?u128 = null,
    rttvar_ns: u128 = 0,
    rto_ns: u128 = data_retransmit_interval_ns,

    pub const min_rto_ns: u128 = 200 * std.time.ns_per_ms;
    pub const max_rto_ns: u128 = 4 * std.time.ns_per_s;

    pub fn current(self: Rto) u128 {
        return std.math.clamp(self.rto_ns, min_rto_ns, max_rto_ns);
    }

    /// Sample RTT from a non-retransmitted segment. Uses Jacobson/Karels-lite.
    pub fn sample(self: *Rto, rtt_ns: u128) void {
        const rtt = @max(rtt_ns, @as(u128, 1));
        if (self.srtt_ns) |srtt| {
            // RTTVAR = (3*RTTVAR + |SRTT-RTT|) / 4
            const diff = if (srtt > rtt) srtt - rtt else rtt - srtt;
            self.rttvar_ns = (3 * self.rttvar_ns + diff) / 4;
            // SRTT = (7*SRTT + RTT) / 8
            self.srtt_ns = (7 * srtt + rtt) / 8;
        } else {
            self.srtt_ns = rtt;
            self.rttvar_ns = rtt / 2;
        }
        const srtt = self.srtt_ns.?;
        const rto = srtt + @max(@as(u128, 1) * std.time.ns_per_ms, 4 * self.rttvar_ns);
        self.rto_ns = std.math.clamp(rto, min_rto_ns, max_rto_ns);
    }

    pub fn backoff(self: *Rto) void {
        self.rto_ns = std.math.clamp(self.rto_ns * 2, min_rto_ns, max_rto_ns);
    }
};

pub fn isValidSyn(flags: net.tcp.Flags) bool {
    return flags.syn and !flags.ack and !flags.rst and !flags.fin;
}

/// RFC 9293 acceptable ACK test: snd_una <= ack <= snd_nxt (mod 2^32).
pub fn ackAcceptable(snd_una: u32, snd_nxt: u32, ack: u32) bool {
    return (net.tcp.seqBefore(snd_una, ack) or ack == snd_una) and
        !net.tcp.seqBefore(snd_nxt, ack);
}

/// Sequence number inside receive window [rcv_nxt, rcv_nxt + window).
/// A zero window only accepts exactly rcv_nxt.
pub fn seqInWindow(seq: u32, rcv_nxt: u32, window: u32) bool {
    if (window == 0) return seq == rcv_nxt;
    return (seq -% rcv_nxt) < window;
}

/// One-segment OOO acceptance: only the next expected seq is accepted now,
/// but a single future in-window segment can be buffered by caller.
pub const TrimmedOoo = struct {
    seq: u32,
    off: usize,
    len: usize,
    fin: bool,
};

pub const OooSlot = struct {
    valid: bool = false,
    seq: u32 = 0,
    len: u16 = 0,
    fin: bool = false,
    data: [default_mss]u8 = @splat(0),
};

pub fn storeOoo(slots: []OooSlot, seq: u32, payload: []const u8, fin: bool) bool {
    const n: u16 = @intCast(@min(payload.len, default_mss));
    const end = seq +% @as(u32, n);

    // duplicate/contained or overlap-merge into existing slot when contiguous
    for (slots) |*slot| {
        if (!slot.valid) continue;
        const slot_end = slot.seq +% @as(u32, slot.len);
        if (seq == slot.seq) return true; // duplicate start
        // contiguous append: existing ends where new starts
        if (slot_end == seq) {
            const can_add = @min(@as(usize, n), slot.data.len - @as(usize, slot.len));
            if (can_add > 0) {
                @memcpy(slot.data[@as(usize, slot.len)..][0..can_add], payload[0..can_add]);
                slot.len +%= @intCast(can_add);
            }
            if (fin and can_add == n) slot.fin = true;
            return true;
        }
        // contiguous prepend: new ends where existing starts
        if (end == slot.seq) {
            const total = @as(usize, n) + @as(usize, slot.len);
            if (total <= slot.data.len) {
                // shift existing right
                var j: usize = @as(usize, slot.len);
                while (j > 0) {
                    j -= 1;
                    slot.data[@as(usize, n) + j] = slot.data[j];
                }
                @memcpy(slot.data[0..n], payload[0..n]);
                slot.seq = seq;
                slot.len = @intCast(total);
                // keep existing fin (it was at end)
                return true;
            }
        }
    }

    var free: ?*OooSlot = null;
    for (slots) |*slot| {
        if (!slot.valid) {
            free = slot;
            break;
        }
    }
    const s = free orelse return false;
    s.* = .{};
    s.valid = true;
    s.seq = seq;
    s.len = n;
    s.fin = fin and s.len == @as(u16, @intCast(@min(payload.len, default_mss)));
    @memcpy(s.data[0..s.len], payload[0..s.len]);
    return true;
}

pub fn takeOooInOrder(slots: []OooSlot, rcv_nxt: u32) ?*OooSlot {
    for (slots) |*slot| {
        if (slot.valid and slot.seq == rcv_nxt) return slot;
    }
    return null;
}

pub fn trimOoo(seq: u32, payload_len: usize, fin: bool, rcv_nxt: u32, window: u32) ?TrimmedOoo {
    if (window == 0) return null;
    // no overlap with window [rcv_nxt, rcv_nxt+window)
    if (!seqInWindow(seq, rcv_nxt, window) and seq != rcv_nxt) {
        // seq may be before rcv_nxt but segment may extend into window
        if (!net.tcp.seqBefore(seq, rcv_nxt)) return null;
    }
    // if entirely before rcv_nxt
    if (net.tcp.seqBefore(seq, rcv_nxt) or seq == rcv_nxt) {
        const already: u32 = rcv_nxt -% seq;
        if (already >= @as(u32, @intCast(@min(payload_len, std.math.maxInt(u32))))) return null;
        const off: usize = @intCast(already);
        const remaining: usize = payload_len - off;
        const win_off: u32 = 0;
        _ = win_off;
        const max_len: usize = @intCast(window);
        const len = @min(remaining, max_len);
        if (len == 0) return null;
        return .{ .seq = rcv_nxt, .off = off, .len = len, .fin = fin and (off + len == payload_len) };
    }
    // seq after rcv_nxt
    const off_w: u32 = seq -% rcv_nxt;
    if (off_w >= window) return null;
    const max_len: usize = @intCast(window - off_w);
    const len = @min(payload_len, max_len);
    if (len == 0) return null;
    return .{ .seq = seq, .off = 0, .len = len, .fin = fin and (len == payload_len) };
}

pub fn canBufferOoo(seq: u32, rcv_nxt: u32, window: u32, payload_len: usize) bool {
    if (seq == rcv_nxt) return false;
    if (!seqInWindow(seq, rcv_nxt, window)) return false;
    // must fit fully in window
    const off: u32 = seq -% rcv_nxt;
    const end: u32 = off +% @as(u32, @intCast(@min(payload_len, std.math.maxInt(u32))));
    return end <= window;
}

pub fn isStale(now: u128, since: u128, timeout_ns: u128) bool {
    return since != 0 and now -% since > timeout_ns;
}

pub fn shouldRetransmitSynAck(
    now: u128,
    last_sent: u128,
    retries: u8,
    interval_ns: u128,
    max_retries: u8,
) bool {
    return retries < max_retries and now -% last_sent >= interval_ns;
}

pub const PassiveAction = struct {
    send_syn_ack: bool = false,
    reset: bool = false,
    accept: bool = false,
    accept_data: bool = false,
    data_len: usize = 0,
    accept_fin: bool = false,
    send_ack: bool = false,
    next: State,
};

/// Pure decision for a passive socket in SYN_RECEIVED state.
/// `snd_nxt` is the server's next sequence number (ISN + 1).
pub fn onPassiveSegment(
    flags: net.tcp.Flags,
    seq: u32,
    ack: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    payload_len: usize,
    recv_space: usize,
) PassiveAction {
    const window: u32 = @intCast(@min(recv_space, @as(usize, std.math.maxInt(u32))));

    if (flags.rst) {
        if (seqInWindow(seq, rcv_nxt, window)) {
            return .{ .reset = true, .next = .closed };
        }
        return .{ .next = .syn_received };
    }

    if (flags.syn) {
        if (!flags.ack and !flags.fin) {
            return .{ .send_syn_ack = true, .next = .syn_received };
        }
        return .{ .next = .syn_received };
    }

    if (!flags.ack) return .{ .next = .syn_received };
    if (ack != snd_nxt) return .{ .next = .syn_received };

    var action: PassiveAction = .{ .accept = true, .next = .established };

    if (payload_len > 0) {
        action.send_ack = true;
        if (seq == rcv_nxt) {
            const take = @min(recv_space, payload_len);
            if (take > 0) {
                action.accept_data = true;
                action.data_len = take;
            }
        }
    }

    if (flags.fin) {
        const fin_in_order = if (payload_len == 0)
            seq == rcv_nxt
        else
            seq == rcv_nxt and action.data_len == payload_len;
        if (fin_in_order) {
            action.accept_fin = true;
            action.send_ack = true;
            action.next = .close_wait;
        } else {
            action.send_ack = true;
        }
    }

    return action;
}

pub const SegmentAction = struct {
    send_ack: bool = false,
    reset: bool = false,
    accepted_ack: bool = false,
    accept_data: bool = false,
    data_len: usize = 0,
    accept_fin: bool = false,
    next: State,
};

/// Pure decision for synchronized states (ESTABLISHED, CLOSE_WAIT,
/// FIN_WAIT_1/2, LAST_ACK). The caller applies data/fin/buffer updates and
/// transitions to `next`.
pub fn onSynchronizedSegment(
    state: State,
    flags: net.tcp.Flags,
    seq: u32,
    ack: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    payload_len: usize,
    recv_space: usize,
) SegmentAction {
    switch (state) {
        .established, .close_wait, .fin_wait_1, .fin_wait_2, .last_ack, .time_wait => {},
        else => return .{ .next = state },
    }

    const window: u32 = @intCast(@min(recv_space, @as(usize, std.math.maxInt(u32))));

    if (flags.rst) {
        if (seqInWindow(seq, rcv_nxt, window)) {
            return .{ .reset = true, .next = .closed };
        }
        return .{ .next = state };
    }

    // Only exact in-order segments are accepted (simplified stop-and-wait).
    if (seq != rcv_nxt) {
        return .{ .send_ack = true, .next = state };
    }

    var next = state;
    var accepted_ack = false;

    if (flags.ack and ackAcceptable(snd_una, snd_nxt, ack)) {
        accepted_ack = true;
        if (state == .fin_wait_1 and ack == snd_nxt) next = .fin_wait_2;
        if (state == .last_ack and ack == snd_nxt) {
            return .{ .accepted_ack = true, .next = .closed };
        }
    }

    var action: SegmentAction = .{
        .accepted_ack = accepted_ack,
        .next = next,
    };

    if (payload_len > 0) {
        const take = @min(recv_space, payload_len);
        if (take > 0) {
            action.accept_data = true;
            action.data_len = take;
        }
        action.send_ack = true;
    }

    if (flags.fin) {
        const fin_in_order = if (payload_len == 0)
            true
        else
            action.data_len == payload_len;
        if (fin_in_order) {
            action.accept_fin = true;
            action.send_ack = true;
            action.next = switch (action.next) {
                .established => .close_wait,
                .fin_wait_1 => if (accepted_ack and ack == snd_nxt) .time_wait else .last_ack,
                .fin_wait_2 => .time_wait,
                else => action.next,
            };
        } else {
            action.send_ack = true;
        }
    }

    // TIME_WAIT absorbs stray segments by ACKing (caller may ignore).
    if (state == .time_wait) {
        action.send_ack = true;
        action.accept_data = false;
        action.data_len = 0;
        action.accept_fin = false;
        action.next = .time_wait;
    }

    return action;
}

test "isValidSyn" {
    try std.testing.expect(isValidSyn(.{ .syn = true }));
    try std.testing.expect(!isValidSyn(.{ .syn = true, .ack = true }));
    try std.testing.expect(!isValidSyn(.{ .syn = true, .rst = true }));
    try std.testing.expect(!isValidSyn(.{ .syn = true, .fin = true }));
    try std.testing.expect(!isValidSyn(.{ .ack = true }));
    try std.testing.expect(!isValidSyn(.{}));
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

test "seqInWindow boundaries and wraparound" {
    try std.testing.expect(seqInWindow(100, 100, 0));
    try std.testing.expect(!seqInWindow(101, 100, 0));
    try std.testing.expect(seqInWindow(100, 100, 10));
    try std.testing.expect(seqInWindow(109, 100, 10));
    try std.testing.expect(!seqInWindow(110, 100, 10));
    try std.testing.expect(!seqInWindow(99, 100, 10));

    const rcv: u32 = std.math.maxInt(u32) - 4;
    try std.testing.expect(seqInWindow(rcv, rcv, 10));
    try std.testing.expect(seqInWindow(0, rcv, 10));
    try std.testing.expect(seqInWindow(4, rcv, 10));
    try std.testing.expect(!seqInWindow(5, rcv, 10));
}

test "passive syn_received: rst in window resets" {
    const a = onPassiveSegment(.{ .rst = true }, 501, 0, 101, 501, 0, 100);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "passive syn_received: rst out of window ignored" {
    const a = onPassiveSegment(.{ .rst = true }, 0, 0, 101, 501, 0, 0);
    try std.testing.expect(!a.reset);
    try std.testing.expectEqual(State.syn_received, a.next);
    const b = onPassiveSegment(.{ .rst = true }, 601, 0, 101, 501, 0, 100);
    try std.testing.expect(!b.reset);
    try std.testing.expectEqual(State.syn_received, b.next);
}

test "passive syn_received: duplicate syn resends syn-ack" {
    const a = onPassiveSegment(.{ .syn = true }, 500, 0, 101, 501, 0, 100);
    try std.testing.expect(a.send_syn_ack);
    try std.testing.expect(!a.accept);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: syn+ack ignored" {
    const a = onPassiveSegment(.{ .syn = true, .ack = true }, 501, 101, 101, 501, 0, 100);
    try std.testing.expect(!a.send_syn_ack);
    try std.testing.expect(!a.accept);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: valid ack completes handshake" {
    const a = onPassiveSegment(.{ .ack = true }, 501, 101, 101, 501, 0, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.reset);
    try std.testing.expect(!a.send_syn_ack);
    try std.testing.expect(!a.send_ack);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: wrong ack ignored" {
    const a = onPassiveSegment(.{ .ack = true }, 501, 999, 101, 501, 0, 100);
    try std.testing.expect(!a.accept);
    try std.testing.expect(!a.reset);
    try std.testing.expect(!a.send_ack);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: missing ack ignored" {
    const a = onPassiveSegment(.{}, 501, 0, 101, 501, 0, 100);
    try std.testing.expect(!a.accept);
    try std.testing.expectEqual(State.syn_received, a.next);
}

test "passive syn_received: ack with in-order data" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true }, 501, 101, 101, 501, 5, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(@as(usize, 5), a.data_len);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: ack with out-of-order data sends dup ack" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true }, 999, 101, 101, 501, 5, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: window full data is not consumed" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true }, 501, 101, 101, 501, 5, 0);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: partial window data+fin keeps established" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true, .fin = true }, 501, 101, 101, 501, 5, 3);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(usize, 3), a.data_len);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "passive syn_received: fin piggyback on handshake ack" {
    const a = onPassiveSegment(.{ .ack = true, .fin = true }, 501, 101, 101, 501, 0, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "passive syn_received: full data+fin completes and closes read side" {
    const a = onPassiveSegment(.{ .ack = true, .psh = true, .fin = true }, 501, 101, 101, 501, 4, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(usize, 4), a.data_len);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "passive syn_received: out-of-order fin is not consumed" {
    const a = onPassiveSegment(.{ .ack = true, .fin = true }, 601, 101, 101, 501, 0, 100);
    try std.testing.expect(a.accept);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: rst in window resets established" {
    const a = onSynchronizedSegment(.established, .{ .rst = true }, 10, 0, 1, 5, 10, 0, 100);
    try std.testing.expect(a.reset);
    try std.testing.expectEqual(State.closed, a.next);
}

test "synchronized: rst out of window ignored" {
    const a = onSynchronizedSegment(.established, .{ .rst = true }, 9, 0, 1, 5, 10, 0, 100);
    try std.testing.expect(!a.reset);
    try std.testing.expect(!a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
    const b = onSynchronizedSegment(.established, .{ .rst = true }, 110, 0, 1, 5, 10, 0, 100);
    try std.testing.expect(!b.reset);
    try std.testing.expectEqual(State.established, b.next);
}

test "synchronized: rst in window resets close_wait/fin_wait/last_ack" {
    const states = [_]State{ .close_wait, .fin_wait_1, .fin_wait_2, .last_ack };
    for (states) |state| {
        const a = onSynchronizedSegment(state, .{ .rst = true }, 10, 0, 1, 5, 10, 0, 100);
        try std.testing.expect(a.reset);
        try std.testing.expectEqual(State.closed, a.next);
    }
}

test "synchronized: in-order data acked" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(usize, 3), a.data_len);
    try std.testing.expect(a.send_ack);
    try std.testing.expect(a.accepted_ack);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: out-of-order data not accepted and ack not applied" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .psh = true }, 11, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(!a.accepted_ack);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: unacceptable ack is ignored" {
    const a = onSynchronizedSegment(.established, .{ .ack = true }, 10, 99, 1, 5, 10, 0, 100);
    try std.testing.expect(!a.accepted_ack);
    try std.testing.expect(!a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: fin moves established to close_wait" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .fin = true }, 10, 5, 1, 5, 10, 0, 100);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "synchronized: data+fin complete moves to close_wait" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .psh = true, .fin = true }, 10, 5, 1, 5, 10, 3, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(usize, 3), a.data_len);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "synchronized: window full data acked but not consumed" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 4, 0);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: fin with window full data is not consumed" {
    const a = onSynchronizedSegment(.established, .{ .ack = true, .psh = true, .fin = true }, 10, 5, 1, 5, 10, 4, 2);
    try std.testing.expect(a.accept_data);
    try std.testing.expectEqual(@as(usize, 2), a.data_len);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.established, a.next);
}

test "synchronized: close_wait still accepts and ack in-order data" {
    const a = onSynchronizedSegment(.close_wait, .{ .ack = true, .psh = true }, 10, 5, 1, 5, 10, 4, 100);
    try std.testing.expect(a.accept_data);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.close_wait, a.next);
}

test "synchronized: fin_wait_1 ack of fin moves to fin_wait_2" {
    const a = onSynchronizedSegment(.fin_wait_1, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accepted_ack);
    try std.testing.expectEqual(State.fin_wait_2, a.next);
}

test "synchronized: fin_wait_1 fin+ack of fin enters time_wait" {
    const a = onSynchronizedSegment(.fin_wait_1, .{ .ack = true, .fin = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.time_wait, a.next);
}

test "synchronized: fin_wait_1 fin without ack of fin moves to last_ack" {
    const a = onSynchronizedSegment(.fin_wait_1, .{ .ack = true, .fin = true }, 10, 5, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accept_fin);
    try std.testing.expectEqual(State.last_ack, a.next);
}

test "synchronized: fin_wait_2 fin enters time_wait" {
    const a = onSynchronizedSegment(.fin_wait_2, .{ .ack = true, .fin = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accept_fin);
    try std.testing.expect(a.send_ack);
    try std.testing.expectEqual(State.time_wait, a.next);
}

test "synchronized: last_ack ack of fin closes" {
    const a = onSynchronizedSegment(.last_ack, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accepted_ack);
    try std.testing.expectEqual(State.closed, a.next);
}

test "synchronized: last_ack wrong ack stays" {
    const a = onSynchronizedSegment(.last_ack, .{ .ack = true }, 10, 5, 5, 6, 10, 0, 100);
    try std.testing.expectEqual(State.last_ack, a.next);
}

test "synchronized: duplicate out-of-order segment gets dup ack" {
    const a = onSynchronizedSegment(.established, .{ .ack = true }, 9, 5, 1, 5, 10, 0, 100);
    try std.testing.expect(a.send_ack);
    try std.testing.expect(!a.reset);
    try std.testing.expectEqual(State.established, a.next);
}

test "timer: isStale boundaries" {
    try std.testing.expect(!isStale(100, 0, 10));
    try std.testing.expect(!isStale(110, 100, 10));
    try std.testing.expect(isStale(111, 100, 10));
}

test "timer: shouldRetransmitSynAck boundaries and cap" {
    try std.testing.expect(!shouldRetransmitSynAck(109, 100, 0, 10, 5));
    try std.testing.expect(shouldRetransmitSynAck(110, 100, 0, 10, 5));
    try std.testing.expect(!shouldRetransmitSynAck(110, 100, 5, 10, 5));
    try std.testing.expect(!shouldRetransmitSynAck(105, 100, 0, 10, 5));
}

test "timer: retransmitAction boundaries" {
    try std.testing.expectEqual(RetransmitAction.none, retransmitAction(100, 0, 0, 10, 5));
    try std.testing.expectEqual(RetransmitAction.none, retransmitAction(109, 100, 0, 10, 5));
    try std.testing.expectEqual(RetransmitAction.retransmit, retransmitAction(110, 100, 0, 10, 5));
    try std.testing.expectEqual(RetransmitAction.retransmit, retransmitAction(150, 100, 4, 10, 5));
    try std.testing.expectEqual(RetransmitAction.give_up, retransmitAction(150, 100, 5, 10, 5));
}

test "timer: time_wait constant is bounded" {
    try std.testing.expect(time_wait_ns > 0);
    try std.testing.expect(time_wait_ns <= 60 * std.time.ns_per_s);
}

test "mss: default is bounded for ethernet frame" {
    try std.testing.expect(default_mss > 0);
    try std.testing.expect(default_mss <= 1460);
}

test "sendWindowLen: respects peer window and mss" {
    try std.testing.expectEqual(@as(usize, 100), sendWindowLen(100, 1200, 500));
    try std.testing.expectEqual(@as(usize, 536), sendWindowLen(4096, 536, 1000));
    try std.testing.expectEqual(@as(usize, 0), sendWindowLen(0, 1200, 100));
    try std.testing.expectEqual(@as(usize, 50), sendWindowLen(1000, 1200, 50));
}

test "send queue: push/ack inflight accounting" {
    var q = SendQueue{};
    try std.testing.expect(q.push(.{ .seq = 100, .len = 10, .flags = .{ .ack = true, .psh = true }, .valid = true }));
    try std.testing.expect(q.push(.{ .seq = 110, .len = 10, .flags = .{ .ack = true, .psh = true }, .valid = true }));
    try std.testing.expect(!q.push(.{ .seq = 120, .len = 10, .flags = .{ .ack = true, .psh = true }, .valid = true }));
    try std.testing.expectEqual(@as(usize, 2), q.inflight());
    try std.testing.expectEqual(@as(usize, 1), q.ackThrough(110));
    try std.testing.expectEqual(@as(usize, 1), q.inflight());
    try std.testing.expectEqual(@as(usize, 1), q.ackThrough(120));
    try std.testing.expectEqual(@as(usize, 0), q.inflight());
}

test "send queue: partial ack keeps later segment inflight" {
    var q = SendQueue{};
    try std.testing.expect(q.push(.{ .seq = 100, .len = 50, .flags = .{ .ack = true, .psh = true }, .valid = true }));
    try std.testing.expect(q.push(.{ .seq = 150, .len = 50, .flags = .{ .ack = true, .psh = true }, .valid = true }));
    // ack only first
    try std.testing.expectEqual(@as(usize, 1), q.ackThrough(150));
    try std.testing.expectEqual(@as(usize, 1), q.inflight());
    // duplicate/old ack does not clear remaining
    try std.testing.expectEqual(@as(usize, 0), q.ackThrough(150));
    try std.testing.expectEqual(@as(usize, 1), q.inflight());
    // ack second
    try std.testing.expectEqual(@as(usize, 1), q.ackThrough(200));
    try std.testing.expectEqual(@as(usize, 0), q.inflight());
}

test "sendAllowed: sliding window accounting" {
    // no inflight
    try std.testing.expectEqual(@as(usize, 100), sendAllowed(100, 100, 1000, 1200, 100));
    // inflight consumes window
    try std.testing.expectEqual(@as(usize, 900), sendAllowed(100, 200, 1000, 1200, 900));
    try std.testing.expectEqual(@as(usize, 0), sendAllowed(100, 1100, 1000, 1200, 500));
    // MSS cap
    try std.testing.expectEqual(@as(usize, 536), sendAllowed(100, 100, 4096, 536, 2000));
    // zero window
    try std.testing.expectEqual(@as(usize, 0), sendAllowed(1, 1, 0, 1200, 10));
}

test "mss option: round trip" {
    var buf: [4]u8 = undefined;
    const opt = writeMssOption(&buf, 1200);
    try std.testing.expectEqual(@as(?u16, 1200), parseMssOption(opt));
}

test "mss option: parses common layouts" {
    const opts = [_]u8{ 0x02, 0x04, 0x05, 0xb4, 0x01, 0x01, 0x04, 0x02 }; // MSS 1460 + NOPs + SACK permitted
    try std.testing.expectEqual(@as(?u16, 1460), parseMssOption(&opts));
    try std.testing.expectEqual(@as(?u16, null), parseMssOption(&[_]u8{ 0x01, 0x01, 0x00 }));
    try std.testing.expectEqual(@as(?u16, null), parseMssOption(&[_]u8{ 0x02, 0x04, 0x05 })); // truncated
}

test "timer: time_wait expiry" {
    try std.testing.expect(!shouldExpireTimeWait(100, 0));
    try std.testing.expect(!shouldExpireTimeWait(100, 100));
    try std.testing.expect(!shouldExpireTimeWait(100 + time_wait_ns - 1, 100));
    try std.testing.expect(shouldExpireTimeWait(100 + time_wait_ns, 100));
}

test "timer: rto backoff caps" {
    try std.testing.expectEqual(@as(u128, 100), rtoBackoffNs(100, 0));
    try std.testing.expectEqual(@as(u128, 200), rtoBackoffNs(100, 1));
    try std.testing.expectEqual(@as(u128, 400), rtoBackoffNs(100, 2));
    try std.testing.expectEqual(@as(u128, 800), rtoBackoffNs(100, 3));
    try std.testing.expectEqual(@as(u128, 800), rtoBackoffNs(100, 9));
}

test "rto: initial sample and clamp" {
    var rto = Rto{};
    try std.testing.expectEqual(data_retransmit_interval_ns, rto.current());
    rto.sample(100 * std.time.ns_per_ms);
    try std.testing.expect(rto.srtt_ns.? == 100 * std.time.ns_per_ms);
    try std.testing.expect(rto.current() >= Rto.min_rto_ns);
    try std.testing.expect(rto.current() <= Rto.max_rto_ns);
}

test "rto: adapts upward and downward" {
    var rto = Rto{};
    rto.sample(100 * std.time.ns_per_ms);
    const fast = rto.current();
    rto.sample(800 * std.time.ns_per_ms);
    const slower = rto.current();
    try std.testing.expect(slower > fast);
    // converge down
    var i: usize = 0;
    while (i < 20) : (i += 1) rto.sample(100 * std.time.ns_per_ms);
    try std.testing.expect(rto.current() < slower);
    try std.testing.expect(rto.current() >= Rto.min_rto_ns);
}

test "rto: backoff doubles and caps" {
    var rto = Rto{};
    rto.sample(100 * std.time.ns_per_ms);
    const c0 = rto.current();
    rto.backoff();
    const c1 = rto.current();
    try std.testing.expect(c1 >= c0 * 2 or c1 == Rto.max_rto_ns);
    var i: usize = 0;
    while (i < 20) : (i += 1) rto.backoff();
    try std.testing.expectEqual(Rto.max_rto_ns, rto.current());
}

test "synchronized: time_wait acking stays in time_wait" {
    const a = onSynchronizedSegment(.time_wait, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a.send_ack);
    try std.testing.expect(!a.accept_data);
    try std.testing.expect(!a.accept_fin);
    try std.testing.expectEqual(State.time_wait, a.next);
}

test "ooo helper: accepts single future in-window segment" {
    try std.testing.expect(!canBufferOoo(100, 100, 1000, 10)); // in-order
    try std.testing.expect(canBufferOoo(110, 100, 1000, 10));
    try std.testing.expect(!canBufferOoo(2000, 100, 1000, 10)); // outside window
    try std.testing.expect(!canBufferOoo(1090, 100, 1000, 20)); // does not fit
    try std.testing.expect(canBufferOoo(990, 100, 1000, 10));
}

test "congestion: slow start then avoidance and loss" {
    var c = Congestion{ .cwnd = 1000, .ssthresh = 4000 };
    c.onAck(1000); // slow start
    try std.testing.expectEqual(@as(u32, 2000), c.cwnd);
    c.onAck(1000);
    try std.testing.expectEqual(@as(u32, 3000), c.cwnd);
    c.onAck(1000);
    try std.testing.expectEqual(@as(u32, 4000), c.cwnd);
    c.onAck(1000); // avoidance
    try std.testing.expect(c.cwnd > 4000);
    const before = c.cwnd;
    c.onLoss(1000);
    try std.testing.expect(c.ssthresh >= 2000);
    try std.testing.expect(c.cwnd <= before);
    try std.testing.expect(c.cwnd >= 1000);
}

test "ooo store: merges contiguous segments" {
    var slots: [8]OooSlot = @splat(.{});
    try std.testing.expect(storeOoo(&slots, 100, "ABC", false));
    // append contiguous
    try std.testing.expect(storeOoo(&slots, 103, "DEF", false));
    const s = takeOooInOrder(&slots, 100).?;
    try std.testing.expectEqual(@as(u16, 6), s.len);
    try std.testing.expectEqualStrings("ABCDEF", s.data[0..s.len]);
}

test "ooo store: bounded 8-slot saturation and in-order take" {
    var slots: [8]OooSlot = @splat(.{});
    var seq: u32 = 100;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        // spaced by 2 so they are non-contiguous and each takes a slot
        try std.testing.expect(storeOoo(&slots, seq, "x", false));
        seq +%= 2;
    }
    // saturated
    try std.testing.expect(!storeOoo(&slots, 300, "y", false));
    // duplicate ok
    try std.testing.expect(storeOoo(&slots, 100, "x", false));
    // in-order take
    const s0 = takeOooInOrder(&slots, 100).?;
    try std.testing.expectEqual(@as(u16, 1), s0.len);
    s0.valid = false;
    try std.testing.expect(takeOooInOrder(&slots, 100) == null);
    try std.testing.expect(takeOooInOrder(&slots, 102) != null);
    // freed slot allows new store
    try std.testing.expect(storeOoo(&slots, 300, "z", false));
}

test "ooo trim: future and overlap cases" {
    // future fully inside window
    const a = trimOoo(110, 10, false, 100, 100).?;
    try std.testing.expectEqual(@as(u32, 110), a.seq);
    try std.testing.expectEqual(@as(usize, 0), a.off);
    try std.testing.expectEqual(@as(usize, 10), a.len);
    // overlap with already received prefix
    const b = trimOoo(95, 10, false, 100, 100).?;
    try std.testing.expectEqual(@as(u32, 100), b.seq);
    try std.testing.expectEqual(@as(usize, 5), b.off);
    try std.testing.expectEqual(@as(usize, 5), b.len);
    // fully before window
    try std.testing.expect(trimOoo(90, 5, false, 100, 100) == null);
    // outside right edge
    try std.testing.expect(trimOoo(300, 5, false, 100, 100) == null);
}

test "ooo helper: window boundary/saturation cases" {
    // exact right edge fits
    try std.testing.expect(canBufferOoo(1100, 100, 1024, 24));
    // one byte past right edge does not fit
    try std.testing.expect(!canBufferOoo(1100, 100, 1024, 25));
    // left edge before rcv_nxt rejected
    try std.testing.expect(!canBufferOoo(99, 100, 1024, 10));
    // zero window rejects all future
    try std.testing.expect(!canBufferOoo(101, 100, 0, 1));
    // empty payload: function is permissive (caller decides); boundary still in-window
    try std.testing.expect(canBufferOoo(101, 100, 1024, 0));
}

test "close loss recovery: last_ack retransmit until ack of fin" {
    // Passive close: we received FIN, sent ACK+FIN, now in LAST_ACK waiting for ACK of our FIN.
    const state = State.last_ack;
    const snd_una: u32 = 500;
    const snd_nxt: u32 = 501; // our FIN occupies one seq
    const rcv_nxt: u32 = 900;

    // No ACK yet -> retransmit FIN.
    try std.testing.expectEqual(
        RetransmitAction.retransmit,
        retransmitAction(2000 + rtoBackoffNs(data_retransmit_interval_ns, 0), 2000, 0, rtoBackoffNs(data_retransmit_interval_ns, 0), data_max_retries),
    );

    // Wrong/old ack does not close.
    const wrong = onSynchronizedSegment(state, .{ .ack = true }, rcv_nxt, snd_una, snd_una, snd_nxt, rcv_nxt, 0, 100);
    try std.testing.expectEqual(State.last_ack, wrong.next);

    // Correct ACK of our FIN closes.
    const ok = onSynchronizedSegment(state, .{ .ack = true }, rcv_nxt, snd_nxt, snd_una, snd_nxt, rcv_nxt, 0, 100);
    try std.testing.expect(ok.accepted_ack);
    try std.testing.expectEqual(State.closed, ok.next);
}

test "synchronized: fin_wait_1 fin loss recovery path (ack then fin)" {
    // ACK of our FIN arrives first -> fin_wait_2
    const a1 = onSynchronizedSegment(.fin_wait_1, .{ .ack = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expectEqual(State.fin_wait_2, a1.next);
    // peer FIN arrives later -> time_wait
    const a2 = onSynchronizedSegment(a1.next, .{ .ack = true, .fin = true }, 10, 6, 5, 6, 10, 0, 100);
    try std.testing.expect(a2.accept_fin);
    try std.testing.expectEqual(State.time_wait, a2.next);
}

test "synchronized: fin_wait_1 ack that does not ack our fin stays fin_wait_1" {
    // Peer ACK is acceptable (acks previous data) but does not ack our FIN (ack < snd_nxt).
    const a = onSynchronizedSegment(.fin_wait_1, .{ .ack = true }, 10, 5, 5, 6, 10, 0, 100);
    try std.testing.expect(a.accepted_ack);
    try std.testing.expectEqual(State.fin_wait_1, a.next);
}

test "close loss recovery: fin retransmit then fin_wait_2 then time_wait expiry" {
    // Local app closed: stack sent FIN(seq=100) and went FIN_WAIT_1 (snd_nxt=101).
    var state = State.fin_wait_1;
    const snd_una: u32 = 100;
    const snd_nxt: u32 = 101;
    const rcv_nxt: u32 = 200;

    // No ACK for our FIN yet -> retransmit decision fires.
    try std.testing.expectEqual(
        RetransmitAction.retransmit,
        retransmitAction(1000 + data_retransmit_interval_ns, 1000, 0, rtoBackoffNs(data_retransmit_interval_ns, 0), data_max_retries),
    );
    // Second retransmit uses backoff.
    try std.testing.expectEqual(
        RetransmitAction.none,
        retransmitAction(1000 + data_retransmit_interval_ns + 1, 1000 + data_retransmit_interval_ns, 1, rtoBackoffNs(data_retransmit_interval_ns, 1), data_max_retries),
    );
    try std.testing.expectEqual(
        RetransmitAction.retransmit,
        retransmitAction(1000 + data_retransmit_interval_ns + rtoBackoffNs(data_retransmit_interval_ns, 1), 1000 + data_retransmit_interval_ns, 1, rtoBackoffNs(data_retransmit_interval_ns, 1), data_max_retries),
    );

    // Peer eventually ACKs our FIN only.
    const ack_fin = onSynchronizedSegment(state, .{ .ack = true }, rcv_nxt, snd_nxt, snd_una, snd_nxt, rcv_nxt, 0, 100);
    try std.testing.expect(ack_fin.accepted_ack);
    try std.testing.expectEqual(State.fin_wait_2, ack_fin.next);
    state = ack_fin.next;

    // Peer FIN arrives later (FIN loss recovered by retransmit on peer side; we just receive it).
    const peer_fin = onSynchronizedSegment(state, .{ .ack = true, .fin = true }, rcv_nxt, snd_nxt, snd_nxt, snd_nxt, rcv_nxt, 0, 100);
    try std.testing.expect(peer_fin.accept_fin);
    try std.testing.expect(peer_fin.send_ack);
    try std.testing.expectEqual(State.time_wait, peer_fin.next);
    state = peer_fin.next;

    // TIME_WAIT expires.
    const entered: u128 = 10_000;
    try std.testing.expect(!shouldExpireTimeWait(entered + time_wait_ns - 1, entered));
    try std.testing.expect(shouldExpireTimeWait(entered + time_wait_ns, entered));
    // model state stays time_wait until owner expires it
    try std.testing.expectEqual(State.time_wait, state);
}
