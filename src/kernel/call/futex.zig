const abi = @import("abi");
const std = @import("std");

const addr = @import("../addr.zig");
const arch = @import("../arch.zig");
const caps = @import("../caps.zig");
const hpet = @import("../hpet.zig");
const lock = @import("../lock.zig");
const proc = @import("../proc.zig");

const util = abi.util;
const conf = abi.conf;
const Error = abi.sys.Error;
const log = std.log.scoped(.futex);

//

const TimedWait = struct {
    thread: ?*caps.Thread = null,
    deadline_ns: u128 = 0,
};

var timed_waits_lock: lock.TrackingSpinMutex = .{};
var timed_waits: [256]TimedWait = @splat(.{});

fn registerTimedWait(thread: *caps.Thread, deadline_ns: u128) void {
    timed_waits_lock.lock();
    defer timed_waits_lock.unlock();
    for (&timed_waits) |*slot| {
        if (slot.thread == thread) {
            slot.deadline_ns = deadline_ns;
            return;
        }
    }
    for (&timed_waits) |*slot| {
        if (slot.thread == null) {
            slot.* = .{ .thread = thread, .deadline_ns = deadline_ns };
            return;
        }
    }
}

fn clearTimedWait(thread: *caps.Thread) void {
    timed_waits_lock.lock();
    defer timed_waits_lock.unlock();
    for (&timed_waits) |*slot| {
        if (slot.thread == thread) slot.* = .{};
    }
}

fn reapExpired() void {
    const now = hpet.nanoTimestamp() orelse return;

    var expired: [16]*caps.Thread = undefined;
    var n: usize = 0;

    timed_waits_lock.lock();
    for (&timed_waits) |*slot| {
        const th = slot.thread orelse continue;
        if (slot.deadline_ns == 0 or now < slot.deadline_ns) continue;
        expired[n] = th;
        n += 1;
        slot.* = .{};
        if (n >= expired.len) break;
    }
    timed_waits_lock.unlock();

    for (expired[0..n]) |th| {
        th.lock.lock();
        const should = th.futex_deadline_ns != 0 and th.futex_deadline_ns <= now and th.status == .waiting;
        th.lock.unlock();
        if (!should) {
            clearTimedWait(th);
            continue;
        }

        caps.Thread.Queue.removeThread(th, .running) catch {
            th.lock.lock();
            const dl = th.futex_deadline_ns;
            th.lock.unlock();
            if (dl != 0) registerTimedWait(th, dl);
            continue;
        };

        th.lock.lock();
        const dequeued = th.status == .running and th.current_or_previous_queue == null;
        th.futex_deadline_ns = 0;
        th.lock.unlock();
        clearTimedWait(th);
        if (dequeued) proc.ready(th);
    }
}

pub fn wait(
    trap: *arch.TrapRegs,
    thread: *caps.Thread,
) Error!void {
    const futex_ptr = try addr.Virt.fromUser(trap.arg0);
    const value = trap.arg1;
    const flags = abi.sys.FutexFlags.fromInt(@truncate(trap.arg2));
    const timeout_lo: u64 = @truncate(trap.arg3);
    const timeout_hi: u64 = @truncate(trap.arg4);
    const timeout_ns: u128 = (@as(u128, timeout_hi) << 64) | @as(u128, timeout_lo);

    // TODO: sizes other than u32 and private mode
    if (flags.private or flags.size != .bits32) {
        return Error.Unimplemented;
    }

    reapExpired();

    const futex = try physAddr(*std.atomic.Value(u32), thread, futex_ptr);
    if (futex.load(.acquire) != value) {
        // early fail
        return;
    }

    const deadline_ns: u128 = if (timeout_ns == 0)
        0
    else
        (hpet.nanoTimestamp() orelse 0) +| timeout_ns;

    if (deadline_ns != 0) {
        const now = hpet.nanoTimestamp() orelse 0;
        if (now != 0 and now >= deadline_ns) return;
    }

    const futex_queue = &futex_queues[addressHash(futex)];

    proc.switchFrom(trap, thread); // switch away before locking, to hold the lock less

    futex_queue.lock.lock();
    thread.lock.lock();

    if (futex.load(.acquire) != value) {
        // late fail
        thread.futex_deadline_ns = 0;
        thread.lock.unlock();
        futex_queue.lock.unlock();
        proc.switchUndo(thread);
        return;
    }

    if (deadline_ns != 0) {
        const now = hpet.nanoTimestamp() orelse 0;
        if (now != 0 and now >= deadline_ns) {
            thread.futex_deadline_ns = 0;
            thread.lock.unlock();
            futex_queue.lock.unlock();
            proc.switchUndo(thread);
            return;
        }
        thread.futex_deadline_ns = deadline_ns;
        registerTimedWait(thread, deadline_ns);
    } else {
        thread.futex_deadline_ns = 0;
    }

    // sleep the thread
    if (conf.LOG_FUTEX)
        std.log.debug("futex wait {*} {*}", .{ thread, futex });
    if (conf.IS_DEBUG and thread.dbg_filter) {
        log.debug("wait cause: futexWait", .{});
    }
    const cleanup = futex_queue.queue.pushLockedThreadLocked(
        &futex_queue.lock,
        thread,
        @intFromPtr(futex),
        .waiting,
    );
    thread.lock.unlock();
    futex_queue.lock.unlock();
    cleanup.run();
}

pub fn wake(
    trap: *arch.TrapRegs,
    thread: *caps.Thread,
) Error!void {
    reapExpired();

    const futex_ptr = try addr.Virt.fromUser(trap.arg0);
    const count = trap.arg1;
    const flags = abi.sys.FutexFlags.fromInt(@truncate(trap.arg2));

    // TODO: private mode
    if (flags.private) {
        return Error.Unimplemented;
    }

    const futex = try physAddr(*std.atomic.Value(u8), thread, futex_ptr);

    const futex_queue = &futex_queues[addressHash(futex)];

    for (0..count) |_| {
        const thread_to_wake_up = futex_queue.queue.popFutexAddr(
            &futex_queue.lock,
            @intFromPtr(futex),
            .running,
        ) orelse {
            if (conf.LOG_FUTEX)
                std.log.debug("less threads waiting on a futex {*} than wake requests", .{
                    futex,
                });
            break;
        };

        clearTimedWait(thread_to_wake_up);
        if (conf.LOG_FUTEX)
            std.log.debug("futex wake {*}", .{thread_to_wake_up});
        proc.ready(thread_to_wake_up);
    }

    // preempt if a high priority thread was awakened
    proc.yield(trap);
}

pub fn requeue(
    trap: *arch.TrapRegs,
    thread: *caps.Thread,
) Error!void {
    _ = .{ trap, thread };
    return Error.Unimplemented;
}

// find the hhdm address of a futex
fn physAddr(
    comptime T: type,
    thread: *caps.Thread,
    futex_ptr: addr.Virt,
) error{ InvalidAddress, Retry }!T {
    const pointer = @typeInfo(T).pointer;
    const is_write = if (comptime @hasField(@TypeOf(pointer), "attrs"))
        !pointer.attrs.@"const"
    else
        !pointer.is_const;
    const size = @sizeOf(pointer.child);
    comptime std.debug.assert(size == @alignOf(pointer.child));

    if (!std.mem.isAligned(futex_ptr.raw, size)) {
        return error.InvalidAddress;
    }

    var data_iter = thread.proc.vmem.data(futex_ptr, is_write);
    defer data_iter.deinit();
    // can fail with Error.Retry or Error.InvalidAddress
    const futex_phys_ptr = try data_iter.next() orelse
        return error.InvalidAddress;

    // the chunk always ends at page boundry and the address is aligned
    // so the acquired chunk should always be long enough and aligned
    std.debug.assert(futex_phys_ptr.len >= size);

    return @ptrCast(@alignCast(@volatileCast(futex_phys_ptr.ptr)));
}

// just some load balancing, no dos resistance
fn addressHash(paddr: *anyopaque) u8 {
    const input: usize = @intFromPtr(paddr);
    // TODO: get the seed from RDSEED or something
    return @truncate(std.hash.Wyhash.hash(0, std.mem.asBytes(&input)));
}

var futex_queues: [256]FutexQueue = @splat(.{});

const FutexQueue = struct {
    lock: lock.TrackingSpinMutex = .{},
    queue: caps.Thread.Queue = .{},
};
