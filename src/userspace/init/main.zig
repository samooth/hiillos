const std = @import("std");
const abi = @import("abi");

const spinner = @import("spinner.zig");

//

const caps = abi.caps;
const log = std.log.scoped(.init);

pub const std_options = abi.std_options;
pub const panic = abi.panic;
comptime {
    abi.rt.installRuntime();
}

//

pub fn main() !void {
    try abi.rt.init();
    log.info("hello from init", .{});

    if (abi.conf.SCHED_STRESS_TEST) {
        for (0..100) |_| {
            try abi.thread.spawn(yieldStressTest, .{});
        }
    }

    if (abi.conf.SCHED_STRESS_TEST) {
        const notify = try caps.Notify.create();
        defer notify.close();
        for (0..100) |_| {
            try abi.thread.spawn(notifyStressTest, .{try notify.clone()});
        }
        for (0..100) |_| {
            try abi.thread.spawn(notifyWaitStressTest, .{try notify.clone()});
        }
        for (0..100) |_| {
            try abi.thread.spawn(notifyPollStressTest, .{try notify.clone()});
        }
    }

    if (abi.conf.FUTEX_STRESS_TEST) {
        for (0..100) |i| {
            try abi.thread.spawn(futexStressTest, .{i});
        }
    }

    if (abi.conf.SCHED_STRESS_TEST) {
        try abi.thread.spawn(prioStressTest, .{});
    }

    if (abi.conf.TLB_STRESS_TEST) {
        try abi.thread.spawn(tlbStressTest, .{});
    }

    try spinner.spinnerMain();
}

fn yieldStressTest() noreturn {
    while (true) abi.thread.yield();
}

fn notifyStressTest(notify: caps.Notify) noreturn {
    defer notify.close();
    while (true) _ = notify.notify();
}

fn notifyWaitStressTest(notify: caps.Notify) noreturn {
    defer notify.close();
    while (true) notify.wait();
}

fn notifyPollStressTest(notify: caps.Notify) noreturn {
    defer notify.close();
    while (true) _ = notify.poll();
}

/// Toggles the priority of queued threads forever, exercising the
/// remove/reinsert path of the scheduler queue.
fn prioStressTest() noreturn {
    var threads: [16]caps.Thread = undefined;
    for (&threads) |*t| {
        t.* = caps.Thread.create(caps.Process.self) catch @panic("thread create");
        abi.thread.spawnOptions(yieldStressTest, .{}, .{ .thread = t.* }) catch
            @panic("thread spawn");
    }

    var i: usize = 0;
    while (true) : (i +%= 1) {
        for (threads, 0..) |t, j| {
            // priorities 1/2 only: 0 would jump ahead of the other stress
            // threads on every reinsertion and starve them
            t.setPrio(@truncate(1 + ((i +% j) & 1))) catch |err| {
                log.err("setPrio failed: {}", .{err});
            };
        }
        abi.thread.yield();
    }
}

const tlb_workers = 8;
var tlb_gen = std.atomic.Value(usize).init(0);
var tlb_done = std.atomic.Value(usize).init(0);
var tlb_target = std.atomic.Value(usize).init(0);

fn tlbWorker() noreturn {
    var seen: usize = 0;
    while (true) {
        const gen = tlb_gen.load(.acquire);
        if (gen == seen) {
            std.atomic.spinLoopHint();
            continue;
        }
        seen = gen;

        // all workers fault on the same chunk at once: one becomes the
        // transient remapper and the rest sleep in the transient queue
        const ptr: [*]volatile u8 = @ptrFromInt(tlb_target.load(.monotonic));
        ptr[0] = 1;
        _ = tlb_done.fetchAdd(1, .release);
    }
}

/// Maps a fresh frame and makes many threads fault on it simultaneously,
/// then unmaps it from another CPU. Exercises the transient remap path and
/// cross-CPU TLB shootdowns.
fn tlbStressTest() !noreturn {
    const vmem = caps.Vmem.self;

    for (0..tlb_workers) |_| {
        try abi.thread.spawn(tlbWorker, .{});
    }

    while (true) {
        const frame = try caps.Frame.create(0x1000, .{});
        defer frame.close();

        const addr = try vmem.map(frame, 0, 0, 0x1000, .{ .write = true });
        tlb_target.store(addr, .monotonic);
        tlb_done.store(0, .release);
        _ = tlb_gen.fetchAdd(1, .release);

        while (tlb_done.load(.acquire) != tlb_workers) std.atomic.spinLoopHint();

        try vmem.unmap(addr);
    }
}

var mutex: abi.lock.Futex = .{};
var check: abi.lock.SpinMutex = .{};

fn futexStressTest(i: usize) noreturn {
    while (true) {
        abi.thread.yield();
        for (0..1_000 * (i + 1)) |_| std.atomic.spinLoopHint();

        mutex.lock();
        defer mutex.unlock();

        for (0..1_000 * (i + 1)) |_| std.atomic.spinLoopHint();

        log.info("lock acquired by {}", .{i});
        if (!check.tryLock()) std.debug.panic("fail", .{});
        check.unlock();
    }
}
