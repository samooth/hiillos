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
