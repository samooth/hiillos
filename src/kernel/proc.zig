const std = @import("std");
const abi = @import("abi");

const addr = @import("addr.zig");
const apic = @import("apic.zig");
const arch = @import("arch.zig");
const caps = @import("caps.zig");
const lock = @import("lock.zig");
const main = @import("main.zig");

const conf = abi.conf;
const log = std.log.scoped(.proc);
const Error = abi.sys.Error;

//

// TODO: thread local queues and task stealing

var active_threads: std.atomic.Value(usize) = .init(1);
var queue: caps.Thread.Queue = .{};
var queue_lock: lock.TrackingSpinMutex = .{};
/// Monotonic virtual time of the run queue. A thread that slept keeps its
/// pre-sleep `cpu_time`, so without this a wakeup storm keeps inserting
/// threads ahead of long-runnable ones and can starve them. Woken threads
/// are clamped to this point (like CFS's `min_vruntime`). Protected by
/// `queue_lock`.
var min_vruntime: u64 = 0;
var waiters: [main.max_cpus]Waiter = @splat(Waiter.init(null));

const Waiter = std.atomic.Value(?*main.CpuLocalStorage);

//

pub fn init() void {
    // the number is 1 by default, creating the root thread makes it 2
    // and this drops it back to the real 1
    _ = active_threads.fetchSub(1, .seq_cst);
}

/// forgets the current thread and jumps into the main syscall loop
pub fn enter() noreturn {
    const local = arch.cpuLocal();
    local.current_thread_cpu_time_start = arch.readTime();
    std.debug.assert(local.held_lock_count == 0);
    var trap: arch.TrapRegs = undefined;
    switchNow(&trap);
    trap.exitNow();
}

/// TODO: yield that can switch to another thread on the same priority
/// conditionally yield if there is a higher priority thread ready
pub fn yield(trap: *arch.TrapRegs) void {
    const local = arch.cpuLocal();
    const prev = local.current_thread orelse {
        switchNow(trap);
        return;
    };

    prev.lock.lock();
    const prev_priority = prev.priority;
    const has_to_switch = prev.status.isInactive() or prev.status.isTransitioning();
    prev.lock.unlock();

    if (has_to_switch) {
        switchFrom(trap, prev);
        ready(prev);
        switchNow(trap);
        return;
    }

    const next_thread = tryNext() orelse return;
    std.debug.assert(prev != next_thread);

    next_thread.lock.lock();
    const next_thread_priority = next_thread.priority;
    next_thread.lock.unlock();

    if (next_thread_priority > prev_priority) {
        // only lower priority tasks are available, abort mission
        ready(next_thread);
        return;
    }

    switchFrom(trap, prev);
    ready(prev);
    switchTo(trap, next_thread);
}

///mark the previous thread as ready
fn yieldReadyPrev(trap: *arch.TrapRegs, prev: ?*caps.Thread) void {
    if (prev) |prev_thread| {
        switchFrom(trap, prev_thread);
        ready(prev_thread);
    }
}

/// switch to another thread without adding the thread back to the ready queue
pub fn switchNow(trap: *arch.TrapRegs) void {
    switchTo(trap, next());
}

/// switch to another thread, skipping the scheduler entirely
/// does **NOT** save the previous context or set its status
pub fn switchTo(trap: *arch.TrapRegs, thread: *caps.Thread) void {
    const local = arch.cpuLocal();
    std.debug.assert(local.current_thread == null);
    local.current_thread = thread;

    thread.switchTo(trap);
}

/// switches away from a thread, but not to another thread
pub fn switchFrom(trap: *const arch.TrapRegs, thread: *caps.Thread) void {
    const local = arch.cpuLocal();
    const now = arch.readTime();
    std.debug.assert(local.current_thread != null);
    const elapsed_cpu_time = now -% local.current_thread_cpu_time_start;
    local.current_thread_cpu_time_start = now;
    local.current_thread.?.lock.lock();
    local.current_thread.?.cpu_time +|= elapsed_cpu_time;
    local.current_thread.?.lock.unlock();
    local.current_thread = null;

    thread.switchFrom(trap);
}

pub fn switchUndo(thread: *caps.Thread) void {
    const local = arch.cpuLocal();
    std.debug.assert(local.current_thread == null);
    local.current_thread = thread;

    thread.exec_lock.lock();
}

// /// stop the thread and (TODO) interrupt a processor that might be running it
// pub fn stop(thread: *caps.Thread) void {
//     _ = active_threads.fetchSub(1, .release);
//     thread.lock.lock();
//     std.debug.assert(thread.status != .stopped);
//     thread.status = .stopped;
//     thread.lock.unlock();
//     // FIXME: IPI
//     // TODO: stop the processor and take the thread
// }

/// takes ownership of the given thread pointer
/// start the thread, if its not running
pub fn start(thread: *caps.Thread) void {
    ready(thread);
}

pub fn threadCreated() void {
    _ = active_threads.fetchAdd(1, .acquire);
}

pub fn threadDestroyed() void {
    const prev = active_threads.fetchSub(1, .release);
    std.debug.assert(prev != 0);
}

pub fn ready(thread: *caps.Thread) void {
    queue_lock.lock();
    const vruntime = min_vruntime;
    queue_lock.unlock();

    queue.pushThread(
        &queue_lock,
        thread,
        0,
        .ready,
        vruntime,
    );

    // TODO: notify the lowest priority processor
    for (&waiters) |*w| {
        const waiter: *const main.CpuLocalStorage = w.swap(
            null,
            .acquire,
        ) orelse continue;
        if (waiter == arch.cpuLocal()) break;

        // log.info("giving thread to {} ({})", .{ waiter.id, waiter.lapic_id });
        apic.interProcessorInterrupt(
            waiter.lapic_id,
            apic.irqs.ipi_tlb_preempt,
        );
        break;
    }
}

pub fn next() *caps.Thread {
    if (active_threads.load(.monotonic) == 0) {
        log.err("NO ACTIVE THREADS", .{});
        log.err("THIS IS A USER-SPACE ERROR", .{});
        log.err("SYSTEM HALT UNTIL REBOOT", .{});
        // arch.hcf();
    }

    if (tryNext()) |next_thread| return next_thread;

    if (conf.LOG_WAITING)
        log.debug("waiting for next thread", .{});
    defer if (conf.LOG_WAITING)
        log.debug("next thread acquired", .{});

    while (true) {
        const locals = arch.cpuLocal();
        std.debug.assert(locals.id < waiters.len);
        waiters[locals.id].store(locals, .seq_cst);
        arch.ints.wait();

        if (tryNext()) |next_thread| return next_thread;
    }
}

pub fn tryNext() ?*caps.Thread {
    while (true) {
        queue_lock.lock();

        if (conf.LOG_SCHEDULER and queue.inner.size >= 2) {
            log.debug("{} process(es) starving", .{queue.inner.size - 1});
            var it = queue.inner.iterator();
            while (it.next()) |n| {
                const t: *caps.Thread.Queue.Node = @fieldParentPtr("inner", n);
                const thread: *caps.Thread = @alignCast(@fieldParentPtr("scheduler_queue_node", t));
                log.debug(" - {}t {}p", .{ thread.cpu_time, thread.priority });
            }
        }

        const popped = queue.popFirstLocked(&queue_lock, .running);
        if (popped) |popped_thread| {
            // the virtual time of the run queue never goes backwards
            min_vruntime = @max(min_vruntime, popped_thread.cpu_time);
        }
        queue_lock.unlock();

        const thread = popped orelse return null;

        // A thread that died while queued (e.g. its process exited) must
        // never be scheduled. Drop the queue's reference and keep looking.
        if (thread.status == .dead) {
            thread.deinit();
            continue;
        }

        return thread;
    }
}
