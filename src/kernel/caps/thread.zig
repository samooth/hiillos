const abi = @import("abi");
const std = @import("std");

const addr = @import("../addr.zig");
const arch = @import("../arch.zig");
const caps = @import("../caps.zig");
const lock = @import("../lock.zig");
const pmem = @import("../pmem.zig");
const proc = @import("../proc.zig");

const conf = abi.conf;
const log = std.log.scoped(.caps);
const Error = abi.sys.Error;

//

/// thread information
pub const Thread = struct {
    base: caps.Object = .{ .type = .thread },

    proc: *caps.Process,

    // debug lock for executing the thread
    exec_lock: abi.lock.DebugLock = .{},
    /// all context data, except fx
    trap: arch.TrapRegs = .{},
    /// fx context data, switched lazily
    fx: arch.FxRegs = .{},
    /// extra ipc registers
    /// controlled by Receiver and Sender
    // TODO: allocationless
    extra_regs: [128]caps.CapabilitySlot = @splat(.{
        .object = null,
        .rights = .decode(0),
    }),
    /// IPC reply target
    reply: ?*Thread = null,
    message: abi.sys.Message = .{},

    // lock for modifying the thread
    lock: lock.TrackingSpinMutex = .{},
    dbg_filter: bool = false,
    /// scheduler priority
    priority: u2 = 2,
    cpu_time: u64 = 0,
    /// is the thread stopped/running/ready/waiting
    status: abi.sys.ThreadStatus = .stopped,
    exit_code: usize = 0,
    stop_waiters: Queue = .{},
    exit_waiters: Queue = .{},
    // TODO: IPC buffer Frame where the userspace can write data freely
    // and on send, the kernel copies it (with CoW) to the destination IPC buffer
    // and replaces all handles with the target handles (u32 -> handle -> giveCap -> handle -> u32)
    /// signal handler instruction pointer
    signal_handler: usize = 0,
    /// if a signal handler is running, this is the return address
    signal: ?abi.sys.Signal = null,

    /// might point to a queue that this thread is not in anymore,
    /// but after locking it, the `scheduler_queue_node` is allowed to be read
    /// and it tells that the node is not present in the tree.
    current_or_previous_queue: ?*Queue = null,
    current_or_previous_queue_lock: ?*lock.TrackingSpinMutex = null,
    // current_queue_kind: enum {
    //     thread_exit_waiters,
    //     process_exit_waiters,
    //     scheduler,
    //     futex,
    //     channel_recv,
    //     channel_send,
    //     notify_wait,
    //     frame_transient_sleep,
    // },
    /// absolute HPET nanos deadline for futex waits (0 = none)
    futex_deadline_ns: u128 = 0,
    /// scheduler linked list,
    /// requires holding the correct queue's lock to use instead of this thread's lock
    scheduler_queue_node: Queue.Node = .{},
    /// process threads linked list,
    /// requires holding the correct process' lock to use instead of this thread's lock
    process_threads_node: abi.util.QueueNode(@This()) = .{},

    /// a thread is only able to initiate one TLB shootdown at
    /// a time, so this is where it will be allocated from
    tlb_shootdown: caps.TlbShootdown = undefined,

    pub const Queue = @import("thread/Queue.zig");
    pub const UserHandle = abi.caps.Thread;

    pub fn init(from_proc: *caps.Process) !*@This() {
        const thread: *@This() = try caps.slab_allocator.allocator().create(@This());
        thread.* = .{ .proc = from_proc };

        from_proc.lock.lock();
        thread.proc.active_threads.pushBack(thread);
        from_proc.lock.unlock();

        caps.incCount(.thread, .{ .process = from_proc });
        proc.threadCreated();
        return thread;
    }

    pub fn deinitFull(self: *@This()) void {
        caps.decCount(.thread);
        proc.threadDestroyed();

        self.exit(0);

        std.debug.assert(self.lock.tryLock());
        self.lock.giveOwnership();
        self.exec_lock.lock();

        std.debug.assert(self.scheduler_queue_node.inner.extra.isolated);
        std.debug.assert(self.process_threads_node.next == null);
        std.debug.assert(self.process_threads_node.prev == null);
        self.discardReplyLockedExec();

        self.proc.deinit();

        for (self.extra_regs) |extra| {
            if (extra.object) |object| {
                object.deinit();
            }
        }

        caps.slab_allocator.allocator().destroy(self);
    }

    pub fn deinit(self: *@This()) void {
        if (!self.base.refcnt.dec()) return;
        self.deinitFull();
    }

    pub fn switchTo(
        self: *@This(),
        trap: *arch.TrapRegs,
    ) void {
        self.exec_lock.lock();
        trap.* = self.trap;
        self.fx.restore();

        self.proc.vmem.switchTo();
    }

    pub fn switchFrom(
        self: *@This(),
        trap: *const arch.TrapRegs,
    ) void {
        self.fx.save();
        self.trap = trap.*;
        self.exec_lock.unlock();
    }

    pub fn start(self: *@This()) !void {
        try self.proc.start();

        if (conf.LOG_ENTRYPOINT_CODE) {
            // dump the entrypoint code
            var it = self.proc.vmem.data(.{ .raw = self.trap.rip }, false);
            defer it.deinit();

            log.info("{}", .{self.trap});

            var len: usize = 200;
            while (it.next() catch null) |chunk| {
                const limit = @min(len, chunk.len);
                len -= limit;

                log.info("{f}", .{abi.util.hex(@volatileCast(chunk[0..limit]))});
                if (len == 0) break;
            }
        }

        {
            self.lock.lock();
            defer self.lock.unlock();
            if (self.status != .stopped)
                return Error.NotStopped;
            self.status = .running;
        }
        self.base.clone();
        proc.start(self);
    }

    pub fn stop(
        self: *@This(),
        thread: *caps.Thread,
        trap: *arch.TrapRegs,
    ) error{ Retry, NotRunning }!void {
        if (self == thread) return error.NotRunning;

        proc.switchFrom(trap, thread);

        self.lock.lockMultiUnordered(&thread.lock);

        switch (self.status) {
            .stopped, .dead, .stopping, .killing => {
                thread.lock.unlock();
                self.lock.unlock();
                proc.switchUndo(thread);
                return error.NotRunning;
            },
            .running => {
                // TODO: IPI
                self.status = .stopping;
                if (conf.IS_DEBUG and thread.dbg_filter) {
                    log.debug("wait cause: stop", .{});
                }
                const cleanup = self.stop_waiters.pushLockedThreadLocked(
                    &self.lock,
                    thread,
                    0,
                    .waiting,
                );
                thread.lock.unlock();
                self.lock.unlock();
                cleanup.run();
            },
            .ready, .waiting => {
                thread.lock.unlock();
                const res = Queue.removeLockedThread(
                    self,
                    .stopped,
                );
                self.lock.unlock();
                proc.switchUndo(thread);
                return res;
            },
        }
    }

    /// Changes the scheduler priority. If the thread is currently queued, its
    /// queue node is reinserted so the queue stays ordered by the new key.
    pub fn setPriority(self: *@This(), priority: u2) void {
        while (true) {
            self.lock.lock();
            self.priority = priority;

            const queue = self.current_or_previous_queue orelse {
                self.lock.unlock();
                return;
            };
            const queue_lock = self.current_or_previous_queue_lock.?;

            // lock order is queue -> thread; try the queue while holding the
            // thread lock and retry if another CPU owns it (it might be
            // waiting for this thread lock, so blocking here could deadlock)
            if (!queue_lock.tryLock()) {
                self.lock.unlock();
                std.atomic.spinLoopHint();
                continue;
            }
            defer queue_lock.unlock();
            defer self.lock.unlock();

            // the thread could have been dequeued or moved while the queue
            // lock was busy
            if (self.current_or_previous_queue != queue) return;

            const node = &self.scheduler_queue_node;
            if (node.inner.extra.isolated) return; // not actually in the tree

            queue.inner.remove(&node.inner);
            node.key.priority = priority;
            const prev = queue.inner.put(Queue.priorityComparator, &node.inner);
            std.debug.assert(prev == null);
            return;
        }
    }

    pub fn exit(
        self: *@This(),
        exit_code: usize,
    ) void {
        self.proc.exit(exit_code, self);
        self.exitRemote(exit_code);
    }

    pub fn exitRemote(
        self: *@This(),
        exit_code: usize,
    ) void {
        self.lock.lock();
        self.status = .dead;
        self.exit_code = exit_code;
        self.lock.unlock();

        self.wakeWaiters();
    }

    /// Wakes exit and stop waiters. The thread lock is never held while taking
    /// the run-queue lock: each waiter is popped under the lock and queued
    /// after releasing it, which keeps the lock order acyclic.
    pub fn wakeWaiters(self: *@This()) void {
        while (true) {
            self.lock.lock();
            const is_dead = self.status == .dead;
            // exit waiters must only be woken on a real exit, not on a stop
            const exit_waiter = if (is_dead)
                self.exit_waiters.popFirstLocked(&self.lock, .running)
            else
                null;
            const waiter = exit_waiter orelse
                self.stop_waiters.popFirstLocked(&self.lock, .running);
            self.lock.unlock();

            const w = waiter orelse return;

            if (exit_waiter != null) {
                w.exec_lock.lock();
                w.trap.arg0 = self.exit_code;
                w.exec_lock.unlock();
            }

            proc.ready(w);
        }
    }

    pub fn waitExit(
        self: *@This(),
        thread: *caps.Thread,
        trap: *arch.TrapRegs,
    ) error{PermissionDenied}!void {
        if (self == thread) {
            return error.PermissionDenied;
        }

        // early block the thread (or cancel)
        proc.switchFrom(trap, thread);

        self.lock.lockMultiUnordered(&thread.lock);

        if (self.status == .dead) {
            thread.lock.unlock();
            self.lock.unlock();
            proc.switchUndo(thread);
            trap.arg0 = self.exit_code;
            return;
        }

        if (conf.IS_DEBUG and thread.dbg_filter) {
            log.debug("wait cause: threadWaitExit", .{});
        }
        const cleanup = self.exit_waiters.pushLockedThreadLocked(
            &self.lock,
            thread,
            0,
            .waiting,
        );
        thread.lock.unlock();
        self.lock.unlock();
        cleanup.run();
    }

    pub fn getExtraLockedExec(
        self: *@This(),
        idx: u7,
    ) caps.CapabilitySlot {
        self.exec_lock.assertIsLocked();

        const val = self.extra_regs[idx];
        self.extra_regs[idx] = .{
            .object = null,
            .rights = .decode(0),
        };
        return val;
    }

    pub fn setExtraLockedExec(
        self: *@This(),
        idx: u7,
        slot: caps.CapabilitySlot,
    ) void {
        self.exec_lock.assertIsLocked();

        if (self.extra_regs[idx].object) |old_object| {
            old_object.deinit();
        }
        self.extra_regs[idx] = slot;
    }

    /// prepareExtras has to be called for `dst` first
    pub inline fn moveExtraLockedExec(src: *@This(), dst: *@This(), count: u7) void {
        src.exec_lock.assertIsLocked();
        dst.exec_lock.assertIsLocked();

        // effectively always inline this check here
        // but call if count is above 0
        if (count == 0) {
            return;
        } else {
            @branchHint(.cold);
        }

        for (0..count) |idx| {
            const val = src.getExtraLockedExec(@truncate(idx));
            dst.setExtraLockedExec(@truncate(idx), val);
        }
    }

    pub fn readRegs(self: *@This()) Error!abi.sys.ThreadRegs {
        self.lock.lock();
        defer self.lock.unlock();

        // `trap` is owned by the exec lock, not by `lock`. Holding `lock`
        // keeps the status from becoming `.running`, so the exec lock below
        // can only be contended by a kernel path that is already using it.
        switch (self.status) {
            .running, .stopping, .killing => return Error.NotStopped,
            else => {},
        }

        self.exec_lock.lock();
        defer self.exec_lock.unlock();

        var regs: abi.sys.ThreadRegs = undefined;
        inline for (0..comptime abi.util.fieldCount(@typeInfo(abi.sys.ThreadRegs).@"struct")) |i| {
            const name = comptime abi.util.fieldName(@typeInfo(abi.sys.ThreadRegs).@"struct", i);
            @field(regs, name) = @field(self.trap, name);
        }
        return regs;
    }

    pub fn writeRegs(self: *@This(), regs: abi.sys.ThreadRegs) Error!void {
        self.lock.lock();
        defer self.lock.unlock();

        // see `readRegs`
        switch (self.status) {
            .running, .stopping, .killing => return Error.NotStopped,
            else => {},
        }

        self.exec_lock.lock();
        defer self.exec_lock.unlock();

        // only iretq preserves rcx and r11
        self.trap.return_mode = .iretq;
        inline for (0..comptime abi.util.fieldCount(@typeInfo(abi.sys.ThreadRegs).@"struct")) |i| {
            const name = comptime abi.util.fieldName(@typeInfo(abi.sys.ThreadRegs).@"struct", i);
            @field(self.trap, name) = @field(regs, name);
        }
    }

    pub fn setReplyLockedExec(self: *@This(), target: *Thread) void {
        self.exec_lock.assertIsLocked();

        std.debug.assert(self.reply == null);
        std.debug.assert(self != target);
        self.reply = target;
    }

    pub fn takeReplyLockedExec(self: *@This()) ?*Thread {
        self.exec_lock.assertIsLocked();

        const sender = self.reply orelse {
            @branchHint(.cold);
            return null;
        };
        self.reply = null;
        return sender;
    }

    pub fn discardReplyLockedExec(self: *@This()) void {
        self.exec_lock.assertIsLocked();

        if (self.reply) |discarded| {
            @branchHint(.cold);
            self.reply = null;

            // the sender is blocked waiting for a reply: touching its trap
            // frame requires its own exec lock, like every other trap access
            discarded.exec_lock.lock();
            discarded.trap.syscall_id = abi.sys.encode(Error.NoReply);
            discarded.exec_lock.unlock();

            proc.ready(discarded);
        }
    }

    pub fn unhandledPageFault(
        self: *@This(),
        target_addr: usize,
        caused_by: abi.sys.FaultCause,
        ip: usize,
        sp: usize,
        reason: anyerror,
        trap: *arch.TrapRegs,
    ) void {
        if (self.signal_handler != 0) {
            self.signal = abi.sys.Signal{
                .ip = ip,
                .sp = sp,
                .target_addr = target_addr,
                .caused_by = caused_by,
                .signal = .segv,
            };
            trap.rip = self.signal_handler;
            return;
        }

        log.warn(
            \\unhandled page fault 0x{x} (user) ({})
            \\ - thread: {*}
            \\ - caused by: {}
            \\ - ip: 0x{x}
            \\ - sp: 0x{x}
        , .{
            target_addr,
            reason,
            self,
            caused_by,
            ip,
            sp,
        });
        self.proc.vmem.dump();

        while (conf.DEBUG_UNHANDLED_FAULT) {}

        proc.switchFrom(trap, self);
        proc.switchNow(trap);
    }
};
