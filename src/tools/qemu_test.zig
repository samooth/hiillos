const std = @import("std");

//

const timeout_ns = 180 * @as(i96, std.time.ns_per_s);

var timed_out = std.atomic.Value(bool).init(false);

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var args_it = std.process.Args.Iterator.init(init.minimal.args);
    defer args_it.deinit();

    _ = args_it.next(); // executable name
    const image = args_it.next() orelse
        return error.@"usage: qemu_test <hiillos-img> <OVMF.fd> <kvm|tcg>";
    const ovmf = args_it.next() orelse
        return error.@"usage: qemu_test <hiillos-img> <OVMF.fd> <kvm|tcg>";
    const accel = args_it.next() orelse
        return error.@"usage: qemu_test <hiillos-img> <OVMF.fd> <kvm|tcg>";

    const use_kvm = std.mem.eql(u8, accel, "kvm");

    var argv: std.ArrayListUnmanaged([]const u8) = .empty;
    defer argv.deinit(gpa);

    try argv.appendSlice(gpa, &.{
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-cpu",
        "qemu64,+rdrand,+rdseed,+rdtscp,+rdpid,+pcid,+tsc,+invtsc",
        "-m",
        "2g",
        "-no-reboot",
        "-serial",
        "stdio",
        "-rtc",
        "base=localtime",
        "-vga",
        "std",
        "-usb",
        "-device",
        "usb-tablet",
        "-display",
        "none",
        // the kernel test runner exits through this device:
        // port 0x501, qemu exit code = (value << 1) | 1
        "-device",
        "isa-debug-exit",
        "-bios",
        ovmf,
        "-smp",
        "1",
    });

    if (use_kvm) {
        try argv.appendSlice(gpa, &.{
            "-enable-kvm",
            "-M",
            "smm=off,accel=kvm",
        });
    } else {
        try argv.appendSlice(gpa, &.{ "-M", "smm=off" });
    }

    try argv.append(gpa, "-drive");
    try argv.append(gpa, try std.fmt.allocPrint(
        init.arena.allocator(),
        "format=raw,file={s}",
        .{image},
    ));

    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });

    const pid = child.id.?;

    const watchdog_job = try std.Thread.spawn(.{}, watchdog, .{ io, pid });
    watchdog_job.detach();

    const stdout_job = try std.Thread.spawn(.{}, stdoutJob, .{
        io,
        child.stdout.?,
    });
    stdout_job.detach();

    const term = try child.wait(io);
    if (timed_out.load(.seq_cst)) return error.@"kernel tests timed out";

    switch (term) {
        .exited => |code| switch (code) {
            3 => std.debug.print("kernel tests passed\n", .{}),
            5 => return error.@"kernel tests failed",
            else => {
                std.debug.print("qemu exited with code {}\n", .{code});
                return error.@"qemu error";
            },
        },
        else => {
            std.debug.print("qemu terminated abnormally: {}\n", .{term});
            return error.@"qemu error";
        },
    }
}

fn watchdog(io: std.Io, pid: std.process.Child.Id) void {
    std.Io.sleep(io, .fromNanoseconds(timeout_ns), .awake) catch {};
    timed_out.store(true, .seq_cst);
    std.posix.kill(pid, std.posix.SIG.KILL) catch {};
}

fn stdoutJob(io: std.Io, stdout: std.Io.File) void {
    var buf: [0x1000]u8 = undefined;
    var stdout_reader = stdout.reader(io, &buf);
    const reader = &stdout_reader.interface;

    while (true) {
        const line = reader.takeDelimiter('\n') catch return orelse return;
        std.debug.print("{s}\n", .{line});
    }
}
