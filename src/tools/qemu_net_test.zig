const std = @import("std");

//

const timeout_ns = 120 * @as(i96, std.time.ns_per_s);

var timed_out = std.atomic.Value(bool).init(false);
var saw_dhcp = std.atomic.Value(bool).init(false);
var saw_ping = std.atomic.Value(bool).init(false);
var saw_resolve = std.atomic.Value(bool).init(false);
var saw_http_ok = std.atomic.Value(bool).init(false);
var saw_tls_ok = std.atomic.Value(bool).init(false);
var saw_https_ok = std.atomic.Value(bool).init(false);
var saw_window_manager = std.atomic.Value(bool).init(false);
var saw_fault = std.atomic.Value(bool).init(false);

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var args_it = std.process.Args.Iterator.init(init.minimal.args);
    defer args_it.deinit();

    _ = args_it.next(); // executable name
    const image = args_it.next() orelse
        return error.@"usage: qemu_net_test <hiillos-img> <OVMF.fd> <kvm|tcg>";
    const ovmf = args_it.next() orelse
        return error.@"usage: qemu_net_test <hiillos-img> <OVMF.fd> <kvm|tcg>";
    const accel = args_it.next() orelse
        return error.@"usage: qemu_net_test <hiillos-img> <OVMF.fd> <kvm|tcg>";

    const use_kvm = std.mem.eql(u8, accel, "kvm");

    // setup temp dir + cert + servers
    var setup = try std.process.spawn(io, .{
        .argv = &.{
            "sh",                                                                                                                                                                                                                                                                                                                            "-c",
            "mkdir -p /tmp/hiillos-nettest && printf 'hello-from-hiillos-nettest\\n' > /tmp/hiillos-nettest/index.html && openssl req -x509 -newkey rsa:2048 -keyout /tmp/hiillos-nettest/key.pem -out /tmp/hiillos-nettest/cert.pem -days 365 -nodes -subj '/CN=10.0.2.2' -batch -config /dev/null >/tmp/hiillos-nettest/openssl.log 2>&1",
        },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .inherit,
    });
    switch (try setup.wait(io)) {
        .exited => |code| if (code != 0) return error.@"openssl failed",
        else => return error.@"openssl failed",
    }

    var http_server = try std.process.spawn(io, .{
        .argv = &.{ "python3", "-m", "http.server", "18080", "--bind", "127.0.0.1" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .cwd = .{ .path = "/tmp/hiillos-nettest" },
    });
    defer http_server.kill(io);

    var write_py = try std.process.spawn(io, .{
        .argv = &.{
            "sh",                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          "-c",
            "cat > /tmp/hiillos-nettest/serve_https.py << 'PY'\n" ++ "import http.server, ssl, os\n" ++ "os.chdir('/tmp/hiillos-nettest')\n" ++ "httpd = http.server.HTTPServer(('127.0.0.1', 18443), http.server.SimpleHTTPRequestHandler)\n" ++ "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n" ++ "ctx.load_cert_chain('/tmp/hiillos-nettest/cert.pem','/tmp/hiillos-nettest/key.pem')\n" ++ "httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)\n" ++ "httpd.serve_forever()\n" ++ "PY",
        },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .inherit,
    });
    switch (try write_py.wait(io)) {
        .exited => |code| if (code != 0) return error.@"setup failed",
        else => return error.@"setup failed",
    }

    var https_server = try std.process.spawn(io, .{
        .argv = &.{ "python3", "/tmp/hiillos-nettest/serve_https.py" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer https_server.kill(io);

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
        "-bios",
        ovmf,
        "-smp",
        "4",
        "-netdev",
        "user,id=n0",
        "-device",
        "e1000e,netdev=n0",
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

    while (!timed_out.load(.seq_cst)) {
        if (saw_fault.load(.seq_cst)) break;
        if (saw_dhcp.load(.seq_cst) and saw_ping.load(.seq_cst) and saw_resolve.load(.seq_cst) and
            saw_http_ok.load(.seq_cst) and saw_tls_ok.load(.seq_cst) and saw_https_ok.load(.seq_cst) and
            saw_window_manager.load(.seq_cst))
        {
            child.kill(io);
            _ = child.wait(io) catch {};
            std.debug.print("net tests passed\n", .{});
            return;
        }
        std.Io.sleep(io, .fromNanoseconds(200 * std.time.ns_per_ms), .awake) catch {};
    }

    child.kill(io);
    _ = child.wait(io) catch {};

    std.debug.print("markers: dhcp={} ping={} resolve={} http={} tls={} https={} wm={}\n", .{
        saw_dhcp.load(.seq_cst),
        saw_ping.load(.seq_cst),
        saw_resolve.load(.seq_cst),
        saw_http_ok.load(.seq_cst),
        saw_tls_ok.load(.seq_cst),
        saw_https_ok.load(.seq_cst),
        saw_window_manager.load(.seq_cst),
    });
    if (saw_fault.load(.seq_cst)) std.process.exit(1);
    std.process.exit(1);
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

        if (std.mem.indexOf(u8, line, "DHCP lease:") != null) saw_dhcp.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "ping 10.0.2.2: sent 1 received 1") != null) saw_ping.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "resolve example.com ->") != null) saw_resolve.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "http: HTTP/1.0 200 OK") != null) saw_http_ok.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "http: tls handshake ok") != null) saw_tls_ok.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "http: ok bytes=") != null and saw_tls_ok.load(.seq_cst)) saw_https_ok.store(true, .seq_cst);
        if (std.mem.indexOf(u8, line, "starting window manager") != null) saw_window_manager.store(true, .seq_cst);

        if (std.mem.indexOf(u8, line, "invalid opcode") != null or
            std.mem.indexOf(u8, line, "panic") != null)
        {
            saw_fault.store(true, .seq_cst);
        }
    }
}
