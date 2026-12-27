const std = @import("std");

const is_017 = @import("builtin").zig_version.minor >= 17;

//

const Opts = struct {
    native_target: std.Build.ResolvedTarget,
    user_target: std.Build.ResolvedTarget,
    kernel_target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    optimize_root: std.builtin.OptimizeMode,
    display: bool,
    debug: u2,
    ovmf_fd: []const u8,
    gdb: enum { false, true, wait },
    testing: bool,
    cpus: u8,
    kvm: bool,
    sound: bool,
    raw_initfs: bool,
    comp_level: u8,
    comp_threads: u8,
    fb_log: bool,
    stress: bool,
    stress_futex: bool,
    stress_tlb: bool,
    net: bool,
};

fn isReleaseSmall(mode: anytype) bool {
    // optimize mode variants were renamed in Zig 0.17 (ReleaseSmall -> small)
    const name = @tagName(mode);
    return std.mem.eql(u8, name, "ReleaseSmall") or std.mem.eql(u8, name, "small");
}

fn options(b: *std.Build) Opts {
    const Feature = std.Target.x86.Feature;

    // kernel mode code cannot use fpu so use software impl instead
    var enabled_features = std.Target.Cpu.Feature.Set.empty;
    enabled_features.addFeature(@intFromEnum(Feature.soft_float));

    // kernel mode code cannot use these features (except maybe after they are enabled)
    var disabled_features = std.Target.Cpu.Feature.Set.empty;
    disabled_features.addFeature(@intFromEnum(Feature.mmx));
    disabled_features.addFeature(@intFromEnum(Feature.sse));
    disabled_features.addFeature(@intFromEnum(Feature.sse2));
    disabled_features.addFeature(@intFromEnum(Feature.avx));
    disabled_features.addFeature(@intFromEnum(Feature.avx2));
    disabled_features.addFeature(@intFromEnum(Feature.mmx));

    const user_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .other,
        .abi = .none,
    });

    const kernel_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .freestanding,
        .abi = .none,
        .cpu_features_add = enabled_features,
        .cpu_features_sub = disabled_features,
    });

    const optimize = b.standardOptimizeOption(.{});

    return .{
        .native_target = b.standardTargetOptions(.{}),
        .user_target = user_target,
        .kernel_target = kernel_target,
        .optimize = optimize,

        .optimize_root = b.option(std.builtin.OptimizeMode, "optimize_root",
            \\optimization level for root and initfsd
        ) orelse optimize,

        // QEMU gui true/false
        .display = b.option(bool, "display",
            \\QEMU gui true/false
        ) orelse true,

        // QEMU debug level
        .debug = b.option(u2, "debug",
            \\QEMU debug level
        ) orelse 1,

        // OVMF.fd path
        .ovmf_fd = b.option([]const u8, "ovmf",
            \\OVMF.fd path
        ) orelse b.graph.environ_map.get("OVMF_FD") orelse "/usr/share/ovmf/x64/OVMF.fd",

        // use GDB
        .gdb = b.option(@TypeOf(@as(Opts, undefined).gdb), "gdb",
            \\use GDB
        ) orelse .false,

        // include test runner
        .testing = b.option(bool, "test",
            \\include test runner
        ) orelse false,

        // number of SMP processors, 0 means QEMU default
        .cpus = b.option(u8, "cpus",
            \\number of SMP processors
        ) orelse 4,

        // QEMU KVM hardware acceleration
        .kvm = b.option(bool, "kvm",
            \\QEMU KVM hardware acceleration
        ) orelse true,

        // QEMU virtio-sound device
        .sound = b.option(bool, "sound",
            \\Add virtio-sound device to QEMU
        ) orelse false,

        .raw_initfs = b.option(bool, "raw_initfs",
            \\skip compressing and decompressing initfs.tar with zstd
        ) orelse false,

        // initfs compression level
        .comp_level = b.option(u8, "zst_l",
            \\initfs zstd compression level
        ) orelse 8,

        // initfs compression parallelism
        .comp_threads = b.option(u8, "zst_t",
            \\initfs zstd compression parallelism (0 for auto)
        ) orelse 0,

        .fb_log = b.option(bool, "fb_log",
            \\print debug logs using the framebuffer
        ) orelse false,

        .stress = b.option(bool, "stress",
            \\enable scheduler, notify and priority stress tests in init
        ) orelse false,

        .stress_futex = b.option(bool, "stress_futex",
            \\enable futex stress tests in init (do not combine with -Dstress)
        ) orelse false,

        .stress_tlb = b.option(bool, "stress_tlb",
            \\enable TLB shootdown stress tests in init (use several CPUs)
        ) orelse false,

        .net = b.option(bool, "net",
            \\add an e1000e NIC to QEMU (user mode networking)
        ) orelse false,
    };
}

//

pub fn build(b: *std.Build) !void {
    const opts = options(b);

    const abi = createAbi(b, &opts);
    const gui = createLibGui(b, abi);
    const rbtree = b.dependency("rbtree", .{}).module("rbtree");
    const root_bin = createRootBin(b, &opts, abi);
    const kernel_elf = try createKernelElf(b, &opts, abi, rbtree, opts.testing);
    const initfs_virtual_dir = try createInitfsVirtualDir(b, &opts, abi, gui, rbtree);
    const initfs_tar_zst = try createInitfsTarZst(b, &opts, initfs_virtual_dir, true);
    const hiillos_img = createImg(b, &opts, kernel_elf, initfs_tar_zst, root_bin, true);

    const check_step = b.step("check", "ZLS build check");
    check_step.dependOn(&initfs_virtual_dir.step);
    kernel_elf.addStepDependencies(check_step);
    root_bin.addStepDependencies(check_step);

    runQemuProfiler(b, &opts, kernel_elf, hiillos_img);
    runQemu(b, &opts, hiillos_img);
    const net_test_img = try createNetTestImg(b, &opts, kernel_elf, initfs_virtual_dir, root_bin);
    runQemuNetTests(b, &opts, net_test_img);

    if (!opts.testing) {
        // a second image with the kernel test runner, booted in QEMU
        const test_kernel_elf = try createKernelElf(b, &opts, abi, rbtree, true);
        const test_img = createImg(b, &opts, test_kernel_elf, initfs_tar_zst, root_bin, false);
        runQemuTests(b, &opts, test_img);
    }
}

fn runQemuProfiler(
    b: *std.Build,
    opts: *const Opts,
    kernel_elf: std.Build.LazyPath,
    hiillos_img: std.Build.LazyPath,
) void {
    const profiler = b.addExecutable(.{
        .name = "qemu_profiler",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/qemu_profiler.zig"),
            .target = opts.native_target,
            .optimize = .ReleaseSafe,
        }),
    });

    const run_profiler = b.addRunArtifact(profiler);
    run_profiler.addFileArg(hiillos_img);
    run_profiler.addFileArg(kernel_elf);

    const profile_step = b.step("profile", "run QEMU profiler tool");
    profile_step.dependOn(&run_profiler.step);
}

fn runQemu(
    b: *std.Build,
    opts: *const Opts,
    hiillos_img: std.Build.LazyPath,
) void {
    const qemu_step = b.addSystemCommand(&.{
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-cpu",
        // "host",
        // "qemu64,+rdrand,+rdseed,+rdtscp,+rdpid,+pcid,+invpcid,+pmu,+perfctr_core,+tsc,+invtsc",
        // "qemu64,+rdrand,+rdseed,+rdtscp,+rdpid,+pcid,+pmu,+perfctr_core,+tsc,+invtsc",
        "qemu64,+rdrand,+rdseed,+rdtscp,+rdpid,+pcid,+tsc,+invtsc",
        "-m",
        "2g", // 3m is the absolute minimum right now
        "-no-reboot",
        "-serial",
        "stdio", // "none",
        "-rtc",
        "base=localtime",
        "-vga",
        "std",
        "-usb",
        "-device",
        "usb-tablet",
        // "-boot",
        // "menu=on,strict=on",
        "-drive",
    });

    qemu_step.addPrefixedFileArg("format=raw,file=", hiillos_img);

    if (opts.sound) {
        qemu_step.addArgs(&.{ "-device", "virtio-sound" });
    }

    if (opts.net) {
        qemu_step.addArgs(&.{
            "-netdev", "user,id=n0",
            "-device", "e1000e,netdev=n0",
        });
    }

    if (opts.kvm) {
        qemu_step.addArgs(&.{
            "-enable-kvm",
            "-M",
            "smm=off,accel=kvm",
        });
    }

    if (opts.cpus >= 2) {
        qemu_step.addArgs(&.{
            "-smp",
            b.fmt("{}", .{opts.cpus}),
        });
    }

    if (opts.display) {
        qemu_step.addArgs(&.{
            "-display",
            "gtk,show-cursor=off",
        });
    } else {
        qemu_step.addArgs(&.{
            "-display",
            "none",
        });
    }

    switch (opts.debug) {
        0 => {},
        1 => qemu_step.addArgs(&.{ "-d", "guest_errors" }),
        2 => qemu_step.addArgs(&.{ "-d", "cpu_reset,guest_errors" }),
        3 => qemu_step.addArgs(&.{ "-d", "int,cpu_reset,guest_errors" }),
    }

    const ovmf_fd = opts.ovmf_fd;
    qemu_step.addArgs(&.{ "-bios", ovmf_fd });

    switch (opts.gdb) {
        .false => {},
        .true => {
            qemu_step.addArgs(&.{"-s"});
        },
        .wait => {
            qemu_step.addArgs(&.{ "-s", "-S" });
        },
    }

    const run_step = b.step("run", "Run in QEMU");
    run_step.dependOn(&qemu_step.step);
    run_step.dependOn(b.getInstallStep());
}

fn runQemuTests(
    b: *std.Build,
    opts: *const Opts,
    hiillos_img: std.Build.LazyPath,
) void {
    const runner = b.addExecutable(.{
        .name = "qemu_test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/qemu_test.zig"),
            .target = opts.native_target,
            .optimize = .ReleaseSafe,
        }),
    });

    const run_tests = b.addRunArtifact(runner);
    run_tests.addFileArg(hiillos_img);
    run_tests.addArg(opts.ovmf_fd);
    run_tests.addArg(if (opts.kvm) "kvm" else "tcg");

    const test_step = b.step("test-kernel", "Run kernel unit tests in QEMU");
    test_step.dependOn(&run_tests.step);
}

fn runQemuNetTests(
    b: *std.Build,
    opts: *const Opts,
    hiillos_img: std.Build.LazyPath,
) void {
    const runner = b.addExecutable(.{
        .name = "qemu_net_test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/qemu_net_test.zig"),
            .target = opts.native_target,
            .optimize = .ReleaseSafe,
        }),
    });

    const run_tests = b.addRunArtifact(runner);
    run_tests.addFileArg(hiillos_img);
    run_tests.addArg(opts.ovmf_fd);
    run_tests.addArg(if (opts.kvm) "kvm" else "tcg");
    run_tests.addFileArg(b.path("src/tools/net_test_client.py"));

    const test_step = b.step("net-test", "Run networking integration tests in QEMU");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(b.getInstallStep());
}

fn createImg(
    b: *std.Build,
    opts: *const Opts,
    kernel_elf: std.Build.LazyPath,
    initfs_tar_zst: std.Build.LazyPath,
    root_bin: std.Build.LazyPath,
    install: bool,
) std.Build.LazyPath {
    const limine = b.dependency("limine", .{});

    // create virtual img root
    const wf = b.addWriteFiles();
    _ = wf.addCopyFile(kernel_elf, "boot/kernel");
    _ = wf.addCopyFile(initfs_tar_zst, "boot/initfs.tar.zst");
    _ = wf.addCopyFile(root_bin, "boot/root.bin");
    _ = wf.addCopyFile(b.path("cfg/limine.conf"), "boot/limine/limine.conf");
    _ = wf.addCopyFile(limine.path("limine-uefi-cd.bin"), "boot/limine/limine-uefi-cd.bin");
    _ = wf.addCopyFile(limine.path("BOOTX64.EFI"), "EFI/BOOT/BOOTX64.EFI");

    const disk_image_tool = b.addExecutable(.{
        .name = "disk-image",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/disk_image.zig"),
            .optimize = .Debug,
            .target = opts.native_target,
        }),
    });

    const run_disk_image_tool = b.addRunArtifact(disk_image_tool);
    run_disk_image_tool.addDirectoryArg(wf.getDirectory());
    const hiillos_img = run_disk_image_tool.addOutputFileArg("hiillos.img");

    if (install) {
        const install_img = b.addInstallFile(hiillos_img, "hiillos.img");
        b.getInstallStep().dependOn(&install_img.step);
    }

    return hiillos_img;
}

fn createInitfsVirtualDir(
    b: *std.Build,
    opts: *const Opts,
    abi: *std.Build.Module,
    gui: *std.Build.Module,
    rbtree: *std.Build.Module,
) !*std.Build.Step.WriteFile {

    // create virtual initfs.tar.zst root
    const initfs = b.addNamedWriteFiles("create virtual initfs root");

    try createInitfsTarZstProcesses(b, opts, abi, gui, rbtree, initfs);
    try createInitfsTarZstAssets(b, initfs);

    return initfs;
}

fn createNetTestImg(
    b: *std.Build,
    opts: *const Opts,
    kernel_elf: std.Build.LazyPath,
    initfs_virtual_dir: *std.Build.Step.WriteFile,
    root_bin: std.Build.LazyPath,
) !std.Build.LazyPath {
    const net_initfs = b.addNamedWriteFiles("create net test initfs root");
    _ = net_initfs.addCopyDirectory(initfs_virtual_dir.getDirectory(), ".", .{});
    _ = net_initfs.addCopyDirectory(b.path("src/net_test_initfs"), ".", .{});
    const net_initfs_tar_zst = try createInitfsTarZst(b, opts, net_initfs, false);
    return createImg(b, opts, kernel_elf, net_initfs_tar_zst, root_bin, false);
}

fn createInitfsTarZst(
    b: *std.Build,
    opts: *const Opts,
    initfs_virtual_dir: *std.Build.Step.WriteFile,
    install: bool,
) !std.Build.LazyPath {
    const initfs_tar_zst = b.addSystemCommand(&.{
        "tar",
        "c",
    });
    if (!opts.raw_initfs) {
        initfs_tar_zst.addArg(b.fmt("-Izstd -{} -T{}", .{
            opts.comp_level,
            opts.comp_threads,
        }));
    }
    initfs_tar_zst.addArg("-f");
    const initfs_tar_zst_file = initfs_tar_zst.addOutputFileArg("initfs.tar.zst");
    initfs_tar_zst.addArg("-C");
    initfs_tar_zst.addDirectoryArg(initfs_virtual_dir.getDirectory());
    initfs_tar_zst.addArg(".");

    if (install) {
        const install_initfs_tar_zst = b.addInstallFile(initfs_tar_zst_file, "initfs.tar.zst");
        b.getInstallStep().dependOn(&install_initfs_tar_zst.step);
    }

    return initfs_tar_zst_file;
}

fn createInitfsTarZstProcesses(
    b: *std.Build,
    opts: *const Opts,
    abi: *std.Build.Module,
    gui: *std.Build.Module,
    rbtree: *std.Build.Module,
    initfs: *std.Build.Step.WriteFile,
) !void {
    var userspace_src_dir = try std.Io.Dir.cwd().openDir(
        b.graph.io,
        "src/userspace",
        .{ .iterate = true },
    );
    defer userspace_src_dir.close(b.graph.io);

    var it = userspace_src_dir.iterate();
    while (try it.next(b.graph.io)) |entry| {
        // root doesn't go into initfs.tar.zst
        if (std.mem.eql(u8, entry.name, "root")) continue;

        try createInitfsTarZstProcess(
            b,
            opts,
            abi,
            gui,
            rbtree,
            initfs,
            entry.name,
        );
    }
}

fn createInitfsTarZstProcess(
    b: *std.Build,
    opts: *const Opts,
    abi: *std.Build.Module,
    gui: *std.Build.Module,
    rbtree: *std.Build.Module,
    initfs: *std.Build.Step.WriteFile,
    name: []const u8,
) !void {
    const source = b.pathJoin(&.{
        "src",
        "userspace",
        name,
        "main.zig",
    });
    const path = b.pathJoin(&.{
        "sbin",
        name,
    });

    // coreutils includes TLS crypto; Debug is too slow for key generation on QEMU.
    const proc_optimize = if (std.mem.eql(u8, name, "coreutils") and opts.optimize == std.builtin.OptimizeMode.Debug)
        std.builtin.OptimizeMode.ReleaseSafe
    else
        opts.optimize;

    const proc = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(source),
            .imports = &.{
                .{ .name = "abi", .module = abi },
                .{ .name = "gui", .module = gui },
                .{ .name = "rbtree", .module = rbtree },
            },
            .target = opts.user_target,
            .optimize = proc_optimize,
            .pic = true,
            .strip = false,
        }),
        .use_llvm = true,
    });

    b.installArtifact(proc);

    _ = initfs.addCopyFile(proc.getEmittedBin(), path);
}

fn createInitfsTarZstAssets(
    b: *std.Build,
    initfs: *std.Build.Step.WriteFile,
) !void {
    var asset_dir = try std.Io.Dir.cwd().openDir(b.graph.io, "asset", .{ .iterate = true });
    defer asset_dir.close(b.graph.io);

    var walker = try asset_dir.walk(b.allocator);
    defer walker.deinit();

    while (try walker.next(b.graph.io)) |entry| {
        if (entry.kind != .file) continue;

        _ = initfs.addCopyFile(
            try b.path("asset").join(b.allocator, entry.path),
            entry.path,
        );
    }
}

fn appendSources(b: *std.Build, writer: anytype, sub_path: []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(b.graph.io, sub_path, .{ .iterate = true });
    defer dir.close(b.graph.io);

    var walker = try dir.walk(b.allocator);
    defer walker.deinit();

    while (try walker.next(b.graph.io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const file = try entry.dir.openFile(b.graph.io, entry.basename, .{});
        defer file.close(b.graph.io);

        try writer.print(
            \\    "{s}",
            \\
        , .{entry.path});
    }
}

fn generateSourcesZig(b: *std.Build) !*std.Build.Module {
    // collect all kernel source files for the stack tracer

    var sources_zig_contents: std.Io.Writer.Allocating = .init(b.allocator);
    errdefer sources_zig_contents.deinit();

    const sources_zig_writer = &sources_zig_contents.writer;
    try sources_zig_writer.writeAll(
        \\pub const sources: []const []const u8 = &.{
        \\
    );
    try appendSources(b, sources_zig_writer, "src/kernel");
    try sources_zig_writer.writeAll(
        \\};
        \\
    );

    const kernel_source = b.addWriteFiles();
    const sources_zig = kernel_source.add(
        "sources.zig",
        try sources_zig_contents.toOwnedSlice(),
    );

    // private module: createKernelElf can run twice (normal + test kernel)
    return b.createModule(.{
        .root_source_file = sources_zig,
    });
}

fn createKernelElf(
    b: *std.Build,
    opts: *const Opts,
    abi: *std.Build.Module,
    rbtree: *std.Build.Module,
    testing: bool,
) !std.Build.LazyPath {
    const git_rev_run = b.addSystemCommand(&.{ "git", "rev-parse", "HEAD" });
    // the revision must not be cached across commits
    git_rev_run.has_side_effects = true;
    const git_rev = git_rev_run.captureStdOut(.{});
    const git_rev_mod = b.createModule(.{
        .root_source_file = git_rev,
    });
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(git_rev, .prefix, "git-rev").step);

    const kernel_module = b.createModule(.{
        .root_source_file = b.path("src/kernel/main.zig"),
        .target = opts.kernel_target,
        .optimize = opts.optimize,
        .code_model = .kernel,
        .strip = isReleaseSmall(opts.optimize),
        .imports = &.{
            .{
                .name = "abi",
                .module = abi,
            },
            .{
                .name = "git-rev",
                .module = git_rev_mod,
            },
            .{
                .name = "sources",
                .module = try generateSourcesZig(b),
            },
            .{
                .name = "rbtree",
                .module = rbtree,
            },
        },
    });

    if (testing) {
        const testkernel_elf_step = b.addTest(.{
            .name = "kernel",
            // .target = target,
            // .optimize = optimize,
            // .test_runner = .{ .path = b.path("src/kernel/main.zig"), .mode = .simple },
            // .root_source_file = b.path("src/kernel/test.zig"),
            .test_runner = .{ .path = b.path("src/kernel/test.zig"), .mode = .simple },
            .root_module = kernel_module,
            .use_llvm = true,
        });

        testkernel_elf_step.setLinkerScript(b.path("src/kernel/link/x86_64.ld"));
        // testkernel_elf_step.want_lto = false;
        testkernel_elf_step.pie = false;
        testkernel_elf_step.root_module.addImport("kernel", kernel_module);
        addCompilerRtOverride(b, opts, testkernel_elf_step);

        // not installed: the normal kernel already owns zig-out/bin/kernel
        return testkernel_elf_step.getEmittedBin();
    } else {
        const kernel_elf_step = b.addExecutable(.{
            .name = "kernel",
            .root_module = kernel_module,
            .use_llvm = true,
        });

        kernel_elf_step.setLinkerScript(b.path("src/kernel/link/x86_64.ld"));
        // kernel_elf_step.want_lto = false;
        kernel_elf_step.pie = false;
        addCompilerRtOverride(b, opts, kernel_elf_step);

        b.installArtifact(kernel_elf_step);

        return kernel_elf_step.getEmittedBin();
    }
}

/// Zig 0.17's compiler_rt cannot be built for the kernel target (`+soft_float`
/// with SSE disabled): with `soft_float` it fails on `c_longdouble` extern
/// compatibility, and without it `__negdf2` fails returning an SSE register.
/// The kernel keeps its no-FPU target, but compiler_rt is built for a plain
/// baseline target (SSE available) and linked in separately.
fn addCompilerRtOverride(b: *std.Build, opts: *const Opts, exe: *std.Build.Step.Compile) void {
    if (comptime !is_017) return;

    exe.bundle_compiler_rt = false;

    const crt_module = b.createModule(.{
        .root_source_file = std.Build.LazyPath.zig_lib.path(b, "compiler_rt.zig"),
        .target = b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .freestanding,
            .abi = .none,
        }),
        .optimize = opts.optimize,
        .code_model = .kernel,
    });

    const crt = b.addLibrary(.{
        .name = "compiler_rt_017",
        .root_module = crt_module,
        .linkage = .static,
    });

    exe.root_module.linkLibrary(crt);
}

// create the embedded root.bin
fn createRootBin(
    b: *std.Build,
    opts: *const Opts,
    abi: *std.Build.Module,
) std.Build.LazyPath {
    const root_elf_step = b.addExecutable(.{
        .name = "root",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/userspace/root/main.zig"),
            .target = opts.user_target,
            .optimize = opts.optimize_root,
            .strip = isReleaseSmall(opts.optimize),
        }),
        .use_llvm = true,
    });
    root_elf_step.root_module.addImport("abi", abi);
    root_elf_step.setLinkerScript(b.path("src/userspace/root/link.ld"));

    const root_bin_step = b.addObjCopy(root_elf_step.getEmittedBin(), if (@hasDecl(std.Build.Step.ObjCopy, "RawFormat"))
        .{ .format = std.Build.Step.ObjCopy.RawFormat.bin }
    else
        .{ .format = std.Build.Step.ObjCopy.Format.binary });
    root_bin_step.step.dependOn(&root_elf_step.step);

    b.installArtifact(root_elf_step);

    const install_root_bin = b.addInstallFile(root_bin_step.getOutput(), "root.bin");
    b.getInstallStep().dependOn(&install_root_bin.step);

    return root_bin_step.getOutput();
}

// create the shared ABI library
fn createAbi(b: *std.Build, opts: *const Opts) *std.Build.Module {
    const syscall_generator_tool = b.addExecutable(.{
        .name = "generate_syscall_wrapper",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/generate_syscall_wrapper.zig"),
            .target = opts.native_target,
            .optimize = .ReleaseSafe,
        }),
    });

    const syscall_generator_tool_run = b.addRunArtifact(syscall_generator_tool);
    const syscall_zig = syscall_generator_tool_run.addOutputFileArg("syscall.zig");
    syscall_generator_tool_run.has_side_effects = false;

    const font = createFont(b, opts);

    const mod = b.addModule("abi", .{
        .root_source_file = b.path("src/abi/lib.zig"),
    });
    mod.addAnonymousImport("syscall", .{ .root_source_file = syscall_zig });
    mod.addImport("font", font);

    const config = b.addOptions();
    config.addOption(bool, "fb_log", opts.fb_log);
    config.addOption(bool, "raw_initfs", opts.raw_initfs);
    config.addOption(bool, "stress", opts.stress);
    config.addOption(bool, "stress_futex", opts.stress_futex);
    config.addOption(bool, "stress_tlb", opts.stress_tlb);
    mod.addOptions("config", config);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/abi/lib.zig"),
        .target = opts.native_target,
        .optimize = opts.optimize,
    });
    test_mod.addAnonymousImport("syscall", .{ .root_source_file = syscall_zig });
    test_mod.addImport("font", font);
    test_mod.addOptions("config", config);

    const tests = b.addTest(.{
        .name = "abi-unit-test",
        .root_module = test_mod,
    });
    const tests_step = b.step("test", "run unit tests");
    const run_tests_step = b.addRunArtifact(tests);
    tests_step.dependOn(&run_tests_step.step);

    return mod;
}

// convert the font.bmp into a more usable format
fn createFont(b: *std.Build, opts: *const Opts) *std.Build.Module {
    const font_tool = b.addExecutable(.{
        .name = "generate_font",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/generate_font.zig"),
            .target = opts.native_target,
            .optimize = .ReleaseSafe,
        }),
    });

    const font_tool_run = b.addRunArtifact(font_tool);
    font_tool_run.addFileArg(b.path("asset/font.bmp"));
    const font_zig = font_tool_run.addOutputFileArg("font.zig");
    font_tool_run.has_side_effects = false;

    return b.createModule(.{
        .root_source_file = font_zig,
    });
}

fn createLibGui(b: *std.Build, abi: *std.Build.Module) *std.Build.Module {
    return b.addModule("gui", .{
        .root_source_file = b.path("src/gui/lib.zig"),
        .imports = &.{.{
            .name = "abi",
            .module = abi,
        }},
    });
}
