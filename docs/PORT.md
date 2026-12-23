# Zig 0.16 / 0.17 port

The whole project (kernel, ABI, userspace and tools) builds from one source
tree with both **Zig 0.16.0** and **Zig 0.17.0**.

## Verified matrix

| Compiler | `zig build` | `zig build test` | `zig build test-kernel` | QEMU boot (SMP=8) |
|----------|-------------|------------------|-------------------------|------------------|
| 0.16.0   | pass        | pass (20 tests)  | pass (15 tests)         | pass             |
| 0.17.0   | pass        | pass (20 tests)  | pass (15 tests)         | pass             |

`zig build check` passes on both. `build.zig.zon` declares
`minimum_zig_version = "0.16.0"`; 0.15 no longer builds.

## Compatibility strategy

Instead of separate branches, differences are handled at comptime:

- `build.zig` has `const is_017 = builtin.zig_version.minor >= 17` for build
  system API differences (e.g. optimize-mode names `ReleaseSmall` -> `small`).
- `src/abi/util.zig` exposes `is_0_17` for source-level differences.
- `src/abi/conf.zig` derives `IS_DEBUG` from the mode names of the active
  compiler (`Debug`/`ReleaseSafe` vs `debug`/`safe`).

Formatting is only enforced with the 0.16 formatter, because `zig fmt`
reformats many files differently between the two versions.

## The 0.17 kernel no-FPU problem

The kernel is built with `+soft_float` and SSE/MMX/AVX disabled. Zig 0.17's
`compiler_rt` cannot be built for that target: with `soft_float` it fails on a
`c_longdouble` extern compatibility check, and without it `__negdf2` has to
return a value in an SSE register.

The workaround (`addCompilerRtOverride` in `build.zig`):

1. `bundle_compiler_rt = false` for the kernel.
2. Build `compiler_rt` separately for a plain `x86_64-freestanding-none`
   baseline target (SSE allowed) and link it in.
3. `src/kernel/copy.zig` exports strong non-SSE definitions of
   `memcpy`/`memmove`/`memset`/`memcmp` (compiler_rt's are weak), so the kernel
   never executes XMM instructions through compiler-rt helpers.

Kernel code itself must still avoid floating point and the FPU; integer-only
formatters are used in kernel logs.

## Testing

```sh
zig build test          # ABI unit tests, run on the host
zig build test-kernel -Dovmf=/usr/share/ovmf/OVMF.fd
                        # boots the kernel test runner in QEMU
zig build test-kernel -Dkvm=false -Dovmf=/usr/share/ovmf/OVMF.fd
                        # same, with TCG (used by CI)
```

`test-kernel` builds a second image that contains the kernel test runner. The
kernel runs `zig test`-generated tests after initialising memory and caps, then
exits QEMU through `isa-debug-exit` (exit code `(value << 1) | 1`, `3` means
success). The `qemu_test` tool fails the build step on a test failure or a
timeout. `-Dtest` (the test kernel in the normal image) now defaults to false.

SMP stress tests can be enabled with `-Dstress` (scheduler, `Notify` and
priority reinsertion), `-Dstress_futex` and `-Dstress_tlb`; use several CPUs
(e.g. `-Dcpus=8` for `zig build run`, or QEMU directly). `-Dstress` and
`-Dstress_futex` should not be combined: the `Notify` storm starves the futex
threads.

## Known limitations

- Only the 0.16 formatter is enforced.
- The kernel must not use the FPU; this is a soft rule enforced by the target
  features and code review, not by the type system.
- `zig build run` / the disk image step has shown rare unreproducible
  failures; retry before investigating.
