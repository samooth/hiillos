# HiilloS audit & remediation plan

- Date: 2026-12-09
- Commit: `208459d` (`master`)
- Scope: 88 Zig files, 34,255 LOC under `src`, plus `build.zig` and tooling
- Method: static review (parallel deep reviews of memory, concurrency, IPC/caps, ABI/userspace), line-level verification of top findings, and compile checks with the real toolchains
- Caveat: no runtime testing (QEMU is not installed in this environment). Findings are code-level reasoning; the P0 items were verified by reading the code, the rest are strong leads to reproduce.

## Remediation status (2026-12-14)

All P0-P4 items below are addressed on `master` (`8dbb9d7` and later):

- P0-P2 patches: `f632256` ... `a718c36`.
- P4: `zig build test` is green (20 ABI tests) and runs in CI; `minimum_zig_version` is 0.16.0 and CI pins 0.16.0 (matrix with 0.17.0).
- Toolchain: `zig build`, `zig build test`, `zig build test-kernel` (15 kernel tests) and QEMU boot (1 and 8 CPUs) verified with Zig 0.16.0 and 0.17.0.
- SMP stress (`-Dstress`, `-Dstress_futex`, `-Dstress_tlb`, 8 CPUs) shows no faults; the two remaining race leads (transient TLB-shootdown wake and page-table limbo) have not been reproduced.

## Findings from stress testing (2026-12-14)

- **Scheduler starvation (fixed).** Under a heavy wakeup storm (300 `Notify`
  stress threads) same-priority threads could be starved for tens of seconds:
  the run queue is ordered by accumulated `cpu_time`, and a thread that slept
  keeps its pre-sleep value, so woken threads were continuously inserted ahead
  of long-running ones. `proc.ready` now clamps a woken thread to a monotonic
  run-queue `min_vruntime` (CFS-style), so the virtual time never goes
  backwards. A/B with 30 Notify threads on 8 CPUs: without the clamp 0 futex
  workers started in 15 s; with it, all 100 started and 69 lock acquisitions
  happened. With the full 300-thread storm progress is slow but non-zero
  (119 locks in 60 s). That remaining slowness is proportional-share, not
  starvation: 300 runnable CPU-bound threads on 8 CPUs give each thread ~2.7%
  of a CPU, so init takes ~37x longer to finish spawning; with 30 Notify
  threads (21% share) it completes in seconds. No further scheduler change is
  planned.
- **TLB shootdown stress (`-Dstress_tlb`).** 8 worker threads fault on the same
  fresh frame concurrently (transient remap path) while the main stress thread
  unmaps from another CPU. 45 s, 120 s and 180 s runs on 8 CPUs: no faults.
  With targeted shootdown IPIs a temporary generation counter showed 700+
  map/fault/unmap generations in 20 s, so the shootdown reference counts
  complete and no ACK is lost.
- **Long scheduler stress (`-Dstress`).** 180 s on 8 CPUs with the Notify,
  yield and priority-reinsertion stress: no faults and no panics.
- **`zig build run` disk-image failures.** Not reproduced: builds ran dozens of
  times without failure. Keep the retry advice.
- **NMI/MCE validation.** QEMU would not deliver injected NMIs in this
  environment (KVM and TCG), so the NMI/MCE handlers are verified by builds,
  kernel tests and SMP boots only. LINT1 is now programmed as NMI, which is
  what QEMU's MADT declares (`LAPIC NMI: acpi processor 255 lint 1`).
- **Remaining FIXME review (`src/kernel`, `src/abi`):**
  - `caps/frame.zig` (`self.lock` held in the transient path): the sleeping
    threads now release the frame lock while switching out and re-acquire it
    before enqueueing; a re-check after re-acquiring makes a remap that
    finished meanwhile retry the fault instead of sleeping. The trap is still
    saved before the thread can be woken, so the wakeup race stays closed.
    The initiator of a remap still holds the lock across its switch, because
    the shootdown cannot complete before it sends the IPIs.
  - I/O APIC NMI source entries are now programmed as NMI redirection entries
    (edge, polarity from the MADT flags); `lapic_nmis` entries are logged and
    the ACPI default (LINT1 = NMI) is applied.
  - x2APIC is already preferred whenever the CPU supports it.



## Health matrix

| Check | Status | Detail |
|---|---|---|
| Compile (`zig build check`) | ✅ | with Zig **0.15.1** only |
| Full image (`zig build`) | ✅ | `zig-out/hiillos.img`, 35 MB |
| Formatting | ✅ | `zig fmt --check` clean |
| Unit tests (`zig build test`) | ❌ | 10 compile errors in stale ABI test-only code |
| Runtime / QEMU | ❓ | not runnable here |
| CI | ⚠️ | builds with 0.15.1 but never runs tests; badge says "test" |

## Toolchain matrix

| Compiler | `zig build check` | Notes |
|---|---|---|
| **0.15.1** | ✅ pass | CI-pinned (`.github/workflows/test.yml`); correct version |
| 0.16.0 | ❌ fail | `build.zig:81` `std.posix.getenv` removed; `Run.captureStdOut` now takes options |
| 0.17.0-dev | ❌ fail | same, plus `std.lang.Optimize` renames (`.ReleaseSmall` → `.small`) |

Notes:
- `build.zig.zon` declares `minimum_zig_version = "0.15.2"`, but CI pins 0.15.1. Unify these.
- The limine dependency hash is in the legacy hex format; Zig 0.16+ rejects the whole manifest with `invalid hash: incomplete`.
- `.zvm` has 0.10–0.14, 0.16, 0.17 but no 0.15.x; a verified 0.15.1 lives at `~/.hermes/tools/zig-0.15.1/zig`.
- A project skill with these toolchain facts exists at `.opencode/skills/hiillos-zig-toolchain/SKILL.md`.

## Where the code stands

- **Solid:** production code paths compile cleanly; kernel + all userspace services + initfs image build end-to-end. Recent TLB-shootdown/page-table work is coherent, and the syscall register convention (`TrapRegs` ↔ generated wrapper) is consistent.
- **Not solid:** static review found **3 verified critical defects** and **~14 high-severity issues**, concentrated in refcounting/lifetime management (`Process`, `Thread`, `Vmem`, `Frame`) and process/thread teardown. Independent reviews converged on the same deadlock and lost-wakeup bugs.
- **Test gate:** `zig build test` cannot compile, so no unit tests run at all.

### Verified critical defects

1. `src/kernel/caps/frame.zig:141-148` — `Frame.deinitFull` frees the shared `caps.readonly_zero_page` installed by a lazy read (`updatePage:521`) → zero page returned to `pmem`, later reallocated while still mapped → aliasing/corruption/double free.
2. `src/kernel/call.zig:222-223` → `src/kernel/caps/frame.zig:484` — `frame_dummy_access` passes an unchecked, user-controlled chunk index into `Frame.pageFault` → OOB heap read/write.
3. `src/userspace/root/initfsd.zig:157,167,373-389` — client-controlled inode indexes the initfs tar block array without bounds checks → initfsd crash (safe builds) or OOB read/info leak (ReleaseFast).

## TODO

### P0 — critical (verified)

1. `Frame.deinitFull`: never free the shared readonly zero page (`src/kernel/caps/frame.zig:141`). [S]
2. Bounds-check the chunk index in `frame_dummy_access` → `Frame.pageFault` (`src/kernel/call.zig:222`). [S]
3. Validate inode/tar indices in initfsd `readHeader`/`readFile` (`src/userspace/root/initfsd.zig:373-389`). [S]

### P1 — deadlocks and use-after-free

4. Break the `Process.exit` ↔ `Thread.exit` lock-order deadlock, and the `T.lock` ↔ run-queue order (`src/kernel/caps/proc.zig:82`). [M]
5. Dequeue dead threads from run queues; stop `popFinishLockedThread` from reviving them (`src/kernel/caps/thread/Queue.zig:271`). [M]
6. Fix the `proc_self` refcount imbalance (`src/kernel/call.zig:438`). [S]
7. Wake `exit_waiters` / `stop_waiters` on exit (`src/kernel/caps/proc.zig:26`, `src/kernel/caps/thread.zig`). [M]
8. Guard `thread_stop` against stopping the caller (`src/kernel/caps/thread.zig:188`). [S]

### P2 — memory subsystem and hardening

9. `Vmem`: remove mappings on unmap, fix `refresh` chunk index, `u32` overflow in `Mapping.end`/`overlaps`, bound `DataIterator` to the mapping (`src/kernel/caps/vmem.zig`, `mapping.zig`). [L]
10. `HalVmem`: level-4 `readonlyPage` unreachable in `deinit`, return tables to the pool, fix entry accounting, fix remap leaks (`src/kernel/caps/x86/HalVmem.zig`, `frame.zig:413,579`). [L]
11. Harden the ELF loader (overflow, `filesz <= memsz`, entry check) and `Ring.fromShared` (capacity validation; don't close the global self-vmem) (`src/abi/loader.zig:155`, `src/abi/ring.zig:65,96`). [M]
12. `sys.intToError`/`decode`, HPET duration overflow + reply leak, PM stamp trust, VFS lazy-load/double-close (`src/abi/sys.zig:523`, `src/userspace/hpet/main.zig:166`, `src/userspace/pm/main.zig:304`, `src/userspace/vfs/main.zig:877`). [M]

### P3 — correctness nits

13. ABI helpers: `Queue.popBack`, `id_lru.remove`, `notifyPoll`, `Rect.split`, input thread dying on a full ring (`src/abi/util.zig:504`, `src/abi/id_lru.zig:61`, `src/abi/sys.zig:1076`, `src/gui/lib.zig:154`, `src/userspace/term/main.zig:183`). [M]
14. Build tooling: fat32 end-of-chain and directory overflow, GPT entry counts, profiler inverted exit check (`src/tools/fat32.zig:408`, `src/tools/gpt.zig:134`, `src/tools/qemu_profiler.zig:66`). [M]

### P4 — infrastructure

15. Repair `zig build test` (delete or port the stale test-only ABI code) and add it to CI. [M]
16. Unify the Zig version pin (declared minimum vs CI) and refresh the limine hash so 0.16+ can at least resolve dependencies. [S]

## Verification commands

```sh
ZIG=~/.hermes/tools/zig-0.15.1/zig
$ZIG build check      # passes
$ZIG build            # passes -> zig-out/hiillos.img
$ZIG fmt --check src build.zig
$ZIG build test       # currently fails to compile (10 errors)
```

## Suggested next move

Land P0 as one small patch series, then the P1 cluster (4–8), which is the real reliability risk. Restore the test gate (15) early so fixes can be regression-tested.
