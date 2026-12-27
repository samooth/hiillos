# Networking subsystem plan

Status: M0-M6 done; M7 TCP server (listen/accept + hardening) done (zero-copy follow-up remains). `src/abi/net.zig` has the packet types, wire formats and
parsers (Ethernet, ARP, IPv4, ICMP, UDP, DHCP, DNS, TCP) with host unit tests,
`src/userspace/net_e1000/` is the e1000e driver server and
`src/userspace/netd/` is the protocol stack. It acquires an IPv4 lease via
DHCP (falling back to static 10.0.2.15/24 if no server answers), resolves
names through DNS with a TTL cache, and serves `ping`, `resolve`,
`netinfo` and TCP `connect`/`listen` over IPC. TCP sockets are per-connection IPC
endpoints (a `caps.Sender` returned by `netd`) speaking `SocketProtocol`
(send/recv/close) with inline data chunks. VFS handles `tcp://host:port`
by resolving the target through `netd` and returning the connected socket.
`coreutils http` performs an HTTP/1.0 GET over `tcp://` (verified in QEMU
against a host HTTP server on 10.0.2.2). M6 adds parser fuzzing, bounds
hardening and the QEMU `net-test` integration. M7 adds TCP server listen/accept
(`NetdProtocol.Listen` + `ListenerProtocol`), non-blocking accept (`.retry`),
fixed listener/backlog limits, a pure TCP transition model (`src/abi/net_tcp.zig`)
driving SYN-RCVD and synchronized-state decisions (in-window RST validation,
FIN only consumed when payload is fully accepted), single `tcp_lock` ownership
(no send/routeMac/sleep under lock), SYN-ACK retransmit + stale SYN-RCVD reap
via a timer thread (10s timeout), and a dedicated net-test image/initfs.
`zig build net-test` covers DHCP/ping/DNS/HTTP/HTTPS, guest connect to a closed
host port (`ConnectionRefused`), inbound TCP echo over hostfwd (5 connections,
including 1024-byte payload and FIN-only connection), and a hostfwd probe to a
closed guest port (RST). `Accept` parks detached LPC replies (waiter queue, with
`AcceptTimeout` deadline expiry via timer) so the listener daemon can still
service `CloseRequest`; ARP/DNS/DHCP/ping waits use futex wakeups (tick-woken
for deadlines). Full socket zero-copy remains the Phase 2 follow-up.

Goal: make the URI schemes promised by the README (`tcp://`, `https://`)
real, the microkernel way: no networking in the kernel, drivers and protocol
servers are ordinary capability-holding processes.

## Architecture

```
 app / coreutils / httpc
        |  socket capability (IPC)
        v
      netd  (TCP / UDP / IP / ARP / ICMP / DHCP / DNS)
        |  packet ring (shared Frame) + Notify
        v
   net driver server (e1000e, virtio-net, ...)
        |  MMIO Frame, x86 IRQ, io port caps
        v
      PCI server  ->  hardware
```

- The kernel stays as it is: it only hands out `Frame` (MMIO / DMA),
  `X86Irq`, `X86IoPort` and IPC capabilities.
- `netd` owns the protocol state so TCP does not have to be split across
  servers. A microkernel purist split (`ethd`, `ipd`, `tcpd`) is possible
  later, but a single stack process is much easier to get correct first.
- Each NIC gets its own driver server; the stack talks to one or more of
  them through a small device protocol.

## Components

### 1. NIC driver server (`src/userspace/net_e1000/`)

- Linux-style manifest + resources, like `pci` or `ps2`:
  - `hiillos.net.driver.ipc` (`receiver`) - control/queue endpoint.
  - `hiillos.root.net.bar` (`frame`) - MMIO BAR mapped from the PCI device.
  - `hiillos.net.irq` (`x86_irq`) - interrupt line.
  - `hiillos.net.rx` / `hiillos.net.tx` (`frame`) - DMA rings and packet
    buffers shared with the stack.
- Init: reset the NIC, set up RX/TX descriptor rings, program the MAC from
  the hardware, enable interrupts, then loop on IRQ notifications.
- Start with `e1000e` (simple descriptor rings, well documented and emulated
  by QEMU). `virtio-net` comes second (needs virtqueue handling).

### 2. Stack daemon (`src/userspace/netd/`)

Modules, all inside one process at first. In the current M3 implementation
the packet encoders/parsers live in `src/abi/net.zig` (so they are directly
host-testable) and the stack state, UDP port demux, DHCP client and DNS
client/cache live in `src/userspace/netd/main.zig`; these can be split into
the files below as the stack grows:

| File | Contents |
|------|----------|
| `eth.zig` | Ethernet II framing, demux by ethertype |
| `arp.zig` | ARP cache, request/reply, cache timeouts |
| `ip.zig` | IPv4 header parse/build, checksum, fragmentation (later) |
| `icmp.zig` | echo request/reply (`ping`) |
| `udp.zig` | UDP sockets, port demux |
| `tcp.zig` | TCP state machine, retransmission, window, close |
| `dhcp.zig` | DHCP client (address, gateway, DNS) |
| `dns.zig` | A/AAAA query + cache |
| `socket.zig` | userspace socket objects and the IPC server |

- One worker thread per NIC for RX, one for TX completion, plus a timer
  thread for TCP retransmits / ARP-ARP timeouts.
- Sockets are kernel capabilities (`abi.caps.Socket`, backed by a kernel
  object) handed out by `netd`; a socket is a ring buffer pair plus state
  (`connected`, `listening`, ...). Data goes through shared Frames, not one
  syscall per byte.

### 3. ABI (`src/abi/net.zig`, protocol via `abi.util.Protocol`)

```
SocketRequest   = { domain: ipv4|ipv6, type: stream|dgram }
ConnectRequest  = { socket, addr, port }
BindRequest     = { socket, addr, port }
ListenRequest   = { socket, backlog }
AcceptRequest   = { socket }        -> { socket }
SendRequest     = { socket, data: ring }
RecvRequest     = { socket, data: ring }
CloseRequest    = { socket }
```

Errors reuse `abi.sys.Error` (`ConnectionRefused`, `TimedOut`, ...).

### 4. VFS / URI integration

The VFS already keeps a scheme namespace (`fs://`, `initfs://`, ...) and can
link socket capabilities into it (`SocketNode`). `netd` registers:

- `tcp://` - resolve `host`, connect to `port`, return a connected socket.
- `udp://` - same for datagrams.
- `https://` - handled by an HTTP client (`httpc`) on top of TLS.

Apps then open `tcp://example.com:80` through the same VFS path API they
already use for `fs://`.

### 5. HTTP(S) client (`src/userspace/httpc/`, later)

- HTTP/1.1 request/response over a TCP socket.
- TLS using `std.crypto.tls.Client` (present in Zig 0.16/0.17) for `https://`.

## Configuration

- DHCP by default; static address / DNS from the kernel command line or an
  env map for tests.
- QEMU user-mode networking gives 10.0.2.15/24, gateway 10.0.2.2 and DNS
  10.0.2.3, which is ideal for integration tests without TAP or root.

## Memory and performance

- Phase 1: copy packets through the IPC ring buffers (simplest, correct).
- Phase 2: zero-copy - the driver maps packet buffers, the stack passes
  `Frame` capabilities, and both sides use the existing `abi.ring` index
  rings. This needs careful ownership rules (who frees a buffer) and is a
  good follow-up once the stack works.

## Security model

- No ambient network access: a process only gets a socket through a
  capability from `netd` (or a VFS path it is allowed to open).
- `netd` can restrict bind/listen rights per client.
- The driver only sees its own BAR/IRQ/rings.
- Packet parsing is untrusted input: all lengths are validated, fuzz tests
  for the parsers.

## Testing

1. **Unit tests** (`zig build test`, host): checksums, header parse/build,
   TCP sequence arithmetic, ARP cache, DNS message encode/decode.
2. **Kernel tests** (`zig build test-kernel`): ring buffer ownership.
3. **Integration** (`zig build net-test`): boot the image in QEMU with
   `-netdev user,id=n0 -device e1000e,netdev=n0`, run a script that does
   DHCP, `ping 10.0.2.2`, a DNS query and an HTTP GET to a local test server
   started by the build; the serial log must contain the expected markers.
4. **Fuzzing**: parse arbitrary frames in the unit tests.

## Phases

| Phase | Deliverable | Acceptance |
|-------|-------------|------------|
| M0 | this plan, ABI skeleton, parser unit tests | `zig build test` green |
| M1 | e1000e driver server | RX/TX frames logged in QEMU |
| M2 | Ethernet + ARP + IPv4 + ICMP, `ping` tool | `ping 10.0.2.2` replies in QEMU |
| M3 | UDP + DHCP + DNS | address leased, `example.com` resolved |
| M4 | TCP + socket ABI + `tcp://` scheme | done: HTTP GET over TCP in QEMU (`http 10.0.2.2 18080 /`) |
| M5 | HTTP client + TLS (`https://`) | done: HTTPS GET in QEMU (`http https://10.0.2.2:18443/`) |
| M6 | hardening: limits, fuzzing, CI, net-test (zero-copy follow-up) | fuzz/parser tests + bounds + no-heap-alloc audit + `zig build net-test` markers green |
| M7 | TCP server (listen/accept) + hardening + echo demo | hostfwd echo round-trip in `zig build net-test` green, stale SYN-RCVD reaped, non-blocking accept |

## Open questions

- Real hardware first or QEMU emulation first? (Recommendation: QEMU e1000e,
  then virtio-net, then a real Intel NIC.)
- Should socket objects be kernel capabilities or pure userspace objects
  referenced through `netd` channels? (Recommendation: capability, so
  rights and lifetime are uniform with the rest of the system.)
- IPv6 now or later? (Recommendation: IPv4 first, keep the address type
  generic.)
- Where does the TLS trust store live? (initfs file, served by the VFS.)
