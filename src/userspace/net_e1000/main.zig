//! Intel e1000e (82574L) NIC driver server.
//!
//! The driver owns the hardware (PCI BAR, IRQ, DMA rings) and exposes the NIC
//! to the protocol stack as a pair of shared packet rings. `netd` creates the
//! rings, asks the driver to bind them (`Setup`) and gets the MAC address back.
//!
//! Flow:
//! - RX: IRQ -> completed descriptors -> push `FrameData` into the RX ring
//! - TX: a thread pops frames from the TX ring and hands them to the NIC

const std = @import("std");
const abi = @import("abi");

const caps = abi.caps;

//

pub const log_level = .info;
pub const std_options = abi.std_options;
pub const panic = abi.panic;
comptime {
    abi.rt.installRuntime();
}

const log = std.log.scoped(.net_e1000);

//

pub export var manifest = abi.loader.Manifest.new(.{
    .name = "net_e1000",
});

/// netd asks for the ring setup / binds the packet rings here
pub export var export_ep = abi.loader.Resource.new(.{
    .name = "hiillos.net.e1000.ep",
    .ty = .receiver,
});

pub export var import_mcfg = abi.loader.Resource.new(.{
    .name = "hiillos.net.mcfg",
    .ty = .frame,
    .note = 1,
});

pub export var import_mcfg_info = abi.loader.Resource.new(.{
    .name = "hiillos.net.mcfg_info",
    .ty = .frame,
    .note = 1,
});

pub export var import_irq_allocator = abi.loader.Resource.new(.{
    .name = "hiillos.net.irq_allocator",
    .ty = .x86_irq_allocator,
});

//

const e1000 = struct {
    // registers
    pub const ctrl = 0x0000;
    pub const status = 0x0008;
    pub const icr = 0x00C0;
    pub const itr = 0x00C4;
    pub const ims = 0x00D0;
    pub const imc = 0x00D8;
    pub const rctl = 0x0100;
    pub const tctl = 0x0400;
    pub const tipg = 0x0410;
    pub const rdbal = 0x2800;
    pub const rdbah = 0x2804;
    pub const rdlen = 0x2808;
    pub const rdh = 0x2810;
    pub const rdt = 0x2818;
    pub const tdbal = 0x3800;
    pub const tdbah = 0x3804;
    pub const tdlen = 0x3808;
    pub const tdh = 0x3810;
    pub const tdt = 0x3818;
    pub const ral = 0x5400;
    pub const rah = 0x5404;

    pub const ctrl_rst: u32 = 1 << 26;
    pub const ctrl_slu: u32 = 1 << 6;
    pub const status_lu: u32 = 1 << 1;

    pub const icr_txdw: u32 = 1 << 0;
    pub const icr_lsc: u32 = 1 << 2;
    pub const icr_rxt0: u32 = 1 << 7;

    pub const rctl_en: u32 = 1 << 1;
    pub const rctl_bam: u32 = 1 << 15;
    pub const rctl_secrc: u32 = 1 << 26;

    pub const tctl_en: u32 = 1 << 1;
    pub const tctl_psp: u32 = 1 << 3;
};

const RxDesc = extern struct {
    buffer_addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,

    const dd: u8 = 1 << 0;
};

const TxDesc = extern struct {
    buffer_addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,

    const cmd_eop: u8 = 1 << 0;
    const cmd_ifcs: u8 = 1 << 1;
    const cmd_rs: u8 = 1 << 3;
    const status_dd: u8 = 1 << 0;
};

const ring_count = 32;
const buffer_size = 2048;
/// the TX descriptor ring starts at the second half of the descriptor page
const tx_desc_offset = 0x800;

var mmio_base: usize = 0;
var mac: abi.net.Mac = abi.net.Mac.zero;

var rx_descs: [*]volatile RxDesc = undefined;
var tx_descs: [*]volatile TxDesc = undefined;
var bufs_vaddr: usize = 0;
var bufs_phys: usize = 0;

var rx_head: usize = 0;
var tx_head: usize = 0;
var tx_tail: usize = 0;
var tx_lock: abi.thread.Mutex = .{};

/// rings shared with `netd`
var pkt_rx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;
var pkt_tx_ring: abi.ring.Ring(abi.net.FrameData) = undefined;

fn regRead(comptime T: type, offset: usize) T {
    const ptr: *volatile T = @ptrFromInt(mmio_base + offset);
    return ptr.*;
}

fn regWrite(comptime T: type, offset: usize, value: T) void {
    const ptr: *volatile T = @ptrFromInt(mmio_base + offset);
    ptr.* = value;
}

fn rxBufferVaddr(index: usize) usize {
    return bufs_vaddr + index * buffer_size;
}

fn rxBufferPhys(index: usize) usize {
    return bufs_phys + index * buffer_size;
}

fn txBufferVaddr(index: usize) usize {
    return bufs_vaddr + (ring_count + index) * buffer_size;
}

fn txBufferPhys(index: usize) usize {
    return bufs_phys + (ring_count + index) * buffer_size;
}

//

pub fn main() !void {
    try abi.rt.initServer();
    log.info("hello from net_e1000", .{});

    const vmem = caps.Vmem.self;

    const mcfg_frame = caps.Frame{ .cap = import_mcfg.handle };
    defer mcfg_frame.close();
    const mcfg_info_frame = caps.Frame{ .cap = import_mcfg_info.handle };
    defer mcfg_info_frame.close();

    const ecam = try vmem.map(mcfg_frame, 0, 0, 0, .{
        .cache = .uncacheable,
        .write = true,
    });
    const mcfg_info_addr = try vmem.map(mcfg_info_frame, 0, 0, 0, .{
        .cache = .uncacheable,
        .write = true,
    });
    const mcfg_info: *const abi.McfgInfoFrame = @ptrFromInt(mcfg_info_addr);

    const dev = findDevice(ecam, mcfg_info.start_pci_bus, mcfg_info.end_pci_bus) orelse {
        log.warn("no e1000e found (start with -Dnet=true)", .{});
        // still answer the Setup request so the stack can report "no NIC"
        // instead of blocking forever
        const ep = caps.Receiver{ .cap = export_ep.handle };
        const msg = try ep.recv();
        _ = msg;
        var reply: abi.lpc.Reply(abi.net.DeviceProtocol.Setup.Response) = .{};
        reply.send(.{ .err = .not_found });
        try ep.reply(try reply.resp.?.asSysMessage());
        abi.process.exit(0);
    };
    log.info("found e1000e at {}.{}.{}", .{ dev.bus, dev.device, dev.function });

    // disable memory decoding while probing the BAR size
    var command = cfgRead(u16, ecam, dev, 0x04);
    cfgWrite(u16, ecam, dev, 0x04, command & ~@as(u16, 0x3));

    const bar0 = cfgRead(u32, ecam, dev, 0x10);
    if (bar0 & 1 != 0) {
        log.err("BAR0 is not an MMIO BAR: 0x{x}", .{bar0});
        return;
    }
    cfgWrite(u32, ecam, dev, 0x10, 0xFFFF_FFFF);
    const bar_mask = cfgRead(u32, ecam, dev, 0x10);
    cfgWrite(u32, ecam, dev, 0x10, bar0);

    const bar_phys: usize = bar0 & ~@as(u32, 0xF);
    const bar_size: usize = @as(usize, ~(bar_mask & ~@as(u32, 0xF))) + 1;
    if (bar_phys == 0 or bar_size < 0x1000) {
        log.err("invalid BAR0 phys=0x{x} size=0x{x}", .{ bar_phys, bar_size });
        return;
    }
    log.info("BAR0 phys=0x{x} size=0x{x}", .{ bar_phys, bar_size });

    // enable memory space, bus mastering and INTx
    command = cfgRead(u16, ecam, dev, 0x04);
    command |= 0x2 | 0x4; // memory space, bus master
    command &= ~@as(u16, 1 << 10); // INTx disable
    cfgWrite(u16, ecam, dev, 0x04, command);

    const interrupt_line = cfgRead(u8, ecam, dev, 0x3C);
    log.info("INTx line={} pin={}", .{ interrupt_line, cfgRead(u8, ecam, dev, 0x3D) });

    const bar_frame = try caps.Frame.createPhysical(bar_phys, bar_size);
    defer bar_frame.close();
    mmio_base = try vmem.map(bar_frame, 0, 0, 0, .{
        .cache = .uncacheable,
        .write = true,
    });

    // IRQ
    const irq_allocator = caps.X86IrqAllocator{ .cap = import_irq_allocator.handle };
    const irq = try caps.X86Irq.create(irq_allocator, interrupt_line);
    defer irq.close();
    const notify = try irq.subscribe();
    defer notify.close();

    // descriptor rings and packet buffers (DMA needs physical addresses).
    // A single (huge) chunk keeps the frame physically contiguous, which is
    // what the DMA descriptors require.
    const desc_frame = try caps.Frame.create(0x1000, .{});
    defer desc_frame.close();
    const bufs_frame = try caps.Frame.create(ring_count * buffer_size * 2, .{
        .page_size_hint = .@"2MiB",
    });
    defer bufs_frame.close();

    const desc_vaddr = try vmem.map(desc_frame, 0, 0, 0, .{
        .cache = .uncacheable,
        .write = true,
    });
    bufs_vaddr = try vmem.map(bufs_frame, 0, 0, 0, .{
        .cache = .uncacheable,
        .write = true,
    });

    // touch every page first: frames are lazily allocated
    @memset(@as([*]u8, @ptrFromInt(desc_vaddr))[0..0x1000], 0);
    @memset(@as([*]u8, @ptrFromInt(bufs_vaddr))[0 .. ring_count * buffer_size * 2], 0);

    const desc_phys = try desc_frame.getPhysAddr();
    bufs_phys = try bufs_frame.getPhysAddr();
    log.info("descs at 0x{x} bufs at 0x{x}", .{ desc_phys, bufs_phys });

    rx_descs = @ptrFromInt(desc_vaddr);
    tx_descs = @ptrFromInt(desc_vaddr + tx_desc_offset);

    // reset the device
    regWrite(u32, e1000.imc, 0xFFFF_FFFF);
    regWrite(u32, e1000.ctrl, regRead(u32, e1000.ctrl) | e1000.ctrl_rst);
    var spins: usize = 0;
    while (regRead(u32, e1000.ctrl) & e1000.ctrl_rst != 0) : (spins += 1) {
        if (spins > 1_000_000) return error.ResetTimeout;
    }
    regWrite(u32, e1000.imc, 0xFFFF_FFFF);

    // MAC address from the hardware
    const ral = regRead(u32, e1000.ral);
    const rah = regRead(u32, e1000.rah);
    mac = .{ .bytes = .{
        @truncate(ral),
        @truncate(ral >> 8),
        @truncate(ral >> 16),
        @truncate(ral >> 24),
        @truncate(rah),
        @truncate(rah >> 8),
    } };
    log.info("MAC {f}", .{mac});

    // bring the link up
    regWrite(u32, e1000.ctrl, regRead(u32, e1000.ctrl) | e1000.ctrl_slu);
    spins = 0;
    while (regRead(u32, e1000.status) & e1000.status_lu == 0) : (spins += 1) {
        if (spins > 10_000_000) {
            log.warn("link is down", .{});
            break;
        }
    }

    // RX ring
    for (0..ring_count) |i| {
        rx_descs[i] = .{
            .buffer_addr = rxBufferPhys(i),
            .length = 0,
            .checksum = 0,
            .status = 0,
            .errors = 0,
            .special = 0,
        };
    }
    regWrite(u32, e1000.rctl, 0);
    regWrite(u32, e1000.rdbal, @truncate(desc_phys));
    regWrite(u32, e1000.rdbah, @truncate(desc_phys >> 32));
    regWrite(u32, e1000.rdlen, ring_count * @sizeOf(RxDesc));
    regWrite(u32, e1000.rdh, 0);
    regWrite(u32, e1000.rdt, ring_count - 1);
    regWrite(u32, e1000.rctl, e1000.rctl_en | e1000.rctl_bam | e1000.rctl_secrc);

    // TX ring
    const tx_desc_phys = desc_phys + tx_desc_offset;
    for (0..ring_count) |i| {
        tx_descs[i] = .{
            .buffer_addr = txBufferPhys(i),
            .length = 0,
            .cso = 0,
            .cmd = 0,
            .status = TxDesc.status_dd,
            .css = 0,
            .special = 0,
        };
    }
    regWrite(u32, e1000.tctl, 0);
    regWrite(u32, e1000.tdbal, @truncate(tx_desc_phys));
    regWrite(u32, e1000.tdbah, @truncate(tx_desc_phys >> 32));
    regWrite(u32, e1000.tdlen, ring_count * @sizeOf(TxDesc));
    regWrite(u32, e1000.tdh, 0);
    regWrite(u32, e1000.tdt, 0);
    regWrite(u32, e1000.tipg, 0x0060_200A);
    regWrite(u32, e1000.tctl, e1000.tctl_en | e1000.tctl_psp | (0x10 << 4) | (0x40 << 12));

    // enable interrupts
    regWrite(u32, e1000.itr, 0);
    regWrite(u32, e1000.ims, e1000.icr_txdw | e1000.icr_lsc | e1000.icr_rxt0);

    // wait for netd to bind the packet rings
    const ep = caps.Receiver{ .cap = export_ep.handle };
    {
        const msg = try ep.recv();
        const request = try abi.lpc.deserialize(abi.net.DeviceProtocol.Request, msg);
        switch (request) {
            inline else => |setup| {
                pkt_rx_ring = try abi.ring.Ring(abi.net.FrameData).fromShared(
                    setup.rx,
                    null,
                );
                pkt_tx_ring = try abi.ring.Ring(abi.net.FrameData).fromShared(
                    setup.tx,
                    null,
                );
            },
        }

        var reply: abi.lpc.Reply(abi.net.DeviceProtocol.Setup.Response) = .{};
        reply.send(.{ .ok = .{ .mac = mac } });
        try ep.reply(try reply.resp.?.asSysMessage());
    }

    // TX frames come from the shared ring; a dedicated thread drains it and
    // submits them to the NIC
    const tx_thread = try caps.Thread.create(caps.Process.self);
    try abi.thread.spawnOptions(txThreadMain, .{}, .{ .thread = tx_thread });

    while (true) {
        _ = notify.wait();

        const icr = regRead(u32, e1000.icr);
        if (icr == 0) continue;

        if (icr & e1000.icr_rxt0 != 0) processRx();
        if (icr & e1000.icr_txdw != 0) processTx();
        if (icr & e1000.icr_lsc != 0) {
            log.info("link status changed: up={}", .{
                regRead(u32, e1000.status) & e1000.status_lu != 0,
            });
        }
    }
}

fn txThreadMain() !void {
    while (true) {
        const frame = pkt_tx_ring.popWait() catch |err| {
            log.err("tx ring pop failed: {}", .{err});
            continue;
        };
        txSend(frame.data[0..frame.len]);
    }
}

fn txSend(frame_bytes: []const u8) void {
    std.debug.assert(frame_bytes.len <= buffer_size);

    tx_lock.lock();
    defer tx_lock.unlock();

    const index = tx_tail;
    const vaddr = txBufferVaddr(index);
    @memcpy(@as([*]u8, @ptrFromInt(vaddr))[0..frame_bytes.len], frame_bytes);

    tx_descs[index].buffer_addr = txBufferPhys(index);
    tx_descs[index].length = @intCast(frame_bytes.len);
    tx_descs[index].cso = 0;
    tx_descs[index].cmd = TxDesc.cmd_eop | TxDesc.cmd_ifcs | TxDesc.cmd_rs;
    tx_descs[index].status = 0;
    tx_descs[index].css = 0;
    tx_descs[index].special = 0;

    tx_tail = (tx_tail + 1) % ring_count;
    regWrite(u32, e1000.tdt, @intCast(tx_tail));
}

fn processTx() void {
    tx_lock.lock();
    defer tx_lock.unlock();

    // only descriptors posted since the last completion are complete
    while (tx_head != tx_tail and tx_descs[tx_head].status & TxDesc.status_dd != 0) {
        tx_descs[tx_head].status = 0;
        tx_head = (tx_head + 1) % ring_count;
    }
}

fn processRx() void {
    while (rx_descs[rx_head].status & RxDesc.dd != 0) {
        const len = rx_descs[rx_head].length;
        const data: []const u8 = @as([*]const u8, @ptrFromInt(rxBufferVaddr(rx_head)))[0..len];

        var frame: abi.net.FrameData = .{
            .len = @intCast(@min(len, abi.net.max_frame)),
            .data = @splat(0),
        };
        @memcpy(frame.data[0..frame.len], data[0..frame.len]);
        pkt_rx_ring.pushWait(frame) catch |err| {
            log.err("rx ring push failed: {}", .{err});
        };

        rx_descs[rx_head].status = 0;
        regWrite(u32, e1000.rdt, @intCast(rx_head));
        rx_head = (rx_head + 1) % ring_count;
    }
}

//

const Device = struct {
    bus: u8,
    device: u8,
    function: u8,
};

fn cfgAddr(ecam: usize, dev: Device, offset: usize) usize {
    return ecam +
        ((@as(usize, dev.bus) << 20) |
            (@as(usize, dev.device) << 15) |
            (@as(usize, dev.function) << 12)) +
        offset;
}

fn cfgRead(comptime T: type, ecam: usize, dev: Device, offset: usize) T {
    const ptr: *volatile T = @ptrFromInt(cfgAddr(ecam, dev, offset));
    return ptr.*;
}

fn cfgWrite(comptime T: type, ecam: usize, dev: Device, offset: usize, value: T) void {
    const ptr: *volatile T = @ptrFromInt(cfgAddr(ecam, dev, offset));
    ptr.* = value;
}

fn findDevice(ecam: usize, bus_start: u8, bus_end: u8) ?Device {
    const e1000e_vendor = 0x8086;
    const e1000e_device = 0x10D3; // 82574L

    var bus: u16 = bus_start;
    while (bus <= bus_end) : (bus += 1) {
        for (0..32) |device| {
            for (0..8) |function| {
                const dev = Device{
                    .bus = @truncate(bus),
                    .device = @truncate(device),
                    .function = @truncate(function),
                };

                if (cfgRead(u16, ecam, dev, 0x00) != e1000e_vendor) continue;
                if (cfgRead(u16, ecam, dev, 0x02) != e1000e_device) continue;
                return dev;
            }
        }
    }

    return null;
}
