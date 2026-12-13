const std = @import("std");

//

/// Walks the x86_64 frame-pointer chain, filling `buffer` with return addresses.
/// This is intentionally independent of `std.debug`/`std.Options.debug_io`, which
/// are not available on this custom OS target. Only safe to call from a panic
/// handler: it reads raw stack memory without validation.
pub fn captureStack(buffer: []usize) []const usize {
    const builtin = @import("builtin");
    if (builtin.cpu.arch != .x86_64) return buffer[0..0];

    var len: usize = 0;
    var fp: usize = @frameAddress();
    while (len < buffer.len and fp != 0 and fp % @alignOf(usize) == 0) {
        const frame: [*]const usize = @ptrFromInt(fp);
        const next_fp = frame[0];
        const ret_addr = frame[1];
        if (ret_addr != 0) {
            buffer[len] = ret_addr;
            len += 1;
        }
        // the chain must strictly grow upwards
        if (next_fp <= fp) break;
        fp = next_fp;
    }
    return buffer[0..len];
}

pub fn printPanic(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    name: []const u8,
    msg: []const u8,
    addresses: []const usize,
    dwarf_info: anyerror!std.debug.Dwarf,
    sources: []const SourceFile,
) !void {
    try writer.print("{s} panicked: {s}\nstack trace:\n", .{ name, msg });

    var dwarf = dwarf_info catch |err| {
        try writer.print("failed to open DWARF info: {}\n", .{err});
        for (addresses) |r_addr| {
            try writer.print("  \x1B[90m0x{x:0>16}\x1B[0m\n", .{r_addr});
        }
        return;
    };
    defer dwarf.deinit(allocator);

    for (addresses) |r_addr| {
        try printSourceAtAddress(
            allocator,
            writer,
            &dwarf,
            r_addr,
            sources,
        );
    }
}

pub fn printSourceAtAddress(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    debug_info: *std.debug.Dwarf,
    address: usize,
    sources: []const SourceFile,
) !void {
    const builtin = @import("builtin");
    const endian = builtin.cpu.arch.endian();

    const compile_unit = std.debug.Dwarf.findCompileUnit(debug_info, endian, address) catch {
        try writer.print("\x1B[90m0x{x}\x1B[0m\n", .{address});
        return;
    };

    var text_arena_state = std.heap.ArenaAllocator.init(allocator);
    defer text_arena_state.deinit();
    const text_arena = text_arena_state.allocator();

    const sym_name = std.debug.Dwarf.getSymbolName(debug_info, address) orelse "???";
    const compile_unit_name = compile_unit.die.getAttrString(
        debug_info,
        endian,
        std.dwarf.AT.name,
        debug_info.section(.debug_str),
        compile_unit,
    ) catch "???";

    const source_location: ?std.debug.SourceLocation = std.debug.Dwarf.getLineNumberInfo(
        debug_info,
        allocator,
        text_arena,
        endian,
        compile_unit,
        address,
    ) catch null;

    try writer.print("\x1B[1m", .{});

    if (source_location) |sl| {
        try writer.print(
            "{s}:{d}:{d}",
            .{ sl.file_name, sl.line, sl.column },
        );
    } else {
        try writer.print("???:?:?", .{});
    }

    try writer.print(
        "\x1B[0m: \x1B[90m0x{x} in {s} ({s})\x1B[0m\n",
        .{ address, sym_name, compile_unit_name },
    );

    const loc = source_location orelse return;
    const source_file = findSourceFile(loc.file_name, sources) orelse return;

    var source_line: []const u8 = "<out-of-bounds>";
    var lines_iter = std.mem.splitScalar(u8, source_file.contents, '\n');
    for (0..loc.line) |_| {
        source_line = lines_iter.next() orelse "<out-of-bounds>";
    }

    try writer.print("{s}\n", .{source_line});

    const space_needed = @as(usize, @intCast(@max(loc.column, 1) - 1));

    try writer.splatBytesAll(" ", space_needed);
    try writer.writeAll("\x1B[92m^\x1B[0m\n");
}

pub fn findSourceFile(
    path: []const u8,
    sources: []const SourceFile,
) ?SourceFile {
    for_loop: for (sources) |s| {
        // b path is a full absolute path,
        // while a is relative to the git repo

        var a = std.fs.path.componentIterator(s.path);
        var b = std.fs.path.componentIterator(path);

        const a_last = a.last() orelse continue;
        const b_last = b.last() orelse continue;

        if (!std.mem.eql(u8, a_last.name, b_last.name)) continue;

        while (a.previous()) |a_part| {
            const b_part = b.previous() orelse continue :for_loop;
            if (!std.mem.eql(u8, a_part.name, b_part.name)) continue :for_loop;
        }

        return s;
    }

    return null;
}

pub const SourceFile = struct {
    path: []const u8,
    contents: []const u8,
};

pub fn getSelfDwarf(
    allocator: std.mem.Allocator,
    elf_bin: []const u8,
) !std.debug.Dwarf {
    var elf = std.Io.Reader.fixed(elf_bin);

    const header = try std.elf.Header.read(&elf);

    var sections: std.debug.Dwarf.SectionArray = @splat(null);

    for (sectionsHeaders(elf_bin, header)) |shdr| {
        const name = getString(elf_bin, header, shdr.sh_name);
        // std.log.info("shdr: {s}", .{name});

        if (std.mem.eql(u8, name, ".debug_info")) {
            sections[@intFromEnum(std.debug.Dwarf.Section.Id.debug_info)] = .{
                .data = getSectionData(elf_bin, shdr),
                .owned = false,
            };
        } else if (std.mem.eql(u8, name, ".debug_abbrev")) {
            sections[@intFromEnum(std.debug.Dwarf.Section.Id.debug_abbrev)] = .{
                .data = getSectionData(elf_bin, shdr),
                .owned = false,
            };
        } else if (std.mem.eql(u8, name, ".debug_str")) {
            sections[@intFromEnum(std.debug.Dwarf.Section.Id.debug_str)] = .{
                .data = getSectionData(elf_bin, shdr),
                .owned = false,
            };
        } else if (std.mem.eql(u8, name, ".debug_line")) {
            sections[@intFromEnum(std.debug.Dwarf.Section.Id.debug_line)] = .{
                .data = getSectionData(elf_bin, shdr),
                .owned = false,
            };
        } else if (std.mem.eql(u8, name, ".debug_ranges")) {
            sections[@intFromEnum(std.debug.Dwarf.Section.Id.debug_ranges)] = .{
                .data = getSectionData(elf_bin, shdr),
                .owned = false,
            };
        }
    }

    var dwarf: std.debug.Dwarf = .{
        .sections = sections,
    };

    try dwarf.open(allocator, .little);
    return dwarf;
}

fn getString(bin: []const u8, header: std.elf.Header, off: u32) []const u8 {
    const shdrs = sectionsHeaders(bin, header);
    if (header.shstrndx >= shdrs.len) return "";
    const strtab = getSectionData(bin, shdrs[header.shstrndx]);
    if (off >= strtab.len) return "";
    return std.mem.sliceTo(strtab[off..], 0);
}

fn getSectionData(bin: []const u8, shdr: std.elf.Elf64_Shdr) []const u8 {
    if (shdr.sh_offset > bin.len) return "";
    const len = @min(shdr.sh_size, bin.len - shdr.sh_offset);
    return bin[shdr.sh_offset..][0..len];
}

fn sectionsHeaders(bin: []const u8, header: std.elf.Header) []align(1) const std.elf.Elf64_Shdr {
    if (header.shoff > bin.len) return &.{};
    const max_count = (bin.len - header.shoff) / @sizeOf(std.elf.Elf64_Shdr);
    const count = @min(header.shnum, max_count);
    const section_headers: [*]align(1) const std.elf.Elf64_Shdr = @ptrCast(bin.ptr + header.shoff);
    return section_headers[0..count];
}

fn sectionFromSym(start: *const u8, end: *const u8) std.debug.Dwarf.Section {
    const size = @intFromPtr(end) - @intFromPtr(start);
    const addr = @as([*]const u8, @ptrCast(start));
    return .{
        .data = addr[0..size],
        .owned = false,
    };
}
