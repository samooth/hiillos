const std = @import("std");
const abi = @import("abi");

const caps = @import("caps.zig");

const Error = abi.sys.Error;

//

pub const Slice = struct {
    bytes: ?[]u8,

    pub fn fromSingle(ptr: anytype) @This() {
        return .{ .bytes = std.mem.asBytes(ptr) };
    }

    pub fn fromSlice(bytes: []const u8) @This() {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *@This()) error{}!?[]u8 {
        defer self.bytes = &.{};
        return self.bytes;
    }

    pub fn deinit(_: *@This()) void {}
};

pub const SliceConst = struct {
    bytes: ?[]const u8,

    pub fn fromSingle(ptr: anytype) @This() {
        return .{ .bytes = std.mem.asBytes(ptr) };
    }

    pub fn fromSlice(bytes: []const u8) @This() {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *@This()) error{}!?[]const u8 {
        defer self.bytes = &.{};
        return self.bytes;
    }

    pub fn deinit(_: *@This()) void {}
};

pub fn tryInterAddressSpaceCopy(
    _src: anytype,
    _dst: anytype,
    _bytes: usize,
    progress: *usize,
) Error!void {
    var src = _src;
    var dst = _dst;
    var bytes = _bytes;

    const Src = @typeInfo(
        @typeInfo(
            @typeInfo(
                @TypeOf(@typeInfo(
                    @TypeOf(src),
                ).pointer.child.next),
            ).@"fn".return_type.?,
        ).error_union.payload,
    ).optional.child;

    const Dst = @typeInfo(
        @typeInfo(
            @typeInfo(
                @TypeOf(@typeInfo(
                    @TypeOf(dst),
                ).pointer.child.next),
            ).@"fn".return_type.?,
        ).error_union.payload,
    ).optional.child;

    var src_cur: Src = &.{};
    var dst_cur: Dst = &.{};

    while (true) {
        if (bytes == 0) break;

        if (src_cur.len == 0)
            src_cur = (try src.next()) orelse return Error.InvalidAddress;
        if (dst_cur.len == 0)
            dst_cur = (try dst.next()) orelse return Error.InvalidAddress;
        if (src_cur.len == 0 or dst_cur.len == 0) return Error.InvalidAddress;

        const limit = @min(bytes, src_cur.len, dst_cur.len);
        bytes -= limit;
        progress.* += limit;

        @memcpy(dst_cur[0..limit], src_cur[0..limit]);
        dst_cur = dst_cur[limit..];
        src_cur = src_cur[limit..];
    }
}

test {
    const a: []const u8 = "hello";
    var b: u64 = 0;

    var src = SliceConst.fromSlice(a);
    defer src.deinit();
    var dst = Slice.fromSingle(&b);
    defer dst.deinit();

    var progress: usize = 0;
    try tryInterAddressSpaceCopy(&src, &dst, 4, &progress);

    if (progress != 4)
        return error.ExpectEqual1;
    if (b != 0x6c6c6568)
        return error.ExpectEqual2;
}

test {
    const a: []const u8 = "hello";
    var b: [8]u8 = @splat(0);

    var src = SliceConst.fromSlice(a);
    defer src.deinit();
    var dst = Slice.fromSingle(&b);
    defer dst.deinit();

    var progress: usize = 0;
    if (Error.InvalidAddress != tryInterAddressSpaceCopy(&src, &dst, 6, &progress))
        return error.ExpectEqual1;

    if (progress != 5)
        return error.ExpectEqual2;
    if (!std.mem.eql(u8, &b, "hello\x00\x00\x00"))
        return error.ExpectEqual3;
}

// On Zig 0.17 the kernel's compiler_rt has to be built for a target where SSE
// is allowed (it cannot be built for the kernel's no-FPU target), so its
// memcpy/memmove may clobber XMM registers. These strong definitions take
// precedence (compiler_rt exports its versions as weak) and stay scalar.
// Volatile accesses keep LLVM from re-vectorizing them or turning them back
// into calls to themselves.
comptime {
    if (abi.util.is_0_17) {
        @export(&memcpyImpl, .{ .name = "memcpy", .linkage = .strong });
        @export(&memmoveImpl, .{ .name = "memmove", .linkage = .strong });
        @export(&memsetImpl, .{ .name = "memset", .linkage = .strong });
        @export(&memcmpImpl, .{ .name = "memcmp", .linkage = .strong });
    }
}

fn memcpyImpl(dest: ?[*]u8, src: ?[*]const u8, len: usize) callconv(.c) ?[*]u8 {
    const d = dest.?;
    const s = src.?;
    var i: usize = 0;
    while (i + @sizeOf(usize) <= len) : (i += @sizeOf(usize)) {
        @as(*align(1) volatile usize, @ptrCast(d + i)).* =
            @as(*align(1) const volatile usize, @ptrCast(s + i)).*;
    }
    while (i < len) : (i += 1) {
        @as(*volatile u8, @ptrCast(&d[i])).* = @as(*const volatile u8, @ptrCast(&s[i])).*;
    }
    return dest;
}

fn memmoveImpl(dest: ?[*]u8, src: ?[*]const u8, len: usize) callconv(.c) ?[*]u8 {
    if (@intFromPtr(dest.?) <= @intFromPtr(src.?)) return memcpyImpl(dest, src, len);

    const d = dest.?;
    const s = src.?;
    var i = len;
    while (i > 0) {
        i -= 1;
        @as(*volatile u8, @ptrCast(&d[i])).* = @as(*const volatile u8, @ptrCast(&s[i])).*;
    }
    return dest;
}

fn memsetImpl(dest: ?[*]u8, value: u8, len: usize) callconv(.c) ?[*]u8 {
    const d = dest.?;
    var pattern: usize = 0;
    for (0..@sizeOf(usize)) |_| pattern = (pattern << 8) | value;
    var i: usize = 0;
    while (i + @sizeOf(usize) <= len) : (i += @sizeOf(usize)) {
        @as(*align(1) volatile usize, @ptrCast(d + i)).* = pattern;
    }
    while (i < len) : (i += 1) {
        @as(*volatile u8, @ptrCast(&d[i])).* = value;
    }
    return dest;
}

fn memcmpImpl(lhs: ?[*]const u8, rhs: ?[*]const u8, len: usize) callconv(.c) i32 {
    const a = lhs.?;
    const b = rhs.?;
    for (0..len) |i| {
        const ca = @as(*const volatile u8, @ptrCast(&a[i])).*;
        const cb = @as(*const volatile u8, @ptrCast(&b[i])).*;
        if (ca != cb) return @as(i32, ca) - @as(i32, cb);
    }
    return 0;
}
