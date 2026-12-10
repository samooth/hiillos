const std = @import("std");

const abi = @import("lib.zig");
const caps = @import("caps.zig");
const sys = @import("sys.zig");

const log = std.log.scoped(.util);
const Glyph = abi.font.Glyph;
const Error = sys.Error;

//

pub fn fillVolatile(comptime T: type, dest: []volatile T, val: T) void {
    for (dest) |*d| d.* = val;
}

pub fn copyForwardsVolatile(comptime T: type, dest: []volatile T, source: []const T) void {
    for (dest[0..source.len], source) |*d, s| d.* = s;
}

pub const is_0_17 = @import("builtin").zig_version.minor >= 17;

// ELF types moved under `std.elf.Elf64` in Zig 0.17.
pub const Elf64_Phdr = if (@hasDecl(std.elf, "Elf64_Phdr")) std.elf.Elf64_Phdr else std.elf.Elf64.Phdr;
pub const Elf64_Sym = if (@hasDecl(std.elf, "Elf64_Sym")) std.elf.Elf64_Sym else std.elf.Elf64.Sym;
pub const Elf64_Rela = if (@hasDecl(std.elf, "Elf64_Rela")) std.elf.Elf64_Rela else std.elf.Elf64.Rela;

/// Returns `[n]T` filled with `value`.
/// Portable replacement for the `x ** n` array-repeat operator removed in Zig 0.17.
pub fn repeat(comptime T: type, comptime n: usize, value: T) [n]T {
    var items: [n]T = undefined;
    for (&items) |*item| item.* = value;
    return items;
}

/// `@bitCast` that also accepts extern structs, which Zig 0.17 no longer allows.
pub fn bitCast(comptime T: type, value: anytype) T {
    const V = @TypeOf(value);
    comptime std.debug.assert(@sizeOf(V) == @sizeOf(T));
    var out: T = undefined;
    @memcpy(std.mem.asBytes(&out), std.mem.asBytes(&value));
    return out;
}

pub const StructFieldAttrs = if (@hasDecl(std.builtin.Type, "StructField"))
    std.builtin.Type.StructField.Attributes
else
    std.builtin.Type.Struct.FieldAttributes;

pub const UnionFieldAttrs = if (@hasDecl(std.builtin.Type, "UnionField"))
    std.builtin.Type.UnionField.Attributes
else
    std.builtin.Type.Union.FieldAttributes;

/// @typeInfo(...).Struct/Union field access, abstracting 0.16 (`fields`)
/// and 0.17 (`field_names`/`field_types`).
pub fn fieldCount(comptime info: anytype) usize {
    if (comptime @hasField(@TypeOf(info), "fields")) return info.fields.len;
    return info.field_names.len;
}

pub fn fieldName(comptime info: anytype, comptime i: usize) [:0]const u8 {
    if (comptime @hasField(@TypeOf(info), "fields")) return info.fields[i].name;
    return info.field_names[i];
}

pub fn fieldType(comptime info: anytype, comptime i: usize) type {
    if (comptime @hasField(@TypeOf(info), "fields")) return info.fields[i].type;
    return info.field_types[i];
}

/// Fn params, abstracting 0.16 (`params`) and 0.17 (`param_types`).
pub fn fnParamCount(comptime fn_info: anytype) usize {
    if (comptime @hasField(@TypeOf(fn_info), "params")) return fn_info.params.len;
    return fn_info.param_types.len;
}

pub fn fnParamType(comptime fn_info: anytype, comptime i: usize) ?type {
    if (comptime @hasField(@TypeOf(fn_info), "params")) return fn_info.params[i].type;
    return fn_info.param_types[i];
}

pub fn AsVolatile(comptime T: type) type {
    const info = @typeInfo(T).pointer;
    if (comptime @hasField(@TypeOf(info), "attrs")) {
        var attrs = info.attrs;
        attrs.@"volatile" = true;
        return @Pointer(info.size, attrs, info.child, info.sentinel());
    }
    return @Pointer(info.size, .{
        .@"const" = info.is_const,
        .@"volatile" = true,
        .@"allowzero" = info.is_allowzero,
        .@"align" = info.alignment,
        .@"addrspace" = info.address_space,
    }, info.child, info.sentinel());
}

pub fn volat(ptr: anytype) AsVolatile(@TypeOf(ptr)) {
    return ptr;
}

//

pub const Hex = struct {
    bytes: []const u8,

    pub fn format(self: @This(), writer: *std.Io.Writer) !void {
        if (self.bytes.len == 0) return;

        try writer.print("{x:0>2}", .{self.bytes[0]});
        for (self.bytes[1..]) |b| {
            try writer.print(" {x:0>2}", .{b});
        }
    }
};

pub fn hex(bytes: []const u8) Hex {
    return .{ .bytes = bytes };
}

/// print the offset of each field in hex
pub fn debugFieldOffsets(comptime T: type) void {
    const s = @typeInfo(T).Struct;

    const v: T = undefined;

    log.info("struct {any} field offsets:", .{T});
    inline for (0..fieldCount(s)) |i| {
        const name = comptime fieldName(s, i);
        const offs = @intFromPtr(&@field(&v, name)) - @intFromPtr(&v);
        log.info(" - 0x{x}: {s}", .{ offs, name });
    }
}

// less effort than spamming align(1) on every field,
// since zig packed structs are not like in every other language
pub fn pack(comptime T: type) type {
    const s = comptime @typeInfo(T).Struct;
    const n_fields = comptime fieldCount(s);

    var field_names: [n_fields][]const u8 = undefined;
    var field_types: [n_fields]type = undefined;
    var field_attrs: [n_fields]StructFieldAttrs = undefined;
    if (comptime @hasField(@TypeOf(s), "fields")) {
        inline for (s.fields, 0..) |field, i| {
            field_names[i] = field.name;
            field_types[i] = field.type;
            field_attrs[i] = .{
                .@"comptime" = field.is_comptime,
                .@"align" = 1,
                .default_value_ptr = field.default_value_ptr,
            };
        }
    } else {
        inline for (s.field_names, s.field_types, s.field_attrs, 0..) |name, ty, attrs, i| {
            field_names[i] = name;
            field_types[i] = ty;
            field_attrs[i] = attrs;
            field_attrs[i].@"align" = 1;
        }
    }

    return @Struct(s.layout, s.backing_integer, &field_names, &field_types, &field_attrs);
}

pub fn Image(storage: type) type {
    return struct {
        width: u32,
        height: u32,
        pitch: u32,
        bits_per_pixel: u16,
        pixel_array: storage,

        const Self = @This();

        pub fn debug(self: *const Self) void {
            std.log.debug("addr: {*}, size: {d}", .{ self.pixel_array, self.height * self.pitch });
        }

        pub fn subimage(self: *const Self, x: u32, y: u32, w: u32, h: u32) error{OutOfBounds}!Image(@TypeOf(self.pixel_array[0..])) {
            if (self.width < x + w or self.height < y + h) {
                return error.OutOfBounds;
            }

            const offs = x * self.bits_per_pixel / 8 + y * self.pitch;

            return .{
                .width = w,
                .height = h,
                .pitch = self.pitch,
                .bits_per_pixel = self.bits_per_pixel,
                .pixel_array = @ptrCast(self.pixel_array[offs..]),
            };
        }

        pub fn intersection(
            self: *const Self,
            self_x: i32,
            self_y: i32,
            other: anytype,
            other_x: i32,
            other_y: i32,
        ) ?struct { Self, @TypeOf(other) } {
            const sub_aabb = aabbIntersect(
                self.width,
                self.height,
                self_x,
                self_y,
                other.width,
                other.height,
                other_x,
                other_y,
            ) orelse return null;

            const a = self.subimage(
                @intCast(sub_aabb.x - self_x),
                @intCast(sub_aabb.y - self_y),
                sub_aabb.w,
                sub_aabb.h,
            ) catch unreachable;

            const b = other.subimage(
                @intCast(sub_aabb.x - other_x),
                @intCast(sub_aabb.y - other_y),
                sub_aabb.w,
                sub_aabb.h,
            ) catch unreachable;

            return .{ a, b };
        }

        pub fn imageAabbIntersect(
            self: *const Self,
            self_x: i32,
            self_y: i32,
            other_width: u32,
            other_height: u32,
            other_x: i32,
            other_y: i32,
        ) ?Self {
            const sub_aabb = aabbIntersect(
                self.width,
                self.height,
                self_x,
                self_y,
                other_width,
                other_height,
                other_x,
                other_y,
            ) orelse return null;

            return self.subimage(
                @intCast(sub_aabb.x - self_x),
                @intCast(sub_aabb.y - self_y),
                sub_aabb.w,
                sub_aabb.h,
            ) catch unreachable;
        }

        pub fn fill(self: *const Self, col: u32) void {
            const pixel_size = self.bits_per_pixel / 8;

            for (0..self.height) |y| {
                for (0..self.width) |x| {
                    const dst: *volatile [4]u8 = @ptrCast(&self.pixel_array[x * pixel_size + y * self.pitch]);
                    dst.* = @as([4]u8, @bitCast(col));
                }
            }
        }

        pub fn fillHollow(self: *const Self, col: u32, border_width: u32) void {
            // AAAAAAAAAAAAA
            //
            // B           C
            // B           C
            // B           C
            //
            // DDDDDDDDDDDDD

            if (self.width == 0 or self.height == 0 or border_width == 0)
                return;

            if (border_width * 2 >= self.width or border_width * 2 >= self.height)
                return self.fill(col);

            const a = self.subimage(
                0,
                0,
                self.width,
                border_width,
            ) catch unreachable;
            a.fill(col);

            const d = self.subimage(
                0,
                self.height - border_width,
                self.width,
                border_width,
            ) catch unreachable;
            d.fill(col);

            const b = self.subimage(
                0,
                0,
                border_width,
                self.height,
            ) catch unreachable;
            b.fill(col);

            const c = self.subimage(
                self.width - border_width,
                0,
                border_width,
                self.height,
            ) catch unreachable;
            c.fill(col);
        }

        pub fn fillGlyph(self: *const Self, glyph: *const Glyph, fg: u32, bg: u32) void {
            // if (self.width != 16) {
            //     return
            // }

            const pixel_size = self.bits_per_pixel / 8;

            for (0..self.height) |y| {
                for (0..self.width) |x| {
                    const bit: u8 = @truncate((glyph.img[y] >> @intCast(x)) & 1);
                    const dst: *volatile [4]u8 = @ptrCast(&self.pixel_array[x * pixel_size + y * self.pitch]);
                    dst.* = @as([4]u8, @bitCast(if (bit == 0) bg else fg));
                }
            }
        }

        pub fn copyTo(from: *const Self, to: anytype) error{ SizeMismatch, BppMismatch }!void {
            if (from.width != to.width or from.height != to.height) {
                return error.SizeMismatch;
            }

            if (from.bits_per_pixel != to.bits_per_pixel) {
                return error.BppMismatch;
            }

            const from_row_width = from.width * from.bits_per_pixel / 8;
            const to_row_width = to.width * to.bits_per_pixel / 8;

            for (0..to.height) |y| {
                const from_row = y * from.pitch;
                const to_row = y * to.pitch;
                const from_row_slice = from.pixel_array[from_row .. from_row + from_row_width];
                const to_row_slice = to.pixel_array[to_row .. to_row + to_row_width];
                @memcpy(to_row_slice, from_row_slice);
            }
        }

        pub fn copyPixelsTo(from: *const Self, to: anytype) error{SizeMismatch}!void {
            if (from.width != to.width or from.height != to.height) {
                return error.SizeMismatch;
            }

            if (from.bits_per_pixel == to.bits_per_pixel) {
                return copyTo(from, to) catch unreachable;
            }

            const from_pixel_size = from.bits_per_pixel / 8;
            const to_pixel_size = to.bits_per_pixel / 8;

            for (0..to.height) |y| {
                for (0..to.width) |x| {
                    const from_idx = x * from_pixel_size + y * from.pitch;
                    const from_pixel: *const volatile Colour = @ptrCast(&from.pixel_array[from_idx]);

                    const to_idx = x * to_pixel_size + y * to.pitch;
                    const to_pixel: *volatile Colour = @ptrCast(&to.pixel_array[to_idx]);

                    // print("loc: {d},{d}", .{ x, y });
                    // print("from: {*} to: {*}", .{ from_pixel, to_pixel });

                    to_pixel.* = from_pixel.*;
                }
            }
        }

        pub fn blitTo(
            from: *const Self,
            to: anytype,
            comptime alpha_blending: bool,
        ) error{SizeMismatch}!void {
            if (from.width != to.width or from.height != to.height) {
                return error.SizeMismatch;
            }

            const from_pixel_size = from.bits_per_pixel / 8;
            const to_pixel_size = to.bits_per_pixel / 8;

            for (0..to.height) |y| {
                for (0..to.width) |x| {
                    const from_idx = x * from_pixel_size + y * from.pitch;
                    const from_pixel: *const volatile Colour = @ptrCast(&from.pixel_array[from_idx]);

                    const to_idx = x * to_pixel_size + y * to.pitch;
                    const to_pixel: *volatile Colour = @ptrCast(&to.pixel_array[to_idx]);

                    // if (x == 0 and y == 0) {
                    //     log.debug("from = {}, to = {}", .{ from_pixel.*, to_pixel.* });
                    // }

                    if (alpha_blending) {
                        const f255 = @Vector(3, f32){ 255.0, 255.0, 255.0 };
                        const f1 = @Vector(3, f32){ 1.0, 1.0, 1.0 };

                        const from_rgb = @Vector(3, f32){
                            @floatFromInt(from_pixel.r),
                            @floatFromInt(from_pixel.g),
                            @floatFromInt(from_pixel.b),
                        } / f255;
                        const from_a = @as(f32, @floatFromInt(from_pixel.a)) / 255.0;
                        const from_av = @Vector(3, f32){ from_a, from_a, from_a };
                        const to_rgb = @Vector(3, f32){
                            @floatFromInt(to_pixel.r),
                            @floatFromInt(to_pixel.g),
                            @floatFromInt(to_pixel.b),
                        } / f255;
                        const to_a = @as(f32, @floatFromInt(to_pixel.a)) / 255.0;
                        const to_av = @Vector(3, f32){ to_a, to_a, to_a };

                        const final = (from_rgb * from_av + to_rgb * to_av * (f1 - from_av)) * f255;
                        const final_a = (from_a + to_a * (1.0 - from_a)) * 255.0;

                        to_pixel.* = .{
                            .r = @intFromFloat(final[0]),
                            .g = @intFromFloat(final[1]),
                            .b = @intFromFloat(final[2]),
                            .a = @intFromFloat(final_a),
                        };
                    } else {
                        const _to = to_pixel.*;
                        const _from = from_pixel.*;
                        const alpha: u1 = @intFromBool(_from.a != 0);

                        to_pixel.* = .{
                            .r = _from.r * alpha + _to.r * (1 - alpha),
                            .g = _from.g * alpha + _to.g * (1 - alpha),
                            .b = _from.b * alpha + _to.b * (1 - alpha),
                            .a = 255,
                        };
                    }

                    // if (x == 0 and y == 0) {
                    //     log.debug("final = {}", .{to_pixel.*});
                    // }
                }
            }
        }
    };
}

pub const Colour = extern struct {
    b: u8 = 0,
    g: u8 = 0,
    r: u8 = 0,
    a: u8 = 0xff,

    pub fn hex(name: []const u8) !@This() {
        if (name.len != 7 and name.len != 9) {
            return error.InvalidHexCode;
        }

        std.debug.assert(name[0] == '#');
        const num = try std.fmt.parseInt(u32, name[1..], 16);

        return .{
            .r = @truncate((num & 0x00_ff_00_00) >> 16),
            .g = @truncate((num & 0x00_00_ff_00) >> 8),
            .b = @truncate(num & 0x00_00_00_ff),
            .a = if (name.len == 7) 255 else @truncate(num >> 24),
        };
    }

    pub fn mono(brightness: u8) @This() {
        return .{ .r = brightness, .g = brightness, .b = brightness };
    }

    pub const red: Colour = .{ .r = 0xff };
    pub const green: Colour = .{ .g = 0xff };
    pub const blue: Colour = .{ .b = 0xff };
    pub const yellow: Colour = .{ .r = 0xff, .g = 0xff };
    pub const cyan: Colour = .{ .g = 0xff, .b = 0xff };
    pub const magenta: Colour = .{ .r = 0xff, .b = 0xff };

    pub const orange: Colour = .{ .r = 0xff, .g = 0x80 };
    pub const pink: Colour = .{ .r = 0xff, .b = 0x80 };
    pub const purple: Colour = .{ .b = 0xff, .r = 0x80 };

    pub const white: Colour = .mono(0xff);
    pub const light_grey: Colour = .mono(0x87);
    pub const grey: Colour = .mono(0x37);
    pub const dark_grey: Colour = .mono(0x0c);
    pub const black: Colour = .mono(0x00);
};

//

pub fn aabbIntersect(
    self_width: u32,
    self_height: u32,
    self_x: i32,
    self_y: i32,
    other_width: u32,
    other_height: u32,
    other_x: i32,
    other_y: i32,
) ?struct { x: i32, y: i32, w: u32, h: u32 } {
    const self_xmin: isize = @as(isize, self_x);
    const self_xmax: isize = @as(isize, self_x) + self_width;
    const self_ymin: isize = @as(isize, self_y);
    const self_ymax: isize = @as(isize, self_y) + self_height;

    const other_xmin: isize = @as(isize, other_x);
    const other_xmax: isize = @as(isize, other_x) + other_width;
    const other_ymin: isize = @as(isize, other_y);
    const other_ymax: isize = @as(isize, other_y) + other_height;

    const xmin: isize = @max(self_xmin, other_xmin);
    const xmax: isize = @min(self_xmax, other_xmax);
    const ymin: isize = @max(self_ymin, other_ymin);
    const ymax: isize = @min(self_ymax, other_ymax);

    if (xmin > xmax or ymin > ymax) return null;

    return .{
        .x = std.math.cast(i32, xmin) orelse return null,
        .y = std.math.cast(i32, ymin) orelse return null,
        .w = @intCast(xmax - xmin),
        .h = @intCast(ymax - ymin),
    };
}

//

// TODO: std.DoublyLinkedList is now a suitable replacement
pub fn Queue(
    comptime T: type,
    comptime node_field: []const u8,
) type {
    return struct {
        head: ?*T = null,
        tail: ?*T = null,

        pub fn pushBack(self: *@This(), new: *T) void {
            @field(new, node_field).next = null;

            if (self.tail) |tail| {
                @field(new, node_field).prev = tail;
                @field(tail, node_field).next = new;
            } else {
                @field(new, node_field).prev = null;
                self.head = new;
            }

            self.tail = new;
        }

        pub fn pushFront(self: *@This(), new: *T) void {
            @field(new, node_field).prev = null;

            if (self.head) |head| {
                @field(new, node_field).next = head;
                @field(head, node_field).prev = new;
            } else {
                @field(new, node_field).next = null;
                self.tail = new;
            }

            self.head = new;
        }

        pub fn popBack(self: *@This()) ?*T {
            const head = self.head orelse return null;
            const tail = self.tail.?;

            if (head == tail) {
                self.head = null;
                self.tail = null;
            } else {
                const second_last = @field(tail, node_field).prev.?;
                @field(second_last, node_field).next = null;
                self.tail = second_last;
            }

            if (abi.conf.IS_DEBUG) {
                @field(tail, node_field) = .{};
            }

            return tail;
        }

        pub fn popFront(self: *@This()) ?*T {
            const head = self.head orelse return null;
            const tail = self.tail.?;

            if (head == tail) {
                self.head = null;
                self.tail = null;
            } else {
                const second = @field(head, node_field).next.?;
                @field(second, node_field).prev = null;
                self.head = second;
            }

            if (abi.conf.IS_DEBUG) {
                @field(head, node_field) = .{};
            }

            return head;
        }

        pub fn remove(self: *@This(), node: *T) void {
            defer if (abi.conf.IS_DEBUG) {
                @field(node, node_field) = .{};
            };

            const head = self.head.?;
            const tail = self.tail.?;

            // special case: it is the only node
            if (head == tail) {
                self.head = null;
                self.tail = null;
                return;
            }

            // special case: it is the first node
            if (&@field(head, node_field) ==
                &@field(node, node_field))
            {
                const second = @field(node, node_field).next.?;
                @field(second, node_field).prev = null;
                self.head = second;
                return;
            }

            // special case: it is the last node
            if (&@field(tail, node_field) ==
                &@field(node, node_field))
            {
                const second_last = @field(node, node_field).prev.?;
                @field(second_last, node_field).next = null;
                self.tail = second_last;
                return;
            }

            // or it is somewhere in the middle
            const prev = @field(node, node_field).prev.?;
            const next = @field(node, node_field).next.?;
            @field(prev, node_field).next = next;
            @field(next, node_field).prev = prev;
        }

        pub const Iterator = struct {
            nth: usize = 0,
            current: ?*T,

            pub fn next(self: *@This()) ?*T {
                const _next = self.current orelse return null;
                self.nth +%= 1;
                self.current = @field(_next, node_field).next;
                return _next;
            }
        };

        pub fn iterator(self: *const @This()) Iterator {
            return .{ .current = self.head };
        }

        pub fn isEmpty(self: *const @This()) bool {
            const is_empty = self.head == null;
            std.debug.assert(!is_empty or self.tail == null); // only zero or both can be null at a time
            return is_empty;
        }

        pub fn len(self: *const @This()) usize {
            var it = self.iterator();
            while (it.next()) |_| {}
            return it.nth;
        }
    };
}

pub fn QueueNode(comptime T: type) type {
    return struct {
        prev: ?*T = null,
        next: ?*T = null,
    };
}

test "Queue.stress_test" {
    const Test = struct {
        node: QueueNode(@This()) = .{},
    };

    const alloc = std.testing.allocator;

    var rng = std.Random.DefaultPrng.init(std.testing.random_seed);
    const rand = rng.random();

    var queue: Queue(Test, "node") = .{};

    for (0..100_000) |_| {
        switch (rand.intRangeAtMostBiased(u3, 0, 4)) {
            0 => {
                const before = queue.len();
                queue.pushBack(try alloc.create(Test));
                const after = queue.len();
                try std.testing.expect(before + 1 == after);
            },
            1 => {
                const before = queue.len();
                queue.pushFront(try alloc.create(Test));
                const after = queue.len();
                try std.testing.expect(before + 1 == after);
            },
            2 => {
                const before = queue.len();
                if (queue.popBack()) |item| {
                    alloc.destroy(item);
                    const after = queue.len();
                    try std.testing.expect(before == after + 1);
                } else {
                    try std.testing.expect(before == 0);
                }
            },
            3 => {
                const before = queue.len();
                if (queue.popFront()) |item| {
                    alloc.destroy(item);
                    const after = queue.len();
                    try std.testing.expect(before == after + 1);
                } else {
                    try std.testing.expect(before == 0);
                }
            },
            4 => {
                const nth: usize = switch (rand.intRangeAtMostBiased(u2, 0, 2)) {
                    0 => 0,
                    1 => 1,
                    2 => queue.len() -| 1,
                    else => unreachable,
                };

                var it = queue.iterator();
                for (0..nth) |_| _ = it.next();

                const item = it.current orelse {
                    try std.testing.expect(queue.len() <= nth);
                    continue;
                };

                const before = queue.len();
                queue.remove(item);
                alloc.destroy(item);
                const after = queue.len();
                try std.testing.expect(before == after + 1);
            },
            else => unreachable,
        }
    }

    try std.testing.expect(queue.len() <= 1_000);

    for (0..queue.len()) |_| {
        alloc.destroy(queue.popFront() orelse return error.LengthPopCountMismatch);
    }

    try std.testing.expect(queue.popFront() == null);
    try std.testing.expect(queue.len() == 0);
    if (comptime @hasDecl(@TypeOf(std.testing.allocator_instance), "detectLeaks")) {
        try std.testing.expect(std.testing.allocator_instance.detectLeaks() == 0);
    }
}

// TODO: automatically convert tuples with just one item into that item
// TODO: check extra caps count when deserializing
// TODO: check cap types when deserializing
/// this fucking monstrosity converts a simple specification type
/// into a Client and Server based on the hiillos IPC system
/// look at `VmProtocol` for an example
pub fn Protocol(comptime spec: type) type {
    @setEvalBranchQuota(100_000);

    const info = comptime @typeInfo(spec);
    if (info != .@"struct")
        @compileError("Protocol input has to be a struct");

    if (info.@"struct".is_tuple)
        @compileError("Protocol input has to be a struct");

    const Variant = struct {
        /// the tuple input
        input_ty: type,
        /// the tuple output
        output_ty: type,

        /// struct containing `serialize` and `deserialize` fns
        /// to convert `input_ty` to a message
        /// and message to `input_ty`
        input_converter: type,
        /// struct containing `serialize` and `deserialize` fns
        /// to convert `output_ty` to a message
        /// and message to `output_ty`
        output_converter: type,

        handler: []const u8,
        // handler: fn (msg: *sys.Message) void,
    };

    const n_fields = comptime fieldCount(info.@"struct");
    var variants: [n_fields]Variant = undefined;

    var handlers_names: [n_fields][]const u8 = undefined;
    var handlers_types: [n_fields]type = undefined;
    var handlers_attrs: [n_fields]StructFieldAttrs = undefined;

    var message_variant_names: [n_fields][]const u8 = undefined;
    var message_variant_values: [n_fields]u8 = undefined;
    inline for (0..n_fields) |i| {
        message_variant_names[i] = fieldName(info.@"struct", i);
        message_variant_values[i] = @intCast(i);
    }
    const MessageVariant: type = @Enum(
        if (message_variant_names.len == 0) void else u8,
        .exhaustive,
        &message_variant_names,
        &message_variant_values,
    );

    inline for (0..n_fields) |i| {
        const field_name = fieldName(info.@"struct", i);
        const field_type = fieldType(info.@"struct", i);
        // RPC call param serializer/deserializer
        var input_msg: MessageUsage = .{};
        // RPC call result serializer/deserializer
        var output_msg: MessageUsage = .{};

        // the arg "0" is an enum of the call type
        _ = input_msg.addType(MessageVariant);

        const field_info = comptime @typeInfo(field_type);
        if (field_info != .@"fn")
            @compileError("Protocol input struct fields have to be of type fn");

        if (field_info.@"fn".is_generic)
            @compileError("Protocol input functions cannot be generic");

        const return_ty = @typeInfo(field_info.@"fn".return_type.?);
        if (return_ty == .@"struct" and return_ty.@"struct".is_tuple) {
            inline for (0..fieldCount(return_ty.@"struct")) |ri| {
                _ = output_msg.addType(fieldType(return_ty.@"struct", ri));
            }
        } else {
            _ = output_msg.addType(field_info.@"fn".return_type.?);
        }

        inline for (0..fnParamCount(field_info.@"fn")) |pi| {
            const param_ty = fnParamType(field_info.@"fn", pi) orelse
                @compileError("Protocol input function parameters have to have types");

            _ = input_msg.addType(param_ty);
        }

        input_msg.finish(true);
        output_msg.finish(false);

        // if (true)
        //     @compileError(std.fmt.comptimePrint("input_ty={}", .{input_msg.MakeIo()}));

        const input_converter = input_msg.makeConverter();
        const output_converter = output_msg.makeConverter();
        const input_ty = input_msg.MakeIo();
        const output_ty = output_msg.MakeIo();

        variants[i] = Variant{
            .input_converter = input_converter,
            .output_converter = output_converter,
            .input_ty = input_ty,
            .output_ty = output_ty,
            .handler = field_name,
        };

        handlers_names[i] = field_name;
        handlers_types[i] = fn (ctx: anytype, sender: u32, req: TupleWithoutFirst(input_ty)) output_ty;
        handlers_attrs[i] = .{
            .@"comptime" = false,
            .@"align" = @alignOf(field_type),
            .default_value_ptr = null,
        };
    }

    const variants_const = variants; // ok zig randomly doesnt like accessing vars from nested things

    const Handlers = @Struct(.auto, null, &handlers_names, &handlers_types, &handlers_attrs);
    _ = Handlers;

    return struct {
        fn ReturnType(comptime id: MessageVariant) type {
            return fieldType(info.@"struct", @intFromEnum(id));
        }

        fn VariantOf(comptime id: MessageVariant) Variant {
            return variants_const[@intFromEnum(id)];
        }

        pub fn replyTo(rx: caps.Reply, comptime id: MessageVariant, output: VariantOf(id).output_ty) sys.Error!void {
            var msg: sys.Message = undefined;
            try variants_const[@intFromEnum(id)].output_converter.serialize(&msg, output);
            try rx.reply(msg);
        }

        pub fn Client() type {
            return struct {
                tx: caps.Sender,

                pub fn init(tx: caps.Sender) @This() {
                    return .{ .tx = tx };
                }

                pub fn call(self: @This(), comptime id: MessageVariant, args: TupleWithoutFirst(VariantOf(id).input_ty)) sys.Error!VariantOf(id).output_ty {
                    const variant = VariantOf(id);

                    var msg: sys.Message = undefined;
                    const inputs = if (@TypeOf(args) == void) .{id} else .{id} ++ args;
                    try variant.input_converter.serialize(&msg, inputs);
                    // std.log.info("send <- msg={}", .{msg});
                    msg = try self.tx.call(msg);
                    // std.log.info("call -> msg={}", .{msg});
                    return (try variant.output_converter.deserialize(&msg)).?; // FIXME:
                }
            };
        }

        pub const ServerConfig = struct {
            Context: type = void,
            scope: ?@TypeOf(.enum_literal) = null,
        };

        pub fn Server(comptime config: ServerConfig, comptime handlers: anytype) type {
            return struct {
                rx: caps.Receiver,
                ctx: config.Context,
                comptime logger: ?@TypeOf(.enum_literal) = config.scope,
                comptime handlers: @TypeOf(handlers) = handlers,

                pub fn init(ctx: config.Context, rx: caps.Receiver) @This() {
                    return .{ .ctx = ctx, .rx = rx };
                }

                pub fn process(self: @This(), msg: *sys.Message) Error!void {
                    const variant = variants_const[0].input_converter.deserializeVariant(msg).?; // FIXME:
                    if (self.logger) |s|
                        std.log.scoped(s).debug("handling {s}", .{@tagName(variant)});
                    defer if (self.logger) |s|
                        std.log.scoped(s).debug("handling {s} done", .{@tagName(variant)});

                    // hopefully gets converted into a switch
                    switch (variant) {
                        inline else => |s| {
                            const v = variants_const[@intFromEnum(s)];

                            const sender = msg.cap_or_stamp;
                            const input = try v.input_converter.deserialize(msg) orelse {
                                // FIXME: handle invalid input
                                std.log.err("invalid input", .{});
                                return;
                            };

                            const handler = @field(self.handlers, v.handler);
                            // @compileLog(@TypeOf(tuplePopFirst(input)));
                            const output = handler(self.ctx, sender, tuplePopFirst(input));

                            try v.output_converter.serialize(msg, output);
                        },
                    }
                }

                pub fn reply(rx: caps.Receiver, comptime id: MessageVariant, output: VariantOf(id).output_ty) sys.Error!void {
                    var msg: sys.Message = undefined;
                    variants_const[@intFromEnum(id)].output_converter.serialize(&msg, output);
                    // std.log.info("reply <- msg={}", .{msg});
                    try rx.reply(msg);
                }

                pub fn run(self: @This()) Error!void {
                    var msg: sys.Message = try self.rx.recv();
                    while (true) {
                        // std.log.info("recv -> msg={}", .{msg});
                        try self.process(&msg);
                        msg = try self.rx.replyRecv(msg);
                    }
                }
            };
        }
    };
}

const MessageUsage = struct {
    // number of capabilities in the extra regs that the single message transfers
    caps: u7 = 0,
    // number of raw data registers that the single message transfers
    // (over 5 regs starts using extra regs)
    data: [200]DataEntry = undefined,
    data_cnt: u8 = 0,

    finished: ?type = null,

    const DataEntry = struct {
        name: [:0]const u8,
        type: type,
        fake_type: type,
        encode_type: DataEntryEnc,
    };

    const DataEntryEnc = enum {
        raw,
        cap,
        err,
        tagged_enum,
    };

    /// adds a named (named the returned number) field of type to this struct builder
    fn addType(comptime self: *@This(), comptime ty: type) usize {
        if (self.finished != null)
            @compileError("already finished");

        var real_ty: type = undefined;
        var enc: DataEntryEnc = undefined;

        switch (ty) {
            caps.Handle,
            caps.Thread,
            caps.Process,
            caps.Vmem,
            caps.Frame,
            caps.Receiver,
            caps.Reply,
            caps.Sender,
            caps.Notify,
            caps.X86IoPortAllocator,
            caps.X86IoPort,
            caps.X86IrqAllocator,
            caps.X86Irq,
            => {
                real_ty = u32;
                enc = .cap;
            },
            abi.sys.Rights,
            abi.sys.MapFlags,
            f64,
            f32,
            f16,
            usize,
            u128,
            u64,
            u32,
            u16,
            u8,
            isize,
            i128,
            i64,
            i32,
            i16,
            i8,
            void,
            => {
                real_ty = ty;
                enc = .raw;
            },
            sys.Error!void => {
                real_ty = usize;
                enc = .err;
            },
            else => {
                const info = @typeInfo(ty);
                if (info == .@"enum") {
                    real_ty = info.@"enum".tag_type;
                    enc = .tagged_enum;
                } else if (info == .array) {
                    real_ty = ty;
                    enc = .raw;
                } else {
                    @compileError(std.fmt.comptimePrint("unknown type {}", .{ty}));
                }
            },
        }

        self.data[self.data_cnt] = .{
            .name = std.fmt.comptimePrint("{}", .{self.data_cnt}),
            .type = real_ty,
            .fake_type = ty,
            .encode_type = enc,
        };
        self.data_cnt += 1;
        return self.data_cnt;
    }

    /// reorder fields to compact the data
    fn finish(comptime self: *@This(), comptime is_union: bool) void {
        if (self.finished != null)
            @compileError("already finished");

        // make message register use more efficient
        // sorts everything except leaves the union tag (enum) as the first thing, because it has to
        std.sort.pdq(DataEntry, self.data[@intFromBool(is_union)..self.data_cnt], {}, struct {
            fn lessThanFn(_: void, lhs: DataEntry, rhs: DataEntry) bool {
                return @sizeOf(lhs.type) < @sizeOf(rhs.type);
            }
        }.lessThanFn);

        const size_without_padding = @sizeOf(self.MakeStruct());
        const size_with_padding = std.mem.alignForward(usize, size_without_padding, @sizeOf(usize));

        const padding = [size_with_padding - size_without_padding]u8;
        self.data[self.data_cnt] = .{
            .name = "_padding",
            .type = padding,
            .fake_type = padding,
            .encode_type = .raw,
        };
        self.data_cnt += 1;
        self.finished = self.MakeStruct();
    }

    fn MakeStruct(comptime self: @This()) type {
        var field_names: [self.data_cnt][]const u8 = undefined;
        var field_types: [self.data_cnt]type = undefined;
        var field_attrs: [self.data_cnt]StructFieldAttrs = undefined;
        for (self.data[0..self.data_cnt], 0..) |s, i| {
            field_names[i] = s.name;
            field_types[i] = s.type;
            field_attrs[i] = .{
                .@"comptime" = false,
                .@"align" = @alignOf(s.type),
                .default_value_ptr = &@as(s.type, undefined),
            };
        }

        return @Struct(.@"extern", null, &field_names, &field_types, &field_attrs);
    }

    fn MakeIo(comptime self: @This()) type {
        var field_types: [self.data_cnt - 1]type = undefined;

        inline for (self.data[0 .. self.data_cnt - 1]) |data_f| {
            field_types[std.fmt.parseInt(usize, data_f.name, 10) catch unreachable] = data_f.fake_type;
            // @compileLog("field", data_f.name, data_f.fake_type);
        }

        return @Tuple(&field_types);
    }

    fn makeConverter(comptime self: @This()) type {
        const Struct: type = self.finished orelse
            @compileError("not finished");
        const Io: type = self.MakeIo();
        const regs: usize = comptime @sizeOf(Struct) / @sizeOf(usize);

        // @compileLog(Io);

        return struct {
            fn extraCount() comptime_int {
                var extra_count = @max(regs, 5) - 5;

                inline for (self.data[0 .. self.data_cnt - 1]) |f| {
                    if (f.encode_type == .cap) {
                        extra_count += 1;
                    }
                }

                return extra_count;
            }

            pub fn serialize(msg: *sys.Message, inputs: Io) Error!void {
                var data: Struct = std.mem.zeroes(Struct);
                msg.* = .{};

                // std.log.info("serialize inputs={}", .{inputs});

                // const input_fields: []const std.builtin.Type.StructField = @typeInfo(@TypeOf(inputs));
                inline for (self.data[0 .. self.data_cnt - 1]) |f| {
                    // copy every (non cap and non padding) field of `data` from `input`
                    // @compileLog(std.fmt.comptimePrint("name={s} ty={} fakety={} encty={}", .{
                    //     f.name,
                    //     f.type,
                    //     f.fake_type,
                    //     f.encode_type,
                    // }));

                    if (f.encode_type == .err) {
                        @field(data, f.name) =
                            sys.encodeVoid(@field(inputs, f.name));
                    } else if (f.encode_type == .raw) {
                        @field(data, f.name) =
                            @field(inputs, f.name);
                    } else if (f.encode_type == .tagged_enum) {
                        @field(data, f.name) =
                            @intFromEnum(@field(inputs, f.name));
                    }
                }

                // std.log.info("serialize data={}", .{data});

                const data_as_regs: [regs]u64 = bitCast([regs]u64, data);

                var extra_idx: u7 = 0;

                inline for (self.data[0 .. self.data_cnt - 1]) |f| {
                    if (f.encode_type == .cap) {
                        const cap_id = @field(inputs, f.name).cap;
                        try sys.selfSetExtra(extra_idx, cap_id, cap_id != 0);
                        extra_idx += 1;
                    }
                }

                inline for (data_as_regs[0..], 0..) |reg, i| {
                    if (i == 0) {
                        msg.arg0 = reg;
                    } else if (i == 1) {
                        msg.arg1 = reg;
                    } else if (i == 2) {
                        msg.arg2 = reg;
                    } else if (i == 3) {
                        msg.arg3 = reg;
                    } else if (i == 4) {
                        msg.arg4 = reg;
                    } else {
                        try sys.selfSetExtra(extra_idx, reg, false);
                        extra_idx += 1;
                    }
                }

                std.debug.assert(extra_idx == extraCount());
                msg.extra = extra_idx;
            }

            pub fn deserializeVariant(msg: *const sys.Message) ?self.data[0].fake_type {
                var data_as_regs: [regs]u64 = undefined;
                data_as_regs[0] = msg.arg0;
                const data: Struct = bitCast(Struct, data_as_regs);
                return std.enums.fromInt(
                    self.data[0].fake_type,
                    @field(data, self.data[0].name),
                ) orelse null;
            }

            pub fn deserialize(msg: *const sys.Message) Error!?Io {
                if (msg.extra != extraCount())
                    return null;

                var ret: Io = undefined;

                var extra_idx: u7 = 0;
                inline for (self.data[0 .. self.data_cnt - 1]) |f| {
                    if (f.encode_type == .cap) {
                        const data = try sys.selfGetExtra(extra_idx);
                        if (!data.is_cap) return null;

                        @field(ret, f.name) = .{ .cap = @truncate(data.val) };
                        extra_idx += 1;
                    }
                }

                var data_as_regs: [regs]u64 = undefined;
                inline for (data_as_regs[0..], 0..) |*reg, i| {
                    if (i == 0) {
                        reg.* = msg.arg0;
                    } else if (i == 1) {
                        reg.* = msg.arg1;
                    } else if (i == 2) {
                        reg.* = msg.arg2;
                    } else if (i == 3) {
                        reg.* = msg.arg3;
                    } else if (i == 4) {
                        reg.* = msg.arg4;
                    } else {
                        const data = try sys.selfGetExtra(extra_idx);
                        if (data.is_cap) return null;

                        reg.* = data.val;
                        extra_idx += 1;
                    }
                }
                const data: Struct = bitCast(Struct, data_as_regs);

                inline for (self.data[0 .. self.data_cnt - 1]) |f| {
                    if (f.encode_type == .err) {
                        @field(ret, f.name) =
                            sys.decodeVoid(@field(data, f.name));
                    } else if (f.encode_type == .raw) {
                        @field(ret, f.name) =
                            @field(data, f.name);
                    } else if (f.encode_type == .tagged_enum) {
                        @field(ret, f.name) =
                            @enumFromInt(@field(data, f.name));
                        // std.enums.fromInt(f.fake_type, @field(data, f.name)) orelse return null;
                    }
                }
                return ret;
            }
        };
    }
};

fn TupleWithoutFirst(comptime tuple: type) type {
    // if (@typeInfo(tuple) != .@"struct")
    //     return void;

    const s = @typeInfo(tuple).@"struct";
    const n_fields = fieldCount(s);
    if (n_fields == 0)
        @compileError("cannot pop the first field from an empty struct");
    if (n_fields == 1)
        return void;
    // if (s.fields.len == 2)
    //     return s.fields[1].type;

    var field_types: [n_fields - 1]type = undefined;
    inline for (0..n_fields - 1) |i| {
        field_types[i] = fieldType(s, i + 1);
    }
    return @Tuple(&field_types);
}

fn tuplePopFirst(tuple: anytype) TupleWithoutFirst(@TypeOf(tuple)) {
    // if (@typeInfo(@TypeOf(tuple)) != .@"struct")
    //     return {};

    const Result = TupleWithoutFirst(@TypeOf(tuple));

    const prev = @typeInfo(@TypeOf(tuple)).@"struct";

    const prev_count = comptime fieldCount(prev);
    if (prev_count == 0)
        @compileError("cannot pop the first field from an empty struct");
    if (prev_count == 1)
        return {};
    // if (prev.fields.len == 2)
    //     return tuple.@"1";

    const next = @typeInfo(Result).@"struct";

    var result: Result = undefined;
    inline for (0..prev_count - 1) |i| {
        @field(result, fieldName(next, i)) = @field(tuple, fieldName(prev, i + 1));
    }

    return result;
}

fn UnwrappedTuple(comptime tuple: type) type {
    if (@typeInfo(tuple) != .@"struct")
        return tuple;
    const s = @typeInfo(tuple).@"struct";
    if (s.fields.len == 0)
        return void;
    if (s.fields.len == 1)
        return s.fields[0].type;
    return tuple;
}

fn unwrapTuple(tuple: anytype) UnwrappedTuple(@TypeOf(tuple)) {
    return tuplePopFirst(.{0} ++ tuple);
}

test "comptime RPC Protocol generator" {
    var compile_but_dont_run = true;
    std.mem.doNotOptimizeAway(&compile_but_dont_run);
    if (compile_but_dont_run) return;

    const Proto = Protocol(struct {
        hello1: fn (val: usize) sys.Error!void,
        hello2: fn () void,
        hello3: fn (frame: caps.Frame) struct { sys.Error!void, usize },
    });

    const client = Proto.Client().init(.{});
    const res1 = client.call(.hello1, .{5});
    const res2 = client.call(.hello2, {});
    const res3 = client.call(.hello3, .{try caps.Frame.create(0x1000, .{})});

    try std.testing.expect(@TypeOf(res1) == sys.Error!struct { sys.Error!void });
    try std.testing.expect(@TypeOf(res2) == sys.Error!struct { void });
    try std.testing.expect(@TypeOf(res3) == sys.Error!struct { sys.Error!void, usize });

    const S = struct {
        fn hello1(_: void, _: u32, request: struct { usize }) struct { sys.Error!void } {
            std.log.info("pm hello1 request: {}", .{request});
            return .{{}};
        }

        fn hello2(_: void, _: u32, request: void) struct { void } {
            std.log.info("pm hello2 request: {}", .{request});
            return .{{}};
        }

        fn hello3(_: void, _: u32, request: struct { caps.Frame }) struct { sys.Error!void, usize } {
            std.log.info("pm hello3 request: {}", .{request});
            return .{ {}, 0 };
        }
    };

    const server = Proto.Server(.{}, .{
        .hello1 = S.hello1,
        .hello2 = S.hello2,
        .hello3 = S.hello3,
    }).init({}, .{});
    try std.testing.expectError(sys.Error.InvalidCapability, server.run());
}
