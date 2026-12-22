const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("kernel");

//

pub const std_options = kernel.std_options;
pub const panic = kernel.panic;

const log = std.log.scoped(.@"test");

//

pub fn runTests() usize {
    // help the LSP
    const test_fns: []const std.builtin.TestFn = builtin.test_functions;

    log.info("running {} kernel test(s)", .{test_fns.len});

    var errors: usize = 0;

    for (test_fns) |test_fn| {
        if (!isBeforeAll(test_fn)) continue;

        test_fn.func() catch |err| {
            errors += 1;
            log.err("test '{s}' failed: {}", .{
                test_fn.name,
                err,
            });
        };
    }

    for (test_fns) |test_fn| {
        if (isBeforeAll(test_fn) or isAfterAll(test_fn)) continue;

        test_fn.func() catch |err| {
            errors += 1;
            log.err("test '{s}' failed: {}", .{
                test_fn.name,
                err,
            });
        };
    }

    for (test_fns) |test_fn| {
        if (!isAfterAll(test_fn)) continue;

        test_fn.func() catch |err| {
            errors += 1;
            log.err("test '{s}' failed: {}", .{
                test_fn.name,
                err,
            });
        };
    }

    return errors;
}

fn isBeforeAll(t: std.builtin.TestFn) bool {
    return std.mem.endsWith(u8, t.name, "tests:beforeAll");
}

fn isAfterAll(t: std.builtin.TestFn) bool {
    return std.mem.endsWith(u8, t.name, "tests:afterAll");
}
