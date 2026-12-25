// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Allocator for unit tests. Only imported from test blocks.

const std = @import("std");
const Alignment = std.mem.Alignment;

/// Records whether a block still holding `secret` is freed. Allocator.free
/// overwrites blocks itself in safe builds, so only release-fast and
/// release-small builds catch a missing wipe.
pub const WipeCheckAllocator = struct {
    child: std.mem.Allocator,
    secret: []const u8,
    found: bool = false,

    pub fn allocator(self: *WipeCheckAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const self: *WipeCheckAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *WipeCheckAllocator = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOf(u8, memory, self.secret) != null) self.found = true;
        self.child.rawFree(memory, alignment, ret_addr);
    }
};
