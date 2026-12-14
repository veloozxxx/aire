//! Byte-level scans: strings, AOB signatures, linear xrefs heuristic.
const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const Binary = model.Binary;
const disasm_mod = @import("disasm.zig");

pub const SigError = error{ BadSignature, OutOfMemory };

pub const StringHit = struct {
    addr: u64,
    kind: enum { ascii, utf16le },
    text: []const u8,
};

fn printable(c: u8) bool {
    return c >= 0x20 and c <= 0x7e;
}

const PRINTABLE: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    for (0x20..0x7f) |c| t[c] = true;
    break :blk t;
};
const PRINTABLE_U8: [256]u8 = blk: {
    var t: [256]u8 = @splat(0);
    for (0x20..0x7f) |c| t[c] = 1;
    break :blk t;
};

pub fn findStrings(alloc: Allocator, bin: *const Binary, min_len: usize) ![]StringHit {
    // min_len 0 would make empty runs "hits" and stall the scan on the
    // first non-printable byte; 1 is the floor.
    const emin = @max(min_len, 1);
    var hits: std.ArrayList(StringHit) = .empty;
    errdefer {
        for (hits.items) |h| {
            if (h.kind == .utf16le) alloc.free(h.text);
        }
        hits.deinit(alloc);
    }
    const d = bin.data;

    // Ranges of accepted ASCII hits, kept so the UTF-16 pass can discard the
    // tail of an ASCII run that happens to end in a NUL byte.
    var ascii_ranges: std.ArrayList([2]usize) = .empty;
    defer ascii_ranges.deinit(alloc);

    // ASCII runs, branchless tracking: `run_len` is zeroed by masking with
    // (0 - p) instead of a per-byte branch, which on random/binary data is
    // the difference between ~100 MB/s and memory bandwidth.
    var run_start: usize = 0;
    var run_len: usize = 0;
    for (d, 0..) |b, idx| {
        const p = PRINTABLE_U8[b];
        if (p == 0 and run_len >= emin) {
            if (bin.offsetToVa(run_start)) |va| {
                try hits.append(alloc, .{ .addr = va, .kind = .ascii, .text = d[run_start..idx] });
                try ascii_ranges.append(alloc, .{ run_start, idx });
            }
        }
        // Branchless run-start select: adopt idx exactly when a run opens.
        // `opens` must be usize-typed: untyped @intFromBool infers u1, and
        // (0 -% 1) in u1 is 1, not all-ones — the select then keeps only
        // the low bit of the delta.
        const opens: usize = @intFromBool(run_len == 0 and p == 1);
        run_start += (idx -% run_start) & (0 -% opens);
        run_len = (run_len + 1) & (0 -% @as(usize, p));
    }
    if (run_len >= emin) {
        if (bin.offsetToVa(run_start)) |va| {
            try hits.append(alloc, .{ .addr = va, .kind = .ascii, .text = d[run_start..] });
            try ascii_ranges.append(alloc, .{ run_start, d.len });
        }
    }

    // UTF-16LE runs: (printable, 0x00)+ with the same branchless tracking
    // over 2-byte steps.
    run_start = 0;
    run_len = 0;
    var i: usize = 0;
    while (i + 1 < d.len) : (i += 2) {
        const p: usize = if (PRINTABLE[d[i]] and d[i + 1] == 0) 1 else 0;
        if (p == 0 and run_len >= emin) {
            try appendUtf16Hit(alloc, bin, &hits, &ascii_ranges, run_start, i, run_len);
        }
        const opens: usize = @intFromBool(run_len == 0 and p == 1);
        run_start += (i -% run_start) & (0 -% opens);
        run_len = (run_len + 1) & (0 -% p);
    }
    if (run_len >= emin) {
        try appendUtf16Hit(alloc, bin, &hits, &ascii_ranges, run_start, i, run_len);
    }

    std.sort.block(StringHit, hits.items, {}, struct {
        fn lt(_: void, a: StringHit, b: StringHit) bool {
            return a.addr < b.addr;
        }
    }.lt);
    return hits.toOwnedSlice(alloc);
}

pub const XorCipher = enum { xor, sub };

pub const XorHit = struct {
    addr: u64,
    key: u8,
    cipher: XorCipher,
    /// Decrypted text (owned by the allocator passed to `xorStringScan`).
    text: []const u8,
};

fn decryptByte(cipher: XorCipher, key: u8, b: u8) u8 {
    return switch (cipher) {
        .xor => b ^ key,
        .sub => b -% key,
    };
}

/// Static hunt for single-byte-encrypted strings (the shape some
/// clients and packers leave in data sections): score all 255 keys per
/// cipher over several 16 KiB windows per map, keep keys whose best window
/// is mostly printable, then full-scan with each candidate. This finds
/// XOR- and additive-obfuscated string tables without running the binary;
/// multi-byte/rolling keys are out of scope and degrade to no hits.
pub const VaRange = struct { lo: u64, hi: u64 };

pub fn xorStringScan(alloc: Allocator, bin: *const Binary, min_len: usize, limit: usize, range: ?VaRange) ![]XorHit {
    const emin = @max(min_len, 4);
    var hits: std.ArrayList(XorHit) = .empty;
    errdefer {
        for (hits.items) |h| alloc.free(h.text);
        hits.deinit(alloc);
    }
    if (limit == 0) return hits.toOwnedSlice(alloc);

    for (bin.maps) |m| {
        if (m.file_off >= bin.data.len) continue;
        const start: usize = @intCast(m.file_off);
        const end_sz: usize = @min(start +| @as(usize, @intCast(m.file_size)), bin.data.len);
        if (end_sz - start < emin) continue;
        // Skip the file header + load commands at offset 0: structured
        // binary there decrypts to printable garbage under many keys and
        // poisons candidate scoring for the whole segment. Only for large
        // maps — tiny synthetic maps are all payload.
        const eff_start = start + (if (start == 0 and end_sz - start > (1 << 20)) @min(@as(usize, 256 * 1024), (end_sz - start) / 16) else 0);
        if (end_sz - eff_start < emin) continue;
        const bytes = bin.data[eff_start..end_sz];

        // Candidate keys per cipher: weighted-score preselection over up
        // to 4 windows (spaces weighted highest — only the right key
        // turns cipher bytes back into spaces), verified by longest
        // printable run, since wrong keys can still score printable.
        var cand: std.ArrayList(struct { cipher: XorCipher, key: u8, frac_milli: u32 }) = .empty;
        defer cand.deinit(alloc);
        const win: usize = @min(bytes.len, 16 * 1024);
        const n_win = @min(@as(usize, 4), bytes.len / win + @as(usize, @intCast(@intFromBool(bytes.len % win != 0))));
        var win_starts: [4]usize = @splat(0);
        for (0..n_win) |wi| {
            win_starts[wi] = if (n_win <= 1) 0 else (bytes.len - win) * wi / (n_win - 1);
        }
        inline for ([_]XorCipher{ .xor, .sub }) |cipher| {
            var scores: [255]u32 = @splat(0);
            for (win_starts[0..n_win]) |wstart| {
                const wbytes = bytes[wstart .. wstart + win];
                // Histogram over nonzero bytes only: zero padding decrypts
                // to the key byte itself and would inflate every printable
                // key's score alike. Scoring costs 256x256 lookups/window.
                var hist: [256]u32 = @splat(0);
                var nonzero: u32 = 0;
                for (wbytes) |b| {
                    if (b != 0) {
                        hist[b] += 1;
                        nonzero += 1;
                    }
                }
                if (nonzero < 16) continue;
                var weighted: [255]u32 = @splat(0);
                for (0..256) |bv| {
                    if (hist[bv] == 0) continue;
                    var k: usize = 1;
                    while (k < 256) : (k += 1) {
                        const d = decryptByte(cipher, @intCast(k), @intCast(bv));
                        const wgt: u32 = if (d == ' ') 3 else if ((d >= 'a' and d <= 'z') or (d >= 'A' and d <= 'Z')) 2 else if (PRINTABLE[d]) 1 else 0;
                        weighted[k - 1] += hist[bv] * wgt;
                    }
                }
                for (0..255) |k| {
                    const frac = @divTrunc(@as(u64, weighted[k]) * 1000, @as(u64, nonzero) * 3);
                    if (frac > scores[k]) scores[k] = @intCast(frac);
                }
            }
            // Preselect top 24 by weighted frac, verify by longest run.
            var pre: [24]u8 = undefined;
            var pre_n: usize = 0;
            var used: [255]bool = @splat(false);
            while (pre_n < 24) {
                var best_key: ?u8 = null;
                var best_frac: u32 = 80;
                for (1..256) |k| {
                    const ku: u8 = @intCast(k);
                    if (used[k - 1]) continue;
                    if (scores[k - 1] > best_frac) {
                        best_frac = scores[k - 1];
                        best_key = ku;
                    }
                }
                const bk = best_key orelse break;
                used[bk - 1] = true;
                pre[pre_n] = bk;
                pre_n += 1;
            }
            const need_run = @max(@as(usize, 12), emin * 2);
            var runs: [24]usize = @splat(0);
            var chars: [24]usize = @splat(0);
            for (pre[0..pre_n], 0..) |pk, pi| {
                var best: usize = 0;
                var letter_chars: usize = 0;
                for (win_starts[0..n_win]) |wstart| {
                    var cur: usize = 0;
                    var cur_letters: usize = 0;
                    for (bytes[wstart .. wstart + win]) |b| {
                        // Cipher-zero breaks runs: zero padding would
                        // otherwise decrypt to a printable key byte and
                        // glue every hit into one giant pseudo-string.
                        const d = decryptByte(cipher, pk, b);
                        if (b != 0 and PRINTABLE[d]) {
                            cur += 1;
                            // Vowels+spaces discriminate real text from
                            // printable garbage: wrong keys decrypt plain
                            // regions to consonant/punct soup with few of
                            // either, the true key turns whole tables into
                            // vowel-rich runs.
                            if (d == ' ' or d == 'a' or d == 'e' or d == 'i' or d == 'o' or d == 'u' or d == 'A' or d == 'E' or d == 'I' or d == 'O' or d == 'U') cur_letters += 1;
                            if (cur > best) best = cur;
                        } else {
                            // Only vowel-rich runs count: real text runs
                            // are >=25% vowels/spaces, garbage decryptions
                            // of plain regions almost never are.
                            if (cur >= emin and cur_letters * 4 >= cur) letter_chars += cur_letters;
                            cur = 0;
                            cur_letters = 0;
                        }
                    }
                    if (cur >= emin and cur_letters * 4 >= cur) letter_chars += cur_letters;
                }
                runs[pi] = best;
                chars[pi] = letter_chars;
            }
            var taken: usize = 0;
            while (taken < 3) {
                // Rank by total run chars: the true key decrypts whole
                // string tables (many runs), garbage keys only accidental
                // ones — frac and single-run length both tie by accident.
                var best_i: ?usize = null;
                var best_chars: usize = 0;
                for (pre[0..pre_n], 0..) |_, pi| {
                    if (runs[pi] < need_run) continue;
                    if (best_i == null or chars[pi] > best_chars) {
                        best_chars = chars[pi];
                        best_i = pi;
                    }
                }
                const bi = best_i orelse break;
                try cand.append(alloc, .{ .cipher = cipher, .key = pre[bi], .frac_milli = scores[pre[bi] - 1] });
                runs[bi] = 0;
                chars[bi] = 0;
                taken += 1;
            }
        }

        for (cand.items) |c| {
            var run_start: usize = 0;
            var run_len: usize = 0;
            const flush = struct {
                fn f(alloc2: Allocator, bin2: *const Binary, hits2: *std.ArrayList(XorHit), cipher: XorCipher, key: u8, data: []const u8, s: usize, e: usize, lim: usize, range2: ?VaRange) !void {
                    if (hits2.items.len >= lim) return;
                    const va = bin2.offsetToVa(s) orelse return;
                    if (range2) |r| {
                        if (va < r.lo or va >= r.hi) return;
                    }
                    const text = try alloc2.alloc(u8, e - s);
                    errdefer alloc2.free(text);
                    for (data[s..e], 0..) |b, i| text[i] = decryptByte(cipher, key, b);
                    for (hits2.items) |*h| {
                        if (h.addr == va) {
                            const score = struct {
                                fn f(t: []const u8) u32 {
                                    var acc: u32 = 0;
                                    for (t) |ch| acc += if (ch == ' ' or ch == 'a' or ch == 'e' or ch == 'i' or ch == 'o' or ch == 'u' or ch == 'A' or ch == 'E' or ch == 'I' or ch == 'O' or ch == 'U') 4 else if ((ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z')) 1 else 0;
                                    return acc;
                                }
                            }.f;
                            if (score(text) > score(h.text)) {
                                alloc2.free(h.text);
                                h.* = .{ .addr = va, .key = key, .cipher = cipher, .text = text };
                                return;
                            }
                            alloc2.free(text);
                            return;
                        }
                    }
                    try hits2.append(alloc2, .{ .addr = va, .key = key, .cipher = cipher, .text = text });
                }
            }.f;
            for (bytes, 0..) |b, idx| {
                const p = b != 0 and PRINTABLE[decryptByte(c.cipher, c.key, b)];
                if (!p and run_len >= emin) {
                    try flush(alloc, bin, &hits, c.cipher, c.key, bin.data, eff_start + run_start, eff_start + idx, limit, range);
                }
                if (run_len == 0 and p) run_start = idx;
                run_len = if (p) run_len + 1 else 0;
            }
            if (run_len >= emin) {
                try flush(alloc, bin, &hits, c.cipher, c.key, bin.data, eff_start + run_start, eff_start + bytes.len, limit, range);
            }
            if (hits.items.len >= limit) break;
        }
        if (hits.items.len >= limit) break;
    }
    std.sort.block(XorHit, hits.items, {}, struct {
        fn lt(_: void, a: XorHit, b: XorHit) bool {
            return a.addr < b.addr;
        }
    }.lt);
    return hits.toOwnedSlice(alloc);
}

fn appendUtf16Hit(
    alloc: Allocator,
    bin: *const Binary,
    hits: *std.ArrayList(StringHit),
    ascii_ranges: *const std.ArrayList([2]usize),
    start: usize,
    end: usize,
    chars: usize,
) !void {
    const d = bin.data;
    // A UTF-16 run that begins on the last printable byte of an ASCII
    // string (immediately before its NUL) is a false positive, not a
    // wide string. Reject it by context and by overlap, not by length.
    const preceded_by_ascii = start > 0 and PRINTABLE[d[start - 1]];
    if (preceded_by_ascii or overlapsAny(ascii_ranges.items, start, end)) return;
    const va = bin.offsetToVa(start) orelse return;
    const text = try alloc.alloc(u8, chars);
    errdefer alloc.free(text);
    for (0..chars) |k| text[k] = d[start + k * 2];
    try hits.append(alloc, .{ .addr = va, .kind = .utf16le, .text = text });
}

/// True when [start, end) intersects any of the sorted, non-overlapping ranges.
fn overlapsAny(ranges: []const [2]usize, start: usize, end: usize) bool {
    var lo: usize = 0;
    var hi: usize = ranges.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (ranges[mid][0] < start) lo = mid + 1 else hi = mid;
    }
    if (lo < ranges.len and ranges[lo][0] < end) return true;
    if (lo > 0 and ranges[lo - 1][1] > start) return true;
    return false;
}

pub const SigMatch = struct {
    addr: u64,
    resolved: ?u64 = null,
};

/// One pattern byte: `value` is compared after masking with `mask`. A mask of
/// 0xff is a fully known byte, 0x00 is any byte, 0xf0/0x0f are nibble wildcards.
pub const MaskedByte = struct {
    value: u8,
    mask: u8,
};

fn hexVal(c: u8) ?u8 {
    return std.fmt.charToDigit(c, 16) catch null;
}

/// Parse "48 8B ?? 4? ?f" into masked bytes. Tokens: '?'/'??' (any byte),
/// two hex digits, or a hex digit paired with '?' (nibble fixed, other free).
pub fn parsePatternMasked(alloc: Allocator, text: []const u8) SigError![]MaskedByte {
    var pat: std.ArrayList(MaskedByte) = .empty;
    errdefer pat.deinit(alloc);
    var it = std.mem.tokenizeAny(u8, text, " \t");
    while (it.next()) |tok| {
        if (std.mem.eql(u8, tok, "?") or std.mem.eql(u8, tok, "??")) {
            try pat.append(alloc, .{ .value = 0, .mask = 0 });
        } else if (tok.len == 2) {
            const hi = hexVal(tok[0]);
            const lo = hexVal(tok[1]);
            if (hi != null and lo != null) {
                try pat.append(alloc, .{ .value = (hi.? << 4) | lo.?, .mask = 0xff });
            } else if (hi != null and tok[1] == '?') {
                try pat.append(alloc, .{ .value = hi.? << 4, .mask = 0xf0 });
            } else if (tok[0] == '?' and lo != null) {
                try pat.append(alloc, .{ .value = lo.?, .mask = 0x0f });
            } else {
                return error.BadSignature;
            }
        } else {
            return error.BadSignature;
        }
        if (pat.items.len > 4096) return error.BadSignature;
    }
    if (pat.items.len == 0) return error.BadSignature;
    return pat.toOwnedSlice(alloc);
}

pub const SigGenError = error{ BadAddress, OutOfMemory };

/// Render masked bytes back to pattern text ("48 8B ?? 4? ?F").
pub fn formatPattern(alloc: Allocator, pat: []const MaskedByte) SigError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (pat, 0..) |b, i| {
        if (i > 0) try out.append(alloc, ' ');
        switch (b.mask) {
            0xff => {
                const s = try std.fmt.allocPrint(alloc, "{X:0>2}", .{b.value});
                defer alloc.free(s);
                try out.appendSlice(alloc, s);
            },
            0 => try out.appendSlice(alloc, "??"),
            0xf0 => {
                const s = try std.fmt.allocPrint(alloc, "{X:0>1}?", .{b.value >> 4});
                defer alloc.free(s);
                try out.appendSlice(alloc, s);
            },
            0x0f => {
                const s = try std.fmt.allocPrint(alloc, "?{X:0>1}", .{b.value & 0xF});
                defer alloc.free(s);
                try out.appendSlice(alloc, s);
            },
            else => try out.appendSlice(alloc, "??"),
        }
    }
    return out.toOwnedSlice(alloc);
}

fn sigGenWild(pat: []MaskedByte, span_off: usize, beg: usize, end: usize) void {
    var k = beg;
    while (k < end) : (k += 1) {
        if (span_off + k < pat.len) {
            pat[span_off + k].mask = 0;
            pat[span_off + k].value = 0;
        }
    }
}

/// Find the disp32 byte range of a RIP-relative x86/x86-64 instruction via a
/// minimal ModRM walk (prefixes, REX, opcode incl. 0F/0F38/0F3A, ModRM, SIB).
/// Returns null when the encoding is not a plain RIP-relative mem operand.
fn ripDispRange(code: []const u8) ?struct { beg: usize, end: usize } {
    var i: usize = 0;
    while (i < code.len) {
        switch (code[i]) {
            0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67 => i += 1,
            else => break,
        }
    }
    if (i >= code.len) return null;
    if (code[i] == 0xC4 or code[i] == 0xC5) return null; // VEX: bail
    if (code[i] >= 0x40 and code[i] <= 0x4F) i += 1; // REX
    if (i >= code.len) return null;
    if (code[i] == 0x0F) {
        i += 1;
        if (i >= code.len) return null;
        if (code[i] == 0x38 or code[i] == 0x3A) i += 1;
        if (i >= code.len) return null;
    }
    i += 1; // opcode
    if (i >= code.len) return null;
    const modrm = code[i];
    const mod = modrm >> 6;
    const rm = modrm & 7;
    if (mod != 0) return null;
    var d = i + 1;
    if (rm == 4) { // SIB present
        if (d >= code.len) return null;
        const sib = code[d];
        d += 1;
        if ((sib & 7) != 5) return null;
    } else if (rm != 5) {
        return null;
    }
    if (d + 4 > code.len) return null;
    return .{ .beg = d, .end = d + 4 };
}

/// Generate a masked signature covering [addr-before, addr-before+span_len).
/// On x86/x86_64, PC-relative branch displacements, RIP-relative disp32 and
/// movabs imm64 are wildcarded so the pattern survives rebuilds/relocation;
/// everything else keeps its literal bytes. Decode failures fall back to a
/// literal pattern (still correct for this build, less portable).
pub fn generatePattern(alloc: Allocator, bin: *const Binary, addr: u64, before: u64, span_len: u64) SigGenError![]MaskedByte {
    if (span_len == 0 or span_len > 4096) return error.BadAddress;
    if (addr < before) return error.BadAddress;
    const start = addr - before;
    const slen: usize = @intCast(span_len);
    const bytes = bin.bytesAt(start, slen) orelse return error.BadAddress;
    const pat = try alloc.alloc(MaskedByte, slen);
    errdefer alloc.free(pat);
    for (bytes, 0..) |b, k| pat[k] = .{ .value = b, .mask = 0xff };
    if (bin.arch == .x86 or bin.arch == .x86_64) {
        const insns = disasm_mod.disasmRange(alloc, bin, start, slen, @intCast(@min(span_len + 1, 4096))) catch return pat;
        defer {
            for (insns) |ins| {
                alloc.free(ins.mnemonic);
                alloc.free(ins.operands);
                alloc.free(ins.bytes_hex);
            }
            alloc.free(insns);
        }
        for (insns) |ins| {
            if (ins.addr < start) continue;
            const off: usize = @intCast(ins.addr - start);
            const sz: usize = ins.size;
            if (off >= slen or sz == 0) continue;
            const code = bin.bytesAt(ins.addr, sz) orelse continue;
            // Direct PC-relative branch displacement.
            if (ins.target != null) {
                if (sz == 5 and (code[0] == 0xE8 or code[0] == 0xE9)) {
                    sigGenWild(pat, off, 1, 5);
                } else if (sz == 6 and code[0] == 0x0F and code[1] >= 0x80 and code[1] <= 0x8F) {
                    sigGenWild(pat, off, 2, 6);
                } else if (sz == 2) {
                    sigGenWild(pat, off, 1, 2);
                }
            }
            // RIP-relative memory displacement (x86-64).
            if (bin.arch == .x86_64 and std.mem.indexOf(u8, ins.operands, "rip") != null) {
                if (ripDispRange(code)) |r| sigGenWild(pat, off, r.beg, r.end);
            }
            // movabs imm64.
            if (sz == 10 and code[0] == 0x48 and code[1] >= 0xB8 and code[1] <= 0xBF) {
                sigGenWild(pat, off, 2, 10);
            }
        }
    }
    return pat;
}

/// Parse "48 8B ?? ?? 0F" style pattern. Tokens: '?'/'??' wildcard or 2 hex
/// digits. Nibble wildcards require `parsePatternMasked` and are rejected here
/// because `?u8` cannot express them.
pub fn parsePattern(alloc: Allocator, text: []const u8) SigError![]?u8 {
    const masked = try parsePatternMasked(alloc, text);
    defer alloc.free(masked);
    const out = try alloc.alloc(?u8, masked.len);
    errdefer alloc.free(out);
    for (masked, 0..) |b, k| {
        out[k] = switch (b.mask) {
            0xff => b.value,
            0 => null,
            else => return error.BadSignature,
        };
    }
    return out;
}

/// Section labels are "seg/sect" for Mach-O and bare for PE/ELF. `--section`
/// accepts either the full label or the bare section part, case-insensitively.
pub fn sectionNameMatches(full: []const u8, query: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(full, query)) return true;
    if (std.mem.lastIndexOfScalar(u8, full, '/')) |i| {
        return std.ascii.eqlIgnoreCase(full[i + 1 ..], query);
    }
    return false;
}

/// Which maps/sections a signature scan is allowed to touch. `sections` is
/// matched case-insensitively against section names; `min_rights` and
/// `require_exec` are checked against the rights of the containing map.
pub const SigFilter = struct {
    sections: []const []const u8 = &.{},
    min_rights: u8 = 0,
    require_exec: bool = false,
};

/// Whole-file scan with no filter. Kept as the public `[]?u8` entry point.
pub fn sigscan(alloc: Allocator, bin: *const Binary, pattern: []const ?u8, rip_offset: ?usize) ![]SigMatch {
    if (pattern.len == 0) return alloc.alloc(SigMatch, 0);
    const masked = try alloc.alloc(MaskedByte, pattern.len);
    defer alloc.free(masked);
    for (pattern, 0..) |p, k| {
        masked[k] = if (p) |v| .{ .value = v, .mask = 0xff } else .{ .value = 0, .mask = 0 };
    }
    return sigscanFiltered(alloc, bin, masked, rip_offset, .{});
}

/// Signature scan restricted to maps/sections that pass `filter`. Matching is
/// `(data & mask) == value`; the first fully-known byte is used as a vector
/// prefilter so long stretches of non-matching bytes cost one compare per 32.
pub fn sigscanFiltered(
    alloc: Allocator,
    bin: *const Binary,
    pattern: []const MaskedByte,
    rip_offset: ?usize,
    filter: SigFilter,
) ![]SigMatch {
    var out: std.ArrayList(SigMatch) = .empty;
    errdefer out.deinit(alloc);
    if (pattern.len == 0) return out.toOwnedSlice(alloc);
    const d = bin.data;
    if (d.len < pattern.len) return out.toOwnedSlice(alloc);

    const plen = pattern.len;
    const last_start = d.len - plen;
    var anchor_k: ?usize = null;
    for (pattern, 0..) |p, k| {
        if (p.mask == 0xff) {
            anchor_k = k;
            break;
        }
    }

    var i: usize = 0;
    while (i <= last_start) {
        if (anchor_k) |k| {
            const anchor = pattern[k].value;
            const limit = last_start + k + 1;
            const j = findByte(d, i + k, anchor, limit);
            if (j >= limit) break;
            i = j - k;
        }
        if (matchAt(d, i, pattern)) {
            if (bin.offsetToVa(i)) |va| {
                if (offsetPassesFilter(bin, i, filter)) {
                    var m = SigMatch{ .addr = va, .resolved = null };
                    if (rip_offset) |ro| {
                        const disp_off = i + ro;
                        if (disp_off + 4 <= d.len and ro + 4 <= plen) {
                            const disp: i32 = @bitCast(std.mem.readInt(u32, d[disp_off..][0..4], .little));
                            const seed: i64 = @as(i64, @intCast(va)) + @as(i64, @intCast(ro + 4)) + disp;
                            m.resolved = @bitCast(seed);
                        }
                    }
                    try out.append(alloc, m);
                    if (out.items.len > 100_000) break;
                }
            }
        }
        i += 1;
    }
    return out.toOwnedSlice(alloc);
}

/// One raw-file hit: file offset, VA when the offset is file-backed by a map,
/// and the containing section name when one covers it.
/// Parse an AOB pattern ("48 8B ??"); if the text has no spaces and is even
/// hex ("488B"), insert the breaks first so both spellings work.
pub fn parsePatternOrHex(alloc: Allocator, text: []const u8) SigError![]MaskedByte {
    const t = std.mem.trim(u8, text, " \t");
    if (t.len == 0 or std.mem.indexOfScalar(u8, t, ' ') != null or std.mem.indexOfScalar(u8, t, '\t') != null) {
        return parsePatternMasked(alloc, t);
    }
    if (t.len % 2 != 0) return error.BadSignature;
    for (t) |c| {
        if (hexVal(c) == null and c != '?') return error.BadSignature;
    }
    var spaced: std.ArrayList(u8) = .empty;
    defer spaced.deinit(alloc);
    var i: usize = 0;
    while (i < t.len) : (i += 2) {
        if (i > 0) try spaced.append(alloc, ' ');
        try spaced.appendSlice(alloc, t[i .. i + 2]);
    }
    return parsePatternMasked(alloc, spaced.items);
}

/// Literal text as an exact masked pattern. `insensitive` folds ASCII case
/// by emitting, for letters, a nibble-pair that still matches both cases:
/// done as two masked bytes is impossible, so insensitive letters use mask
/// 0xdf on the low bits via a value/mask pair per byte is wrong for letters
/// (0x41 'A' vs 0x61 'a' differ in bit 0x20, which mask 0xdf clears).
/// That gives true ASCII case-insensitive matching for A-Z/a-z only.
pub fn maskedFromText(alloc: Allocator, text: []const u8, insensitive: bool) ![]MaskedByte {
    if (text.len == 0) return error.BadSignature;
    if (text.len > 4096) return error.BadSignature;
    const out = try alloc.alloc(MaskedByte, text.len);
    for (text, 0..) |c, i| {
        if (insensitive and ((c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z'))) {
            out[i] = .{ .value = c & 0xdf, .mask = 0xdf };
        } else {
            out[i] = .{ .value = c, .mask = 0xff };
        }
    }
    return out;
}

pub const RawMatch = struct {
    offset: u64,
    addr: ?u64,
    section: ?[]const u8,
};

pub const RawFindResult = struct {
    items: []RawMatch,
    truncated: bool,
};

/// File-size floor for the parallel raw search. Below this the spawn and
/// merge overhead costs more than the scan itself saves, so the
/// single-threaded path runs unchanged.
const raw_par_threshold: usize = 4 << 20;
/// Smallest chunk worth handing to a worker; caps the effective thread
/// count at data.len / raw_par_min_chunk on top of the hard cap.
const raw_par_min_chunk: usize = 1 << 20;
const raw_par_max_threads: usize = 16;

/// Outcome of one chunk scan. `err` carries a worker failure back to the
/// joining thread, which owns all allocation and cleanup.
const RawChunkResult = struct {
    items: []RawMatch = &.{},
    truncated: bool = false,
    err: ?anyerror = null,
};

fn rawMatchAt(bin: *const Binary, off: usize) RawMatch {
    const va = bin.offsetToVa(@intCast(off));
    var section: ?[]const u8 = null;
    if (va) |v| {
        for (bin.sections) |s| {
            const span = @max(s.vsize, s.raw_size);
            if (v >= s.va and v < s.va +% span) {
                section = s.name;
                break;
            }
        }
    }
    return .{ .offset = off, .addr = va, .section = section };
}

/// Scan for hits whose START lies in [chunk_start, chunk_end). A hit may
/// read up to pattern.len bytes past chunk_end (still inside `bin.data`),
/// so a pattern straddling a seam belongs to the chunk holding its first
/// byte: no duplicate, no miss, and the anchor search is bounded by
/// last_start so it can never walk past the end of the data. Each call
/// collects at most `cap` hits and reports whether more existed in range.
fn scanRawRange(
    alloc: Allocator,
    bin: *const Binary,
    pattern: []const MaskedByte,
    cap: usize,
    chunk_start: usize,
    chunk_end: usize,
) !RawChunkResult {
    var out: std.ArrayList(RawMatch) = .empty;
    errdefer out.deinit(alloc);
    const d = bin.data;
    // Callers guarantee pattern.len > 0 and pattern.len <= d.len.
    const last_start = d.len - pattern.len;
    // Valid starts are chunk_start..hi_start (exclusive), intersected with
    // 0..=last_start. Anchor positions therefore stay below hi_start + k,
    // which is <= last_start + 1 + k <= d.len for every anchor index k.
    const hi_start = @min(chunk_end, last_start + 1);
    // Anchor = first byte with the most constrained mask. Exact patterns
    // keep the historical first-0xff choice; insensitive (0xdf-masked)
    // patterns get a vectorized masked prefilter instead of a per-byte
    // matchAt walk, which was the slow path vs grep on big raw files.
    var anchor_k: ?usize = null;
    var anchor_bits: u32 = 0;
    for (pattern, 0..) |p, k| {
        const bits = @popCount(p.mask);
        if (bits > anchor_bits) {
            anchor_bits = bits;
            anchor_k = k;
        }
    }
    var truncated = false;
    var i = chunk_start;
    while (i < hi_start) {
        if (anchor_k) |k| {
            const limit = hi_start + k;
            const j = findByteMasked(d, i + k, pattern[k].mask, pattern[k].value, limit);
            if (j >= limit) break;
            i = j - k;
        }
        if (matchAt(d, i, pattern)) {
            if (out.items.len >= cap) {
                truncated = true;
                break;
            }
            try out.append(alloc, rawMatchAt(bin, i));
        }
        i += 1;
    }
    return .{ .items = try out.toOwnedSlice(alloc), .truncated = truncated };
}

fn findBytesRawSingle(alloc: Allocator, bin: *const Binary, pattern: []const MaskedByte, cap: usize) !RawFindResult {
    if (pattern.len == 0 or bin.data.len < pattern.len) {
        return .{ .items = try alloc.alloc(RawMatch, 0), .truncated = false };
    }
    const r = try scanRawRange(alloc, bin, pattern, cap, 0, bin.data.len);
    return .{ .items = r.items, .truncated = r.truncated };
}

const RawChunkJob = struct {
    alloc: Allocator,
    bin: *const Binary,
    pattern: []const MaskedByte,
    cap: usize,
    start: usize,
    end: usize,
    result: RawChunkResult = .{},

    fn run(self: *RawChunkJob) void {
        self.result = scanRawRange(self.alloc, self.bin, self.pattern, self.cap, self.start, self.end) catch |e| .{ .err = e };
    }
};

/// Thread-parallel raw byte search for huge single files. Splits
/// [0, data.len) into `threads` contiguous chunks (capped at 16 and at
/// one thread per raw_par_min_chunk bytes); each worker scans the starts
/// in its chunk and may match past the chunk end, so seams neither lose
/// nor double-count straddling hits. Results merge in chunk order and are
/// cut at `cap`, keeping semantics identical to `findBytesRaw`: the first
/// `cap` hits in offset order, `truncated` set when more existed.
///
/// No early exit on a global hit count: a later chunk can hold hits with
/// smaller offsets than ones an earlier-finishing chunk already counted,
/// and stopping early could drop hits that belong inside the first `cap`.
/// The price is memory: worst case `threads * cap` RawMatch structs
/// (16 * 100_000 = 1.6M entries) before the merge cuts to `cap`.
/// `threads == 0` or data under raw_par_threshold delegates to the
/// single-threaded search. A chunk whose spawn fails runs inline.
pub fn findBytesRawPar(alloc: Allocator, bin: *const Binary, pattern: []const MaskedByte, cap: usize, threads: usize) !RawFindResult {
    const d = bin.data;
    if (threads == 0 or d.len < raw_par_threshold) return findBytesRawSingle(alloc, bin, pattern, cap);
    if (pattern.len == 0 or d.len < pattern.len) return findBytesRawSingle(alloc, bin, pattern, cap);

    const n = @min(@min(threads, raw_par_max_threads), @max(d.len / raw_par_min_chunk, 1));
    if (n <= 1) return findBytesRawSingle(alloc, bin, pattern, cap);

    const handles = try alloc.alloc(std.Thread, n);
    errdefer alloc.free(handles);
    const jobs = try alloc.alloc(RawChunkJob, n);
    errdefer {
        for (jobs) |*job| alloc.free(job.result.items);
        alloc.free(jobs);
    }

    // Contiguous, near-equal chunks covering [0, d.len) with no gaps.
    const base = d.len / n;
    const rem = d.len % n;
    for (jobs, 0..) |*job, ci| {
        const start = ci * base + @min(ci, rem);
        const end = start + base + @intFromBool(ci < rem);
        job.* = .{ .alloc = alloc, .bin = bin, .pattern = pattern, .cap = cap, .start = start, .end = end };
    }

    var spawned: usize = 0;
    for (jobs) |*job| {
        const t = std.Thread.spawn(.{}, RawChunkJob.run, .{job}) catch {
            job.run();
            continue;
        };
        handles[spawned] = t;
        spawned += 1;
    }
    for (handles[0..spawned]) |t| t.join();

    for (jobs) |*job| {
        if (job.result.err) |e| return e;
    }

    var total: usize = 0;
    var truncated = false;
    for (jobs) |*job| {
        total +|= job.result.items.len;
        truncated = truncated or job.result.truncated;
    }
    truncated = truncated or total > cap;
    const keep = @min(total, cap);
    const items = try alloc.alloc(RawMatch, keep);
    var pos: usize = 0;
    for (jobs) |*job| {
        const take = @min(job.result.items.len, keep - pos);
        @memcpy(items[pos..][0..take], job.result.items[0..take]);
        pos += take;
    }

    for (jobs) |*job| alloc.free(job.result.items);
    alloc.free(jobs);
    alloc.free(handles);
    return .{ .items = items, .truncated = truncated };
}

/// Raw byte search over the whole file image (`bin.data`), overlapping hits
/// included. Unlike `sigscanFiltered` this does not require the hit to be in
/// a loadable map: headers, overlays and other non-mapped bytes are found
/// too, reported by file offset. Stops storing after `cap` hits. Files at
/// or above raw_par_threshold are searched with the parallel path on
/// `std.Thread.getCpuCount()` workers, falling back to single-threaded on
/// any parallel failure; results are identical either way.
pub fn findBytesRaw(alloc: Allocator, bin: *const Binary, pattern: []const MaskedByte, cap: usize) !RawFindResult {
    if (bin.data.len >= raw_par_threshold) {
        const threads = std.Thread.getCpuCount() catch 1;
        return findBytesRawPar(alloc, bin, pattern, cap, threads) catch {
            return findBytesRawSingle(alloc, bin, pattern, cap);
        };
    }
    return findBytesRawSingle(alloc, bin, pattern, cap);
}

/// First index in [start, end) holding `value`, or `end`. Block-skips 32 bytes
/// at a time; `end` is exclusive and is never exceeded.
fn findByte(bytes: []const u8, start: usize, value: u8, end: usize) usize {
    const V = @Vector(32, u8);
    var i = start;
    while (i + 32 <= end) {
        const v: V = bytes[i..][0..32].*;
        if (@reduce(.Or, v == @as(V, @splat(value)))) break;
        i += 32;
    }
    while (i < end) : (i += 1) {
        if (bytes[i] == value) return i;
    }
    return end;
}

/// First index in [start, end) with (b & mask) == (value & mask), or end.
/// Vectorized block skip for masked anchors (insensitive search).
fn findByteMasked(bytes: []const u8, start: usize, mask: u8, value: u8, end: usize) usize {
    const V = @Vector(32, u8);
    const want = value & mask;
    var i = start;
    while (i + 32 <= end) {
        const v: V = bytes[i..][0..32].*;
        const masked = v & @as(V, @splat(mask));
        if (@reduce(.Or, masked == @as(V, @splat(want)))) break;
        i += 32;
    }
    while (i < end) : (i += 1) {
        if ((bytes[i] & mask) == want) return i;
    }
    return end;
}

fn matchAt(d: []const u8, off: usize, pattern: []const MaskedByte) bool {
    for (pattern, 0..) |p, k| {
        if ((d[off + k] & p.mask) != p.value) return false;
    }
    return true;
}

fn offsetPassesFilter(bin: *const Binary, off: usize, filter: SigFilter) bool {
    var va: ?u64 = null;
    var rights: u8 = 0;
    const uoff: u64 = off;
    for (bin.maps) |m| {
        if (uoff >= m.file_off and uoff < m.file_off +% m.file_size) {
            va = m.va + (uoff - m.file_off);
            rights = m.rights;
            break;
        }
    }
    const target_va = va orelse return false;
    if (filter.min_rights != 0 and (rights & filter.min_rights) != filter.min_rights) return false;
    if (filter.require_exec and (rights & 4) == 0) return false;
    if (filter.sections.len == 0) return true;
    for (bin.sections) |s| {
        const span = @max(s.vsize, s.raw_size);
        if (target_va < s.va or target_va >= s.va +% span) continue;
        for (filter.sections) |name| {
            if (sectionNameMatches(s.name, name)) return true;
        }
        return false;
    }
    return false;
}

/// Direct call/jmp targets found by linear scan of [va, va+size): E8 rel32
/// (call) and E9 rel32 (jmp). Targets must land in a file-backed map, which
/// filters most data false positives. Sorted, deduplicated, bounded.
/// Direct callees by instruction-boundary decode first (Capstone): every
/// direct call/bl and unconditional tail-jump target inside
/// [va, va+size), deduplicated and sorted. Conditional branches are not
/// callees. Arches without a decoded target (and decode failures) fall
/// back to the E8/E9 byte heuristic, which is x86-only in effect.
pub fn directCallees(alloc: Allocator, bin: *const Binary, va: u64, size: u64, limit: usize) ![]u64 {
    if (limit == 0) return alloc.alloc(u64, 0);
    if (capstoneArch(bin.arch)) {
        const decoded = disasm_mod.disasmFunction(alloc, bin, va, size, 100_000) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        if (decoded) |insns| {
            defer freeCapstoneInsns(alloc, insns);
            if (coverageComplete(bin, insns, va, size)) {
                var seen: std.AutoHashMap(u64, void) = .init(alloc);
                defer seen.deinit();
                var out: std.ArrayList(u64) = .empty;
                errdefer out.deinit(alloc);
                for (insns) |ins| {
                    const t = ins.target orelse continue;
                    if (!isCallOrTailJmp(ins.mnemonic)) continue;
                    if (bin.vaToOffset(t) == null) continue;
                    if (seen.contains(t)) continue;
                    try seen.put(t, {});
                    try out.append(alloc, t);
                    if (out.items.len >= limit) break;
                }
                std.sort.block(u64, out.items, {}, std.sort.asc(u64));
                return out.toOwnedSlice(alloc);
            }
            // Short decode (undecodable byte or insn cap hit): the byte
            // scan below covers the whole span instead of silently
            // returning only the decoded prefix.
        }
    }
    return directCalleesByteScan(alloc, bin, va, size, limit);
}

/// True when the decode reached the end of the available span. A short
/// decode means `disasmRangeSkip` stopped at an undecodable byte (or the
/// instruction cap fired) and the tail must not be treated as ref-free.
/// `size == 0` mirrors `disasmFunction`'s 4 KiB default window, clamped
/// to what the containing map actually backs.
fn coverageComplete(bin: *const Binary, insns: []const disasm_mod.Insn, va: u64, size: u64) bool {
    const eff: usize = @intCast(@min(if (size == 0) @as(u64, 4096) else size, @as(u64, 1 << 20)));
    var avail: usize = 0;
    if (bin.bytesAt(va, eff)) |bs| avail = bs.len;
    if (avail == 0) return true;
    if (insns.len == 0) return false;
    const last = insns[insns.len - 1];
    return last.addr +% last.size >= va +% avail;
}

fn capstoneArch(arch: model.Arch) bool {
    return switch (arch) {
        .x86, .x86_64, .aarch64, .arm, .armbe => true,
        else => false,
    };
}

fn freeCapstoneInsns(alloc: Allocator, insns: []disasm_mod.Insn) void {
    for (insns) |ins| {
        alloc.free(ins.mnemonic);
        alloc.free(ins.operands);
        alloc.free(ins.bytes_hex);
    }
    alloc.free(insns);
}

fn isCallMnemonic(m: []const u8) bool {
    if (std.mem.eql(u8, m, "call") or std.mem.eql(u8, m, "callq") or
        std.mem.eql(u8, m, "bl") or std.mem.eql(u8, m, "blx") or std.mem.eql(u8, m, "blr") or
        std.mem.eql(u8, m, "jal") or std.mem.eql(u8, m, "bal")) return true;
    // A32 conditional calls: bl<cond>
    if (std.mem.startsWith(u8, m, "bl")) {
        var suf = m[2..];
        if (std.mem.endsWith(u8, suf, ".w")) suf = suf[0 .. suf.len - 2];
        const conds = [_][]const u8{ "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al" };
        for (conds) |c| {
            if (std.mem.eql(u8, suf, c)) return true;
        }
    }
    return false;
}

fn isUncondJmpMnemonic(m: []const u8) bool {
    return std.mem.eql(u8, m, "jmp") or std.mem.eql(u8, m, "jmpq") or
        std.mem.eql(u8, m, "b") or std.mem.eql(u8, m, "b.al") or std.mem.eql(u8, m, "b.w") or
        std.mem.eql(u8, m, "j") or std.mem.eql(u8, m, "jr");
}

fn isCallOrTailJmp(m: []const u8) bool {
    return isCallMnemonic(m) or isUncondJmpMnemonic(m);
}

/// RIP-relative data target of an x86/x86_64 instruction, parsed from the
/// Capstone operand text (`[rip + 0x2a]` / `[rip - 0x8]` / `[rip]`). Null
/// when the instruction has no RIP-relative memory operand.
pub fn ripRefTarget(ins: *const disasm_mod.Insn) ?u64 {
    const lb = std.mem.indexOfScalar(u8, ins.operands, '[') orelse return null;
    const rb = std.mem.indexOfScalarPos(u8, ins.operands, lb + 1, ']') orelse return null;
    const inside = std.mem.trim(u8, ins.operands[lb + 1 .. rb], " ");
    const rip_at = std.mem.indexOf(u8, inside, "rip") orelse return null;
    // `rip` must be the whole base term, not a substring of another name.
    const rest_raw = inside[rip_at + 3 ..];
    const rest = std.mem.trim(u8, rest_raw, " ");
    const next = ins.addr +% ins.size;
    if (rest.len == 0) return next;
    if (rest[0] != '+' and rest[0] != '-') return null;
    const imm_text = std.mem.trim(u8, rest[1..], " ");
    const imm = std.fmt.parseInt(i64, imm_text, 0) catch return null;
    const d: u64 = @bitCast(imm);
    return if (rest[0] == '+') next +% d else next -% d;
}

/// Instruction-boundary xrefs from one body. Returns null (not an error)
/// when the decode cannot run, so the caller falls back to the byte scan.
fn xrefsFromCapstone(alloc: Allocator, bin: *const Binary, va: u64, size: u64, limit: usize) error{OutOfMemory}!?[]FromRef {
    const insns = disasm_mod.disasmFunction(alloc, bin, va, size, 100_000) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer freeCapstoneInsns(alloc, insns);
    if (!coverageComplete(bin, insns, va, size)) return null;
    var out: std.ArrayList(FromRef) = .empty;
    errdefer out.deinit(alloc);
    for (insns) |*ins| {
        if (out.items.len >= limit) break;
        if (ins.target) |t| {
            const kind: Xref.Kind = if (isCallMnemonic(ins.mnemonic)) .call else .jmp;
            addFrom(&out, alloc, bin, ins.addr, t, kind, limit) catch return error.OutOfMemory;
        } else if (bin.arch == .x86 or bin.arch == .x86_64) {
            if (ripRefTarget(ins)) |t| {
                addFrom(&out, alloc, bin, ins.addr, t, .rip, limit) catch return error.OutOfMemory;
            }
        }
    }
    return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
}

fn directCalleesByteScan(alloc: Allocator, bin: *const Binary, va: u64, size: u64, limit: usize) ![]u64 {
    const bytes = bin.bytesAt(va, @intCast(@min(size, 1 << 20))) orelse return alloc.alloc(u64, 0);
    var seen: std.AutoHashMap(u64, void) = .init(alloc);
    defer seen.deinit();
    var out: std.ArrayList(u64) = .empty;
    errdefer out.deinit(alloc);
    var i: usize = 0;
    while (i + 5 <= bytes.len) : (i += 1) {
        const b = bytes[i];
        if (b != 0xe8 and b != 0xe9) continue;
        const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[i + 1 ..][0..4], .little));
        const to = relTarget(va, i, 5, disp);
        if (bin.vaToOffset(to) == null) continue;
        if (seen.contains(to)) continue;
        try seen.put(to, {});
        try out.append(alloc, to);
        if (out.items.len >= limit) break;
        i += 4;
    }
    std.sort.block(u64, out.items, {}, struct {
        fn lt(_: void, a: u64, b: u64) bool {
            return a < b;
        }
    }.lt);
    return out.toOwnedSlice(alloc);
}

pub const Xref = struct {
    from: u64,
    kind: Kind,
    to: u64,
    pub const Kind = enum { call, jmp, rip };
};

fn relTarget(text_va: u64, insn_off: usize, insn_len: usize, disp: i32) u64 {
    const next: i64 = @as(i64, @intCast(text_va + insn_off + insn_len));
    const t: i64 = next + disp;
    return @bitCast(t);
}

/// Result of `xrefsScan`: `truncated` is only true when more than `limit`
/// matches existed, so a caller can distinguish "exactly limit" from "capped".
pub const XrefScan = struct {
    refs: []Xref,
    truncated: bool,
    scanned_bytes: u64,
};

/// Direct refs made by the function at `va`, found by linear scan of
/// [va, va+size). x86: E8/E9/EB rel8+rel32 and 0F 8x rel32. aarch64: B/BL/B.cond/
/// CBZ. Only targets that map into a file-backed map are emitted.
pub const FromRef = struct {
    from: u64,
    to: u64,
    kind: Xref.Kind,
};

/// Sign-extend the low `bits` of `value` to a full i64.
fn signExtend64(value: u64, bits: u7) i64 {
    const shift: u6 = @intCast(64 - bits);
    return @as(i64, @bitCast(value << shift)) >> shift;
}

fn wrapAdd(base: u64, delta: i64) u64 {
    return base +% @as(u64, @bitCast(delta));
}

/// One-pass xref collector in three modes: `single` (one target, sentinel
/// `want` cap — the original `xrefs_to` shape), `multi` (a borrowed target
/// set, per-target cap), and `all` (full index build, per-target cap
/// `maxInt` unless bounded). `seen` dedups by from-address across modes.
const XrefCollector = struct {
    alloc: Allocator,
    bin: *const Binary,
    mode: enum { single, multi, all },
    target: u64 = 0,
    want: usize = std.math.maxInt(usize),
    target_set: ?*const std.AutoHashMap(u64, void) = null,
    per_target_limit: usize = std.math.maxInt(usize),
    out: std.ArrayList(Xref) = .empty,
    groups: std.AutoHashMap(u64, std.ArrayList(Xref)),
    counts: std.AutoHashMap(u64, usize),
    seen: std.AutoHashMap(u64, void),
    scanned_bytes: u64 = 0,

    fn done(self: *const XrefCollector) bool {
        return self.mode == .single and self.out.items.len >= self.want;
    }

    fn deinit(self: *XrefCollector) void {
        self.out.deinit(self.alloc);
        var it = self.groups.valueIterator();
        while (it.next()) |v| v.deinit(self.alloc);
        self.groups.deinit();
        self.counts.deinit();
        self.seen.deinit();
    }

    fn add(self: *XrefCollector, from: u64, to: u64, kind: Xref.Kind) !void {
        if (self.done()) return;
        if (self.bin.vaToOffset(to) == null) return;
        switch (self.mode) {
            .single => {
                if (to != self.target) return;
                const gop = try self.seen.getOrPut(from);
                if (gop.found_existing) return;
                try self.out.append(self.alloc, .{ .from = from, .kind = kind, .to = to });
            },
            .multi, .all => {
                if (self.mode == .multi) {
                    if (self.target_set == null or !self.target_set.?.contains(to)) return;
                }
                const cnt = self.counts.get(to) orelse 0;
                if (cnt >= self.per_target_limit) return;
                const gop = try self.seen.getOrPut(from);
                if (gop.found_existing) return;
                const grp = try self.groups.getOrPut(to);
                if (!grp.found_existing) grp.value_ptr.* = .empty;
                try grp.value_ptr.append(self.alloc, .{ .from = from, .kind = kind, .to = to });
                try self.counts.put(to, cnt + 1);
            },
        }
    }
};

/// Free a `target -> refs` map owned by `xrefsToMany`/`buildXrefIndex`.
pub fn freeXrefGroups(alloc: Allocator, groups: *std.AutoHashMap(u64, []Xref)) void {
    var it = groups.valueIterator();
    while (it.next()) |v| alloc.free(v.*);
    groups.deinit();
}

/// Freeze collector groups into owned slices. Caller frees with
/// `freeXrefGroups`. Empty groups are omitted.
fn freezeGroups(alloc: Allocator, c: *XrefCollector) !std.AutoHashMap(u64, []Xref) {
    var out = std.AutoHashMap(u64, []Xref).init(alloc);
    errdefer {
        var it = out.valueIterator();
        while (it.next()) |v| alloc.free(v.*);
        out.deinit();
    }
    var it = c.groups.iterator();
    while (it.next()) |kv| {
        if (kv.value_ptr.items.len == 0) continue;
        try out.put(kv.key_ptr.*, try kv.value_ptr.toOwnedSlice(alloc));
    }
    return out;
}

fn scanAllMaps(c: *XrefCollector, bin: *const Binary) !void {
    for (bin.maps) |m| {
        if (m.rights & 4 == 0) continue;
        if (m.file_off >= bin.data.len) continue;
        const start: usize = @intCast(m.file_off);
        const end_sz: usize = @min(start +| @as(usize, @intCast(m.file_size)), bin.data.len);
        if (start >= end_sz) continue;
        const bytes = bin.data[start..end_sz];
        c.scanned_bytes += @as(u64, bytes.len);
        switch (bin.arch) {
            .aarch64 => try scanAarch64Map(c, m, bytes),
            .arm, .armbe => try scanArmMap(c, m, bytes, bin.arch == .armbe),
            .armthumb => try scanThumbMap(c, m, bytes),
            else => try scanX86Map(c, m, bytes),
        }
        if (c.done()) break;
    }
}

/// Linear scan for direct refs to `target`. `scanned_bytes` reports how much of
/// the executable maps was examined; `truncated` is set only when a `limit+1`th
/// match was seen, so `refs.len == limit` with `truncated == false` means exact.
pub fn xrefsScan(alloc: Allocator, bin: *const Binary, target: u64, limit: usize) !XrefScan {
    const want = if (limit == std.math.maxInt(usize)) limit else limit + 1;
    var c = XrefCollector{
        .alloc = alloc,
        .bin = bin,
        .mode = .single,
        .target = target,
        .want = want,
        .groups = std.AutoHashMap(u64, std.ArrayList(Xref)).init(alloc),
        .counts = std.AutoHashMap(u64, usize).init(alloc),
        .seen = std.AutoHashMap(u64, void).init(alloc),
    };
    defer c.deinit();

    try scanAllMaps(&c, bin);

    const truncated = c.out.items.len > limit;
    if (truncated) c.out.items.len = limit; // drop the sentinel match
    return .{
        .refs = try c.out.toOwnedSlice(alloc),
        .truncated = truncated,
        .scanned_bytes = c.scanned_bytes,
    };
}

/// One-pass multi-target scan: refs to every address in `targets` (at most
/// `per_target_limit` each), grouped by target. This replaces N separate
/// `xrefsTo` scans when a caller needs callers for many functions at once
/// (callgraph reverse walks, decompile dossiers). Targets with no refs are
/// omitted from the map. Caller frees with `freeXrefGroups`.
pub fn xrefsToMany(alloc: Allocator, bin: *const Binary, targets: []const u64, per_target_limit: usize) !std.AutoHashMap(u64, []Xref) {
    var set = std.AutoHashMap(u64, void).init(alloc);
    defer set.deinit();
    for (targets) |t| try set.put(t, {});
    var c = XrefCollector{
        .alloc = alloc,
        .bin = bin,
        .mode = .multi,
        .target_set = &set,
        .per_target_limit = per_target_limit,
        .groups = std.AutoHashMap(u64, std.ArrayList(Xref)).init(alloc),
        .counts = std.AutoHashMap(u64, usize).init(alloc),
        .seen = std.AutoHashMap(u64, void).init(alloc),
    };
    defer c.deinit();
    try scanAllMaps(&c, bin);
    return freezeGroups(alloc, &c);
}

/// Full xref index over every executable map: target -> all direct refs.
/// Built once per binary (MCP session cache); afterwards every `xrefs_to`
/// and caller lookup is a hashmap hit instead of a fresh multi-megabyte
/// scan. Caller frees with `freeXrefGroups`.
pub const XrefIndex = struct {
    groups: std.AutoHashMap(u64, []Xref),
    scanned_bytes: u64,
};

pub fn buildXrefIndex(alloc: Allocator, bin: *const Binary) !XrefIndex {
    var c = XrefCollector{
        .alloc = alloc,
        .bin = bin,
        .mode = .all,
        .groups = std.AutoHashMap(u64, std.ArrayList(Xref)).init(alloc),
        .counts = std.AutoHashMap(u64, usize).init(alloc),
        .seen = std.AutoHashMap(u64, void).init(alloc),
    };
    defer c.deinit();
    try scanAllMaps(&c, bin);
    const scanned = c.scanned_bytes;
    return .{ .groups = try freezeGroups(alloc, &c), .scanned_bytes = scanned };
}

/// Heuristic linear scan of executable maps for direct refs to `target`.
/// Results deduped by `from`, at most `limit` returned.
pub fn xrefsTo(alloc: Allocator, bin: *const Binary, target: u64, limit: usize) ![]Xref {
    const scan = try xrefsScan(alloc, bin, target, limit);
    return scan.refs;
}

/// Refs made by the body at `va`. Arches with decoded branch targets use
/// Capstone at real instruction boundaries (plus RIP-relative data refs
/// on x86/x86_64), so an `E8` byte inside an immediate is not mistaken
/// for a call. Other arches (Thumb) and decode failures keep the linear
/// byte heuristics below.
pub fn xrefsFrom(alloc: Allocator, bin: *const Binary, va: u64, size: u64, limit: usize) ![]FromRef {
    if (capstoneArch(bin.arch)) {
        if (try xrefsFromCapstone(alloc, bin, va, size, limit)) |refs| return refs;
    }
    return xrefsFromByteScan(alloc, bin, va, size, limit);
}

fn xrefsFromByteScan(alloc: Allocator, bin: *const Binary, va: u64, size: u64, limit: usize) ![]FromRef {
    var out: std.ArrayList(FromRef) = .empty;
    errdefer out.deinit(alloc);
    if (limit == 0) return out.toOwnedSlice(alloc);
    const cap: usize = @intCast(@min(size, @as(u64, 1 << 20)));
    if (cap == 0) return out.toOwnedSlice(alloc);
    const bytes = bin.bytesAt(va, cap) orelse return out.toOwnedSlice(alloc);

    switch (bin.arch) {
        .aarch64 => {
            var i: usize = 0;
            while (i + 4 <= bytes.len) : (i += 4) {
                if (out.items.len >= limit) break;
                const w = std.mem.readInt(u32, bytes[i..][0..4], .little);
                const pc = va + i;
                var to: ?u64 = null;
                var kind: Xref.Kind = .jmp;
                if ((w & 0xFC000000) == 0x94000000) {
                    const delta = signExtend64(@as(u64, w & 0x03FFFFFF) << 2, 28);
                    to = wrapAdd(pc, delta);
                    kind = .call;
                } else if ((w & 0xFC000000) == 0x14000000) {
                    const delta = signExtend64(@as(u64, w & 0x03FFFFFF) << 2, 28);
                    to = wrapAdd(pc, delta);
                } else if ((w & 0xFF000000) == 0x54000000) {
                    const imm19: u64 = (w >> 5) & 0x7FFFF;
                    to = wrapAdd(pc, signExtend64(imm19 << 2, 21));
                } else if ((w & 0x7E000000) == 0x34000000) {
                    const imm19: u64 = (w >> 5) & 0x7FFFF;
                    to = wrapAdd(pc, signExtend64(imm19 << 2, 21));
                }
                if (to) |t| try addFrom(&out, alloc, bin, pc, t, kind, limit);
            }
        },
        .armthumb => {
            var i: usize = 0;
            while (i + 2 <= bytes.len) : (i += 2) {
                if (out.items.len >= limit) break;
                const h1 = std.mem.readInt(u16, bytes[i..][0..2], .little);
                const wide = (h1 & 0xF800) == 0xF000 and i + 4 <= bytes.len;
                const h2: ?u16 = if (wide) std.mem.readInt(u16, bytes[i + 2 ..][0..2], .little) else null;
                const pc = va + i;
                if (thumbDecode(h1, h2)) |b| {
                    try addFrom(&out, alloc, bin, pc, wrapAdd(pc +% 4, b.off), b.kind, limit);
                }
                if (wide) i += 2;
            }
        },
        else => {
            var i: usize = 0;
            while (i < bytes.len) : (i += 1) {
                if (out.items.len >= limit) break;
                const b = bytes[i];
                const from = va + i;
                if (b == 0xe8 or b == 0xe9) {
                    if (i + 5 > bytes.len) continue;
                    const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[i + 1 ..][0..4], .little));
                    const to = relTarget(va, i, 5, disp);
                    const kind: Xref.Kind = if (b == 0xe8) .call else .jmp;
                    try addFrom(&out, alloc, bin, from, to, kind, limit);
                } else if (b == 0xeb) {
                    if (i + 2 > bytes.len) continue;
                    const disp: i8 = @bitCast(bytes[i + 1]);
                    const to = relTarget(va, i, 2, disp);
                    try addFrom(&out, alloc, bin, from, to, .jmp, limit);
                } else if (b == 0x0f and i + 6 <= bytes.len and bytes[i + 1] >= 0x80 and bytes[i + 1] <= 0x8f) {
                    const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[i + 2 ..][0..4], .little));
                    const to = relTarget(va, i, 6, disp);
                    try addFrom(&out, alloc, bin, from, to, .jmp, limit);
                    i += 1;
                }
            }
        },
    }
    return out.toOwnedSlice(alloc);
}

fn addFrom(
    out: *std.ArrayList(FromRef),
    alloc: Allocator,
    bin: *const Binary,
    from: u64,
    to: u64,
    kind: Xref.Kind,
    limit: usize,
) !void {
    if (out.items.len >= limit) return;
    if (bin.vaToOffset(to) == null) return;
    try out.append(alloc, .{ .from = from, .to = to, .kind = kind });
}

fn scanX86Map(c: *XrefCollector, m: model.Map, bytes: []const u8) !void {
    var i: usize = 0;
    while (i < bytes.len) {
        if (c.done()) return;
        // Vector prefilter: hop 32-byte blocks that contain no opcode the
        // matcher below can care about.
        i = skipNonCandidates(bytes, i);
        if (i >= bytes.len) break;
        const b = bytes[i];
        if (b == 0xe8 or b == 0xe9) {
            if (i + 5 <= bytes.len) {
                const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[i + 1 ..][0..4], .little));
                const to = relTarget(m.va, i, 5, disp);
                try c.add(m.va + i, to, if (b == 0xe8) .call else .jmp);
            }
        } else if (b == 0x0f) {
            if (i + 6 <= bytes.len and bytes[i + 1] >= 0x80 and bytes[i + 1] <= 0x8f) {
                const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[i + 2 ..][0..4], .little));
                const to = relTarget(m.va, i, 6, disp);
                try c.add(m.va + i, to, .jmp);
            }
        } else if (i + 7 <= bytes.len) {
            // [REX] 8B/8D/89/3B/FF modrm(mod=0,rm=5) disp32 -> len 6 or 7
            const rex = b >= 0x40 and b <= 0x4f;
            const op_idx: usize = if (rex) i + 1 else i;
            const modrm_idx: usize = op_idx + 1;
            const total_len: usize = if (rex) 7 else 6;
            if (modrm_idx < bytes.len and i + total_len <= bytes.len) {
                const op = bytes[op_idx];
                const modrm = bytes[modrm_idx];
                const is_load = op == 0x8b or op == 0x8d or op == 0x89 or op == 0x3b or op == 0xff;
                const modrm_ok = (modrm & 0xc7) == 0x05 or (op == 0xff and ((modrm & 0xc7) == 0x15 or (modrm & 0xc7) == 0x25));
                if (is_load and modrm_ok) {
                    const disp_off = modrm_idx + 1;
                    const disp: i32 = @bitCast(std.mem.readInt(u32, bytes[disp_off..][0..4], .little));
                    const to = relTarget(m.va, i, total_len, disp);
                    try c.add(m.va + i, to, .rip);
                }
            }
        }
        i += 1;
    }
}

fn scanAarch64Map(c: *XrefCollector, m: model.Map, bytes: []const u8) !void {
    const iters = bytes.len / 4; // hard cap: one iteration per 4-byte word
    var k: usize = 0;
    while (k < iters) : (k += 1) {
        if (c.done()) return;
        const i = k * 4;
        const w = std.mem.readInt(u32, bytes[i..][0..4], .little);
        const pc = m.va + i;
        if ((w & 0xFC000000) == 0x94000000) {
            const delta = signExtend64(@as(u64, w & 0x03FFFFFF) << 2, 28);
            try c.add(pc, wrapAdd(pc, delta), .call);
        } else if ((w & 0xFC000000) == 0x14000000) {
            const delta = signExtend64(@as(u64, w & 0x03FFFFFF) << 2, 28);
            try c.add(pc, wrapAdd(pc, delta), .jmp);
        } else if ((w & 0xFF000000) == 0x54000000) {
            const imm19: u64 = (w >> 5) & 0x7FFFF;
            try c.add(pc, wrapAdd(pc, signExtend64(imm19 << 2, 21)), .jmp);
        } else if ((w & 0x7E000000) == 0x34000000) {
            // CBZ (bit24=0) and CBNZ (bit24=1) share bits 30..25 = 011010.
            const imm19: u64 = (w >> 5) & 0x7FFFF;
            try c.add(pc, wrapAdd(pc, signExtend64(imm19 << 2, 21)), .jmp);
        } else if ((w & 0x9F000000) == 0x90000000) {
            if (k + 1 < iters) {
                const w2 = std.mem.readInt(u32, bytes[i + 4 ..][0..4], .little);
                if ((w2 & 0xFFC00000) == 0x91000000) {
                    const immlo: u64 = (w >> 29) & 0x3;
                    const immhi: u64 = (w >> 5) & 0x7FFFF;
                    const imm: u64 = (immhi << 2) | immlo;
                    const page = (pc & ~@as(u64, 0xFFF)) +% @as(u64, @bitCast(signExtend64(imm << 12, 33)));
                    const imm12: u64 = (w2 >> 10) & 0xFFF;
                    try c.add(pc, page +% imm12, .rip);
                }
            }
        } else if ((w & 0xFF000000) == 0x58000000) {
            const imm19: u64 = (w >> 5) & 0x7FFFF;
            try c.add(pc, wrapAdd(pc, signExtend64(imm19 << 2, 21)), .rip);
        }
    }
}

const ThumbBranch = struct {
    off: i64,
    kind: Xref.Kind,
};

/// Decode the Thumb branch forms that carry a direct target: `B` (T2),
/// `B.cond` (T1), and the 32-bit `B.W`/`B.cond.W`/`BL`/`BLX`. Offsets are
/// relative to `pc + 4`, and `h2` is only read for a 32-bit first halfword.
fn thumbDecode(h1: u16, h2: ?u16) ?ThumbBranch {
    // B (T2): 11100 imm11
    if (h1 & 0xF800 == 0xE000) {
        const imm: u64 = h1 & 0x07FF;
        return .{ .off = signExtend64(imm << 1, 12), .kind = .jmp };
    }
    // B.cond (T1): 1101 cond imm8. cond 0xE is UDF, cond 0xF is SVC.
    if (h1 & 0xF000 == 0xD000) {
        const cond = (h1 >> 8) & 0xF;
        if (cond == 0xE or cond == 0xF) return null;
        const imm: u64 = h1 & 0xFF;
        return .{ .off = signExtend64(imm << 1, 9), .kind = .jmp };
    }
    // Everything else needs the 32-bit form's first halfword 11110 S imm10.
    if (h1 & 0xF800 != 0xF000) return null;
    const hw2 = h2 orelse return null;
    const s: u64 = (h1 >> 10) & 1;
    const imm10: u64 = h1 & 0x03FF;
    const imm11: u64 = hw2 & 0x07FF;
    // J1/J2 are stored inverted in the encoding.
    const j1: u64 = (~(hw2 >> 13)) & 1;
    const j2: u64 = (~(hw2 >> 11)) & 1;
    const wide_imm: u64 = (s << 24) | (j1 << 23) | (j2 << 22) | (imm10 << 12) | (imm11 << 1);
    switch (hw2 & 0xD000) {
        0xD000 => return .{ .off = signExtend64(wide_imm, 25), .kind = .call }, // BL
        0xC000 => return .{ .off = signExtend64(wide_imm, 25), .kind = .call }, // BLX
        0x9000 => return .{ .off = signExtend64(wide_imm, 25), .kind = .jmp }, // B.W (T4)
        0x8000 => {
            // B.cond.W (T3): S cond imm6 in the first halfword, no I1 bit.
            const cond = (h1 >> 6) & 0xF;
            if (cond == 0xE or cond == 0xF) return null;
            const imm6: u64 = h1 & 0x3F;
            const imm: u64 = (s << 20) | (j1 << 19) | (j2 << 18) | (imm6 << 12) | (imm11 << 1);
            return .{ .off = signExtend64(imm, 21), .kind = .jmp };
        },
        else => return null,
    }
}

/// Thumb is a 16-bit instruction stream where a 11110/11111 prefix widens the
/// instruction to 32 bits, so the walk advances by 2 or 4 accordingly.
fn scanThumbMap(c: *XrefCollector, m: model.Map, bytes: []const u8) !void {
    var i: usize = 0;
    while (i + 2 <= bytes.len) {
        if (c.done()) return;
        const h1 = std.mem.readInt(u16, bytes[i..][0..2], .little);
        const wide = (h1 & 0xF800) == 0xF000 and i + 4 <= bytes.len;
        const h2: ?u16 = if (wide) std.mem.readInt(u16, bytes[i + 2 ..][0..2], .little) else null;
        const pc = m.va + i;
        if (thumbDecode(h1, h2)) |b| {
            try c.add(pc, wrapAdd(pc +% 4, b.off), b.kind);
        }
        i += if (wide) 4 else 2;
    }
}

fn scanArmMap(c: *XrefCollector, m: model.Map, bytes: []const u8, big_endian: bool) !void {
    const endian: std.builtin.Endian = if (big_endian) .big else .little;
    const iters = bytes.len / 4;
    var k: usize = 0;
    while (k < iters) : (k += 1) {
        if (c.done()) return;
        const i = k * 4;
        const w = std.mem.readInt(u32, bytes[i..][0..4], endian);
        // A32 B/BL: bits 27..25 = 0b101, bit24 is the link flag.
        if ((w & 0x0E000000) == 0x0A000000) {
            const imm24: u64 = w & 0x00FFFFFF;
            const delta = signExtend64(imm24 << 2, 26);
            const kind: Xref.Kind = if ((w & 0x01000000) != 0) .call else .jmp;
            try c.add(m.va + i, wrapAdd(m.va + i +% 8, delta), kind);
        }
    }
}

/// Returns the first index >= i whose byte can start one of the encodings
/// scanX86Map matches, skipping 32-byte blocks with none. Bit-exact: every
/// skipped byte is provably not a match start.
fn skipNonCandidates(bytes: []const u8, start: usize) usize {
    const V = @Vector(32, u8);
    const want = [_]u8{ 0xe8, 0xe9, 0x0f, 0x8b, 0x8d, 0x89, 0x3b, 0xff };
    var i = start;
    while (i + 32 <= bytes.len) {
        const v: V = bytes[i..][0..32].*;
        var any = (v >= @as(V, @splat(0x40))) & (v <= @as(V, @splat(0x4f)));
        inline for (want) |w| {
            any |= v == @as(V, @splat(w));
        }
        if (@reduce(.Or, any)) break;
        i += 32;
    }
    while (i < bytes.len) : (i += 1) {
        const b = bytes[i];
        if (b == 0xe8 or b == 0xe9 or b == 0x0f or b == 0x8b or b == 0x8d or b == 0x89 or b == 0x3b or b == 0xff) return i;
        if (b >= 0x40 and b <= 0x4f) return i;
    }
    return bytes.len;
}

/// Prologue bytes treated as a function start. Each hit also needs a plausible
/// instruction byte after it (not 0x00 padding, not 0xCC fill).
const x86_prologues = [_][]const u8{
    &.{ 0x55, 0x48, 0x89, 0xe5 }, // push rbp; mov rbp, rsp
    &.{ 0x48, 0x83, 0xec }, // sub rsp, imm8
    &.{ 0x48, 0x81, 0xec }, // sub rsp, imm32
    &.{ 0x48, 0x89, 0x5c, 0x24 }, // mov [rsp+imm8], rbx
    &.{ 0x48, 0x8b, 0xc4 }, // mov rax, rsp
    &.{ 0x40, 0x53 }, // push rbx (REX)
    &.{ 0x40, 0x55 }, // push rbp (REX)
    &.{ 0xf3, 0x0f, 0x1e, 0xfa }, // endbr64
};

const aarch64_prologues = [_][]const u8{
    &.{ 0xfd, 0x7b, 0xbf, 0xa9 }, // stp x29, x30, [sp, #-N]!
    &.{ 0xfd, 0x03, 0x00, 0x91 }, // mov x29, sp
    &.{ 0xff, 0xc3, 0x00, 0xd1 }, // sub sp, sp, #N
    &.{ 0xff, 0x43, 0x00, 0xd1 }, // sub sp, sp, #N
};

/// Admits a call target as a discovered function when it lands in an
/// executable map, is not already known, and is not strictly inside a
/// sized known function. Returns true when appended.
fn considerCallTarget(
    alloc: Allocator,
    bin: *const Binary,
    seen: *std.AutoHashMap(u64, void),
    out: *std.ArrayList(model.FuncSym),
    to: u64,
) !bool {
    if (seen.contains(to)) return false;
    var in_exec = false;
    for (bin.maps) |m| {
        if (m.rights & 4 == 0) continue;
        const span = @max(m.mem_size, m.file_size);
        if (to >= m.va and to < m.va +% span) {
            in_exec = true;
            break;
        }
    }
    if (!in_exec) return false;
    for (bin.functions) |f| {
        if (f.size > 0 and to > f.addr and to < f.addr +% f.size) return false;
    }
    try seen.put(to, {});
    const name = try std.fmt.allocPrint(alloc, "sub_{x}", .{to});
    errdefer alloc.free(name);
    try out.append(alloc, .{ .name = name, .addr = to, .size = 0 });
    return true;
}

/// Discover likely function starts inside executable, file-backed maps. Existing
/// `bin.functions` addresses are skipped; new entries are named `sub_<hex>` with
/// size 0 (start only, no extent). Sorted by addr, capped at `limit`.
pub fn findFunctions(alloc: Allocator, bin: *const Binary, limit: usize) ![]model.FuncSym {
    var out: std.ArrayList(model.FuncSym) = .empty;
    errdefer {
        for (out.items) |f| alloc.free(f.name);
        out.deinit(alloc);
    }
    if (limit == 0) return out.toOwnedSlice(alloc);

    const table: []const []const u8 = switch (bin.arch) {
        .x86_64 => &x86_prologues,
        .x86 => &.{},
        .aarch64 => &aarch64_prologues,
        else => return out.toOwnedSlice(alloc),
    };
    const step: usize = if (bin.arch == .aarch64) 4 else 1;

    var seen: std.AutoHashMap(u64, void) = .init(alloc);
    defer seen.deinit();
    for (bin.functions) |f| try seen.put(f.addr, {});

    outer: for (bin.maps) |m| {
        if (m.rights & 4 == 0) continue;
        if (m.file_off >= bin.data.len) continue;
        const start: usize = @intCast(m.file_off);
        const end_sz: usize = @min(start +| @as(usize, @intCast(m.file_size)), bin.data.len);
        if (start >= end_sz) continue;
        const bytes = bin.data[start..end_sz];
        var i: usize = 0;
        if (step == 4) i = @intCast((4 - (m.va & 3)) & 3);
        while (i < bytes.len) {
            const addr = m.va + i;
            var pro_len: usize = 0;
            var is_endbr = false;
            for (table) |p| {
                if (i + p.len > bytes.len) continue;
                if (std.mem.eql(u8, bytes[i..][0..p.len], p)) {
                    pro_len = p.len;
                    is_endbr = std.mem.eql(u8, p, &.{ 0xf3, 0x0f, 0x1e, 0xfa });
                    break;
                }
            }
            if (pro_len == 0) {
                i += step;
                continue;
            }
            const after = i + pro_len;
            if (after >= bytes.len) {
                i += step;
                continue;
            }
            const next = bytes[after];
            if (next == 0x00 or next == 0xcc) {
                i += step;
                continue;
            }
            if (seen.contains(addr)) {
                i += if (is_endbr) pro_len else step;
                continue;
            }
            try seen.put(addr, {});
            {
                const name = try std.fmt.allocPrint(alloc, "sub_{x}", .{addr});
                errdefer alloc.free(name);
                try out.append(alloc, .{ .name = name, .addr = addr, .size = 0 });
            }
            if (out.items.len >= limit) break :outer;
            // endbr64 is a prefix: skip the prologue that follows it so the
            // function is reported at the endbr address, not one instruction in.
            i += if (is_endbr) pro_len else step;
        }
    }

    // Call-target corroboration: a direct call/jump target inside an
    // executable map is a function start by construction — the strongest
    // signal prologue heuristics lack, and the only one that finds leaf
    // functions with no frame setup. Guards: target must land in an exec
    // map and not strictly inside a sized known function (mid-body E8
    // bytes in immediates usually fail one of the two). Byte-scan based,
    // so data bytes shaped like E8/BL can still slip through — same
    // failure mode as the prologue pass.
    if (out.items.len < limit) {
        outer2: for (bin.maps) |m| {
            if (m.rights & 4 == 0) continue;
            if (m.file_off >= bin.data.len) continue;
            const start2: usize = @intCast(m.file_off);
            const end2: usize = @min(start2 +| @as(usize, @intCast(m.file_size)), bin.data.len);
            if (start2 >= end2) continue;
            const bytes2 = bin.data[start2..end2];
            switch (bin.arch) {
                .x86, .x86_64 => {
                    var j: usize = 0;
                    while (j < bytes2.len) {
                        j = skipNonCandidates(bytes2, j);
                        if (j >= bytes2.len) break;
                        if (bytes2[j] == 0xe8 and j + 5 <= bytes2.len) {
                            const disp: i32 = @bitCast(std.mem.readInt(u32, bytes2[j + 1 ..][0..4], .little));
                            const to = relTarget(m.va, j, 5, disp);
                            if (try considerCallTarget(alloc, bin, &seen, &out, to)) {
                                if (out.items.len >= limit) break :outer2;
                            }
                            j += 5;
                        } else {
                            j += 1;
                        }
                    }
                },
                .aarch64 => {
                    var j: usize = @intCast((4 - (m.va & 3)) & 3);
                    while (j + 4 <= bytes2.len) : (j += 4) {
                        const w = std.mem.readInt(u32, bytes2[j..][0..4], .little);
                        if ((w & 0xFC000000) != 0x94000000) continue;
                        const delta = signExtend64(@as(u64, w & 0x03FFFFFF) << 2, 28);
                        const to = wrapAdd(m.va + j, delta);
                        if (try considerCallTarget(alloc, bin, &seen, &out, to)) {
                            if (out.items.len >= limit) break :outer2;
                        }
                    }
                },
                else => {},
            }
        }
    }

    std.sort.block(model.FuncSym, out.items, {}, struct {
        fn lt(_: void, a: model.FuncSym, b: model.FuncSym) bool {
            return a.addr < b.addr;
        }
    }.lt);
    return out.toOwnedSlice(alloc);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn testBin(
    data: []const u8,
    maps: []const model.Map,
    sections: []const model.Section,
    arch: model.Arch,
) Binary {
    return .{
        .path = "t",
        .data = data,
        .format = .elf,
        .arch = arch,
        .is64 = arch.bits() == 64,
        .load_base = if (maps.len > 0) maps[0].va else 0,
        .entrypoint = if (maps.len > 0) maps[0].va else 0,
        .sha256 = @splat(0),
        .maps = maps,
        .sections = sections,
        .imports = &.{},
        .exports = &.{},
        .functions = &.{},
    };
}

fn freeFuncs(alloc: Allocator, funcs: []model.FuncSym) void {
    for (funcs) |f| alloc.free(f.name);
    alloc.free(funcs);
}

test "pattern parse + weird tokens" {
    const alloc = std.testing.allocator;
    const p = try parsePattern(alloc, "48 8B ?? ??");
    defer alloc.free(p);
    try std.testing.expectEqual(@as(usize, 4), p.len);
    try std.testing.expectEqual(@as(?u8, 0x48), p[0]);
    try std.testing.expectEqual(@as(?u8, null), p[2]);
    try std.testing.expectError(error.BadSignature, parsePattern(alloc, "4"));
    try std.testing.expectError(error.BadSignature, parsePattern(alloc, ""));
    try std.testing.expectError(error.BadSignature, parsePattern(alloc, "4?"));
}

test "entropy of flat bytes is zero" {
    const buf: [64]u8 = @splat(7);
    try std.testing.expectEqual(@as(f32, 0), model.entropy(&buf));
}

test "directCallees resolves E8/E9 targets and dedups" {
    const alloc = std.testing.allocator;
    // map at VA 0x1000 backed by these bytes:
    // 0x1000: e8 05 00 00 00   call 0x100a
    // 0x1005: e8 05 00 00 00   call 0x100f
    // 0x100a: e9 05 00 00 00   jmp  0x1014
    // 0x100f: e9 00 00 00 00   jmp  0x1014 (duplicate target)
    // 0x1014: c3
    const bytes = [_]u8{
        0xe8, 0x05, 0x00, 0x00, 0x00,
        0xe8, 0x05, 0x00, 0x00, 0x00,
        0xe9, 0x05, 0x00, 0x00, 0x00,
        0xe9, 0x00, 0x00, 0x00, 0x00,
        0xc3,
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const got = try directCallees(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u64, &.{ 0x100a, 0x100f, 0x1014 }, got);
}

test "aarch64 BL + B + ADRP/ADD produce three refs" {
    const alloc = std.testing.allocator;
    const words = [_]u32{
        0x94000400, // 0x1000: bl  0x2000
        0x140003ff, // 0x1004: b   0x2000
        0xb0000000, // 0x1008: adrp x0, 0x2000
        0x91000000, // 0x100c: add x0, x0, #0
        0xd503201f, // 0x1010: nop (target map payload)
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    const maps = [_]model.Map{
        .{ .va = 0x1000, .mem_size = 16, .file_off = 0, .file_size = 16, .rights = 5 },
        .{ .va = 0x2000, .mem_size = 4, .file_off = 16, .file_size = 4, .rights = 5 },
    };
    const bin = testBin(&bytes, &maps, &.{}, .aarch64);
    const got = try xrefsTo(alloc, &bin, 0x2000, 16);
    defer alloc.free(got);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try std.testing.expectEqual(@as(u64, 0x1000), got[0].from);
    try std.testing.expectEqual(Xref.Kind.call, got[0].kind);
    try std.testing.expectEqual(@as(u64, 0x1004), got[1].from);
    try std.testing.expectEqual(Xref.Kind.jmp, got[1].kind);
    try std.testing.expectEqual(@as(u64, 0x1008), got[2].from);
    try std.testing.expectEqual(Xref.Kind.rip, got[2].kind);
    for (got) |r| try std.testing.expectEqual(@as(u64, 0x2000), r.to);
}

test "xrefsScan reports truncation only past the limit" {
    const alloc = std.testing.allocator;
    const words = [_]u32{ 0x94000400, 0x140003ff, 0xb0000000, 0x91000000 };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    const maps = [_]model.Map{
        .{ .va = 0x1000, .mem_size = 16, .file_off = 0, .file_size = 16, .rights = 5 },
        .{ .va = 0x2000, .mem_size = 4, .file_off = 0, .file_size = 0, .rights = 5 },
    };
    const bin = testBin(&bytes, &maps, &.{}, .aarch64);
    const scan = try xrefsScan(alloc, &bin, 0x2000, 1);
    defer alloc.free(scan.refs);
    try std.testing.expect(scan.truncated);
    try std.testing.expectEqual(@as(usize, 1), scan.refs.len);
    try std.testing.expect(scan.scanned_bytes > 0);

    const exact = try xrefsScan(alloc, &bin, 0x2000, 3);
    defer alloc.free(exact.refs);
    try std.testing.expect(!exact.truncated);
    try std.testing.expectEqual(@as(usize, 3), exact.refs.len);
}

test "xrefsFrom decodes x86 call, jmp, jmp short and jcc" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{
        0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x1000: call 0x1010
        0xe9, 0x0b, 0x00, 0x00, 0x00, // 0x1005: jmp  0x1015
        0xeb, 0x04, //                   0x100a: jmp  0x1010
        0x0f, 0x85, 0x0c, 0x00, 0x00, 0x00, // 0x100c: jne 0x101e
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = 32, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const refs = try xrefsFrom(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(refs);
    try std.testing.expectEqual(@as(usize, 4), refs.len);
    try std.testing.expectEqual(@as(u64, 0x1000), refs[0].from);
    try std.testing.expectEqual(@as(u64, 0x1010), refs[0].to);
    try std.testing.expectEqual(Xref.Kind.call, refs[0].kind);
    try std.testing.expectEqual(@as(u64, 0x1015), refs[1].to);
    try std.testing.expectEqual(@as(u64, 0x100a), refs[2].from);
    try std.testing.expectEqual(@as(u64, 0x1010), refs[2].to);
    try std.testing.expectEqual(@as(u64, 0x101e), refs[3].to);
}

test "nibble wildcards match only the fixed nibble" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{ 0x3f, 0x40, 0x4a, 0x4f, 0x50 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);

    const hi = try parsePatternMasked(alloc, "4?");
    defer alloc.free(hi);
    const hi_hits = try sigscanFiltered(alloc, &bin, hi, null, .{});
    defer alloc.free(hi_hits);
    try std.testing.expectEqual(@as(usize, 3), hi_hits.len);
    try std.testing.expectEqual(@as(u64, 0x1001), hi_hits[0].addr);
    try std.testing.expectEqual(@as(u64, 0x1003), hi_hits[2].addr);

    const lo = try parsePatternMasked(alloc, "?f");
    defer alloc.free(lo);
    const lo_hits = try sigscanFiltered(alloc, &bin, lo, null, .{});
    defer alloc.free(lo_hits);
    try std.testing.expectEqual(@as(usize, 2), lo_hits.len);
    try std.testing.expectEqual(@as(u64, 0x1000), lo_hits[0].addr);
    try std.testing.expectEqual(@as(u64, 0x1003), lo_hits[1].addr);
}

test "sigscanFiltered restricts to a named section" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{
        0x41, 0x42, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x41, 0x42, 0x43, 0x90, 0x90, 0x90, 0x90, 0x90,
    };
    const maps = [_]model.Map{
        .{ .va = 0x1000, .mem_size = 8, .file_off = 0, .file_size = 8, .rights = 5 },
        .{ .va = 0x2000, .mem_size = 8, .file_off = 8, .file_size = 8, .rights = 3 },
    };
    const sections = [_]model.Section{
        .{ .name = ".text", .va = 0x1000, .vsize = 8, .file_offset = 0, .raw_size = 8, .rights = 5 },
        .{ .name = ".data", .va = 0x2000, .vsize = 8, .file_offset = 8, .raw_size = 8, .rights = 3 },
    };
    const bin = testBin(&bytes, &maps, &sections, .x86_64);
    const pat = try parsePatternMasked(alloc, "41 42 43");
    defer alloc.free(pat);

    const text_hits = try sigscanFiltered(alloc, &bin, pat, null, .{ .sections = &.{".TEXT"} });
    defer alloc.free(text_hits);
    try std.testing.expectEqual(@as(usize, 1), text_hits.len);
    try std.testing.expectEqual(@as(u64, 0x1000), text_hits[0].addr);

    const data_hits = try sigscanFiltered(alloc, &bin, pat, null, .{ .sections = &.{".data"} });
    defer alloc.free(data_hits);
    try std.testing.expectEqual(@as(usize, 1), data_hits.len);
    try std.testing.expectEqual(@as(u64, 0x2000), data_hits[0].addr);

    const exec_hits = try sigscanFiltered(alloc, &bin, pat, null, .{ .require_exec = true });
    defer alloc.free(exec_hits);
    try std.testing.expectEqual(@as(usize, 1), exec_hits.len);
    try std.testing.expectEqual(@as(u64, 0x1000), exec_hits[0].addr);
}

test "findFunctions discovers two x86_64 prologues" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{
        0x55, 0x48, 0x89, 0xe5, 0xc3, // 0x1000
        0x90, 0x90, //                  0x1005
        0x48, 0x83, 0xec, 0x20, 0xc3, // 0x1007
    };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const funcs = try findFunctions(alloc, &bin, 16);
    defer freeFuncs(alloc, funcs);
    try std.testing.expectEqual(@as(usize, 2), funcs.len);
    try std.testing.expectEqual(@as(u64, 0x1000), funcs[0].addr);
    try std.testing.expectEqual(@as(u64, 0x1007), funcs[1].addr);
    try std.testing.expectEqualStrings("sub_1000", funcs[0].name);
    try std.testing.expectEqualStrings("sub_1007", funcs[1].name);
    try std.testing.expectEqual(@as(u64, 0), funcs[0].size);
}

test "findFunctions corroborates leaf functions from call targets" {
    const alloc = std.testing.allocator;
    // 0x1000: call 0x1010; ret   (known caller, prologue-less leaf callee)
    // 0x1010: xor eax,eax; ret  (no prologue bytes at all)
    var bytes: [0x20]u8 = @splat(0x90);
    @memcpy(bytes[0x00..][0..6], &[_]u8{ 0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3 });
    @memcpy(bytes[0x10..][0..3], &[_]u8{ 0x31, 0xc0, 0xc3 });
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const known = [_]model.FuncSym{.{ .name = "caller", .addr = 0x1000, .size = 0x10 }};
    var bin = testBin(&bytes, &maps, &.{}, .x86_64);
    bin.functions = &known;
    const funcs = try findFunctions(alloc, &bin, 16);
    defer freeFuncs(alloc, funcs);
    try std.testing.expectEqual(@as(usize, 1), funcs.len);
    try std.testing.expectEqual(@as(u64, 0x1010), funcs[0].addr);
    try std.testing.expectEqualStrings("sub_1010", funcs[0].name);
}

test "xorStringScan finds xor and additive encrypted strings" {
    const alloc = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    const plain1 = "hello secret world";
    for (plain1, 0..) |c, i| bytes[16 + i] = c ^ 0x5a;
    const plain2 = "additive hidden text";
    for (plain2, 0..) |c, i| bytes[512 + 16 + i] = c +% 7;
    const maps = [_]model.Map{
        .{ .va = 0x4000, .mem_size = 512, .file_off = 0, .file_size = 512, .rights = 6 },
        .{ .va = 0x6000, .mem_size = 512, .file_off = 512, .file_size = 512, .rights = 6 },
    };
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const hits = try xorStringScan(alloc, &bin, 6, 64, null);
    defer {
        for (hits) |h| alloc.free(h.text);
        alloc.free(hits);
    }
    var found_xor = false;
    var found_sub = false;
    for (hits) |h| {
        if (h.cipher == .xor and h.key == 0x5a and std.mem.eql(u8, h.text, plain1)) found_xor = true;
        if (h.cipher == .sub and h.key == 7 and std.mem.eql(u8, h.text, plain2)) found_sub = true;
    }
    try std.testing.expect(found_xor);
    try std.testing.expect(found_sub);
}

test "findStrings: ELF header prefix yields no garbage hits" {
    const alloc = std.testing.allocator;
    try std.testing.expectEqual(@as(u8, 1), PRINTABLE_U8[0x45]);
    try std.testing.expectEqual(@as(u8, 0), PRINTABLE_U8[0x02]);
    try std.testing.expectEqual(@as(u8, 0), PRINTABLE_U8[0x00]);
    const bytes = [_]u8{ 0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00, 'a', 'i', 'r', 'e', '-', 's', 'y', 'n', 't', 'h', 'e', 't', 'i', 'c', '-', 'e', 'l', 'f', 0x00 };
    const maps = [_]model.Map{.{ .va = 0x400000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const hits = try findStrings(alloc, &bin, 5);
    defer {
        for (hits) |h| if (h.kind == .utf16le) alloc.free(h.text);
        alloc.free(hits);
    }
    try std.testing.expectEqual(@as(usize, 1), hits.len);
    try std.testing.expectEqualStrings("aire-synthetic-elf", hits[0].text);
}

test "utf16 tail of an ascii string is not a second hit" {
    const alloc = std.testing.allocator;
    const bytes = "hello\x00\x00";
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 4 }};
    const bin = testBin(bytes, &maps, &.{}, .x86_64);
    const hits = try findStrings(alloc, &bin, 1);
    defer {
        for (hits) |h| if (h.kind == .utf16le) alloc.free(h.text);
        alloc.free(hits);
    }
    try std.testing.expectEqual(@as(usize, 1), hits.len);
    try std.testing.expect(hits[0].kind == .ascii);
    try std.testing.expectEqualStrings("hello", hits[0].text);
}

test "sectionNameMatches accepts the bare Mach-O section name" {
    try std.testing.expect(sectionNameMatches("__TEXT/__text", "__text"));
    try std.testing.expect(sectionNameMatches("__TEXT/__text", "__TEXT/__text"));
    try std.testing.expect(sectionNameMatches(".text", ".TEXT"));
    try std.testing.expect(!sectionNameMatches("__TEXT/__text", "__stubs"));
    try std.testing.expect(!sectionNameMatches(".data", ".text"));
}

test "thumb xrefs decode 16-bit B/B.cond and 32-bit B.W/BL" {
    const alloc = std.testing.allocator;
    var bytes: [0x120]u8 = @splat(0);
    // 0x1000: b   +0x04  -> 0x1008      (16-bit, imm11 = 2)
    std.mem.writeInt(u16, bytes[0..2], 0xE002, .little);
    // 0x1004: beq +0x10  -> 0x1018      (16-bit, imm8 = 8)
    std.mem.writeInt(u16, bytes[4..6], 0xD008, .little);
    // 0x1008: bl  +0x100 -> 0x110c      (32-bit, imm11 = 0x80)
    std.mem.writeInt(u16, bytes[8..10], 0xF000, .little);
    std.mem.writeInt(u16, bytes[10..12], 0xF880, .little);
    // 0x100c: b.w +0x20  -> 0x1030      (32-bit T4, imm10 = 0, imm11 = 0x10)
    std.mem.writeInt(u16, bytes[12..14], 0xF000, .little);
    std.mem.writeInt(u16, bytes[14..16], 0xB810, .little);

    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .armthumb);

    const refs = try xrefsFrom(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(refs);
    try std.testing.expectEqual(@as(usize, 4), refs.len);
    try std.testing.expectEqual(@as(u64, 0x1008), refs[0].to);
    try std.testing.expectEqual(Xref.Kind.jmp, refs[0].kind);
    try std.testing.expectEqual(@as(u64, 0x1018), refs[1].to);
    try std.testing.expectEqual(@as(u64, 0x110c), refs[2].to);
    try std.testing.expectEqual(Xref.Kind.call, refs[2].kind);
    try std.testing.expectEqual(@as(u64, 0x1030), refs[3].to);

    // The reverse direction must find the call and nothing else.
    const to_call = try xrefsScan(alloc, &bin, 0x110c, 16);
    defer alloc.free(to_call.refs);
    try std.testing.expectEqual(@as(usize, 1), to_call.refs.len);
    try std.testing.expectEqual(@as(u64, 0x1008), to_call.refs[0].from);
    try std.testing.expectEqual(Xref.Kind.call, to_call.refs[0].kind);
}

test "directCallees with limit 0 returns empty" {
    const alloc = std.testing.allocator;
    const bytes = [_]u8{ 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const got = try directCallees(alloc, &bin, 0x1000, bytes.len, 0);
    defer alloc.free(got);
    try std.testing.expectEqual(@as(usize, 0), got.len);
}

test "xrefsFrom capstone: E8 byte inside an immediate is not a call" {
    const alloc = std.testing.allocator;
    // 0x1000 mov eax, 0x5e8   (b8 e8 05 00 00 00) -- byte scan would read
    // the e8 at 0x1001 as `call` and invent a ref to 0x100b.
    // 0x1006 ret
    const bytes = [_]u8{ 0xb8, 0xe8, 0x05, 0x00, 0x00, 0x00, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = 0x20, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const refs = try xrefsFrom(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(refs);
    try std.testing.expectEqual(@as(usize, 0), refs.len);
}

test "xrefsFrom capstone: lea rip-relative is a rip data ref" {
    const alloc = std.testing.allocator;
    // 0x1000 lea rsi, [rip + 8]  -> 0x100f ; 0x1007 ret
    const bytes = [_]u8{ 0x48, 0x8d, 0x35, 0x08, 0x00, 0x00, 0x00, 0xc3 };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = 0x20, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .x86_64);
    const refs = try xrefsFrom(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(refs);
    try std.testing.expectEqual(@as(usize, 1), refs.len);
    try std.testing.expectEqual(@as(u64, 0x1000), refs[0].from);
    try std.testing.expectEqual(@as(u64, 0x100f), refs[0].to);
    try std.testing.expectEqual(Xref.Kind.rip, refs[0].kind);
}

test "directCallees capstone: aarch64 bl counts, conditional branch does not" {
    const alloc = std.testing.allocator;
    const words = [_]u32{
        0x94000400, // 0x1000 bl 0x2000
        0x54000100, // 0x1004 b.eq +0x20 -> 0x1024 (conditional: not a callee)
        0xd65f03c0, // 0x1008 ret
        0xd503201f, // 0x100c nop (padding so map 2 is file-backed)
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    const maps = [_]model.Map{
        .{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 },
        .{ .va = 0x2000, .mem_size = 4, .file_off = bytes.len, .file_size = 4, .rights = 5 },
    };
    const bin = testBin(&bytes, &maps, &.{}, .aarch64);
    const got = try directCallees(alloc, &bin, 0x1000, bytes.len, 16);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u64, &.{0x2000}, got);
}

test "xrefsToMany and buildXrefIndex match repeated xrefsTo" {
    const alloc = std.testing.allocator;
    const words = [_]u32{
        0x94000400, // 0x1000 bl 0x2000
        0x140003ff, // 0x1004 b   0x2000
        0xb0000000, // 0x1008 adrp x0, 0x2000
        0x91000000, // 0x100c add x0, x0, #0
        0x94000200, // 0x1010 bl 0x1800 (inside first map? no: 0x1800 unmapped gap -> filtered)
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, k| std.mem.writeInt(u32, bytes[k * 4 ..][0..4], w, .little);
    const maps = [_]model.Map{
        .{ .va = 0x1000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 },
        .{ .va = 0x2000, .mem_size = 4, .file_off = bytes.len, .file_size = 4, .rights = 5 },
    };
    const bin = testBin(&bytes, &maps, &.{}, .aarch64);

    var many = try xrefsToMany(alloc, &bin, &.{ 0x2000, 0xdead }, 16);
    defer freeXrefGroups(alloc, &many);
    const got = many.get(0x2000) orelse return error.TestExpectedEqual;
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try std.testing.expectEqual(@as(u64, 0x1000), got[0].from);
    try std.testing.expect(many.get(0xdead) == null);

    var index = try buildXrefIndex(alloc, &bin);
    defer freeXrefGroups(alloc, &index.groups);
    try std.testing.expectEqual(@as(u64, 20), index.scanned_bytes); // map 2 sits past the backing buffer and is skipped
    const via_index = index.groups.get(0x2000) orelse return error.TestExpectedEqual;
    try std.testing.expectEqualSlices(Xref, got, via_index);
}

test "thumb inline data that looks like a branch is not decoded as one" {
    const alloc = std.testing.allocator;
    // 0xDE00 is UDF (cond 0xE), 0xDF00 is SVC (cond 0xF); neither is a branch.
    var bytes: [8]u8 = @splat(0);
    std.mem.writeInt(u16, bytes[0..2], 0xDE00, .little);
    std.mem.writeInt(u16, bytes[2..4], 0xDF00, .little);
    const maps = [_]model.Map{.{ .va = 0x2000, .mem_size = bytes.len, .file_off = 0, .file_size = bytes.len, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &.{}, .armthumb);
    const refs = try xrefsFrom(alloc, &bin, 0x2000, bytes.len, 16);
    defer alloc.free(refs);
    try std.testing.expectEqual(@as(usize, 0), refs.len);
}

test "findBytesRaw finds overlapping hits anywhere in the raw file" {
    const alloc = std.testing.allocator;
    // bytes in a header-like prefix (not in any map) must still be found.
    const bytes = [_]u8{ 0xAA, 0xBB, 0xAA, 0xBB, 0xAA, 0x00, 0xDE, 0xAD };
    const maps = [_]model.Map{.{ .va = 0x1000, .mem_size = 4, .file_off = 4, .file_size = 4, .rights = 5 }};
    const secs = [_]model.Section{.{ .name = ".text", .va = 0x1000, .vsize = 4, .file_offset = 4, .raw_size = 4, .rights = 5 }};
    const bin = testBin(&bytes, &maps, &secs, .x86_64);
    const pat = try parsePatternOrHex(alloc, "AA BB");
    defer alloc.free(pat);
    const res = try findBytesRaw(alloc, &bin, pat, 100);
    defer alloc.free(res.items);
    try std.testing.expectEqual(@as(usize, 2), res.items.len);
    try std.testing.expectEqual(@as(u64, 0), res.items[0].offset);
    try std.testing.expectEqual(@as(u64, 2), res.items[1].offset);
    try std.testing.expect(res.items[0].addr == null); // unmapped prefix
    try std.testing.expect(res.items[1].addr == null);
    const pat2 = try parsePatternOrHex(alloc, "AA 00");
    defer alloc.free(pat2);
    const res2 = try findBytesRaw(alloc, &bin, pat2, 100);
    defer alloc.free(res2.items);
    try std.testing.expectEqual(@as(usize, 1), res2.items.len);
    try std.testing.expectEqual(@as(u64, 0x1000), res2.items[0].addr orelse 0);
    try std.testing.expectEqualStrings(".text", res2.items[0].section orelse "");
}

test "findBytesRawPar matches single-threaded across chunk seams" {
    const alloc = std.testing.allocator;
    const total: usize = 5 << 20; // >4MiB par threshold, divisible by 4 chunks
    const data = try alloc.alloc(u8, total);
    defer alloc.free(data);
    @memset(data, 0);
    const plen: usize = 4;
    const seam = total / 4;
    // seam-1 and seam cannot both hold a plen-byte hit (they overlap), so
    // the three internal seams get one placement each: straddle, exact
    // chunk start, straddle.
    const want = [_]u64{
        0, // first byte of the file
        seam - 1, // hit straddles seam 1, belongs to chunk 0 by its start
        2 * seam, // first start of chunk 2
        3 * seam - 2, // hit straddles seam 3, belongs to chunk 2 by its start
        total - plen, // last possible start in the file
    };
    const needle = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    for (want) |off| @memcpy(data[@intCast(off)..][0..plen], &needle);

    const maps = [_]model.Map{.{ .va = 0x100000, .mem_size = total, .file_off = 0, .file_size = total, .rights = 5 }};
    const secs = [_]model.Section{.{ .name = ".text", .va = 0x100000, .vsize = total, .file_offset = 0, .raw_size = total, .rights = 5 }};
    const bin = testBin(data, &maps, &secs, .x86_64);
    const pat = try parsePatternOrHex(alloc, "DE AD BE EF");
    defer alloc.free(pat);

    const par = try findBytesRawPar(alloc, &bin, pat, 100, 4);
    defer alloc.free(par.items);
    try std.testing.expect(!par.truncated);
    try std.testing.expectEqual(want.len, par.items.len);
    for (want, par.items) |wo, hit| try std.testing.expectEqual(wo, hit.offset);

    // Equivalence with the single-threaded path and with the public
    // dispatcher (which picks the parallel path itself at this size):
    // identical offset streams, identical truncation at a small cap.
    const single = try findBytesRawSingle(alloc, &bin, pat, 100);
    defer alloc.free(single.items);
    try std.testing.expectEqual(single.items.len, par.items.len);
    for (single.items, par.items) |s, p| try std.testing.expectEqual(s.offset, p.offset);

    const via_pub = try findBytesRaw(alloc, &bin, pat, 100);
    defer alloc.free(via_pub.items);
    try std.testing.expectEqual(par.items.len, via_pub.items.len);
    for (par.items, via_pub.items) |p, v| try std.testing.expectEqual(p.offset, v.offset);

    const par_capped = try findBytesRawPar(alloc, &bin, pat, 2, 4);
    defer alloc.free(par_capped.items);
    try std.testing.expect(par_capped.truncated);
    try std.testing.expectEqual(@as(usize, 2), par_capped.items.len);
    try std.testing.expectEqual(want[0], par_capped.items[0].offset);
    try std.testing.expectEqual(want[1], par_capped.items[1].offset);

    const single_capped = try findBytesRawSingle(alloc, &bin, pat, 2);
    defer alloc.free(single_capped.items);
    try std.testing.expectEqual(par_capped.truncated, single_capped.truncated);
    for (par_capped.items, single_capped.items) |p, s| try std.testing.expectEqual(s.offset, p.offset);
}

test "parsePatternOrHex accepts continuous hex" {
    const alloc = std.testing.allocator;
    const pat = try parsePatternOrHex(alloc, "488b0f");
    defer alloc.free(pat);
    try std.testing.expectEqual(@as(usize, 3), pat.len);
    try std.testing.expectEqual(@as(u8, 0x48), pat[0].value);
    try std.testing.expectEqual(@as(u8, 0x0f), pat[2].value);
}

test "maskedFromText insensitive folds ASCII case only" {
    const alloc = std.testing.allocator;
    const pat = try maskedFromText(alloc, "Ab1", true);
    defer alloc.free(pat);
    try std.testing.expect((@as(u8, 'a') & pat[0].mask) == pat[0].value);
    try std.testing.expect((@as(u8, 'A') & pat[0].mask) == pat[0].value);
    try std.testing.expect((@as(u8, 'b') & pat[1].mask) == pat[1].value);
    try std.testing.expectEqual(@as(u8, 0xff), pat[2].mask);
}
