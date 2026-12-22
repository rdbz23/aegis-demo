const std = @import("std");
const Io = std.Io;
const File = std.Io.File;
const Allocator = std.mem.Allocator;

const MAX_URLS: usize = 256;
const MAX_SCRIPT_SRCS: usize = 128;
const MAX_FORM_ACTIONS: usize = 64;
const MAX_IPV4S: usize = 64;
const MAX_FRAME_LEN: u32 = 256 * 1024 * 1024;

const Sinks = struct {
    evalCount: u64 = 0,
    newFunctionCount: u64 = 0,
    atobCount: u64 = 0,
    fromCharCodeCount: u64 = 0,
    documentWriteCount: u64 = 0,
    webdriverProbeCount: u64 = 0,
};

fn DedupList(comptime max_items: usize) type {
    return struct {
        const Self = @This();
        map: std.StringHashMapUnmanaged(void) = .empty,
        items: std.ArrayList([]const u8) = .empty,

        inline fn isFull(self: *const Self) bool {
            return self.items.items.len >= max_items;
        }

        fn add(self: *Self, alloc: Allocator, value: []const u8) !void {
            if (value.len == 0 or self.isFull()) return;
            const gop = try self.map.getOrPut(alloc, value);
            if (!gop.found_existing) {
                try self.items.append(alloc, value);
            }
        }
    };
}

const ScanResult = struct {
    bytes: usize = 0,
    tagCount: u64 = 0,
    scriptCount: u64 = 0,
    formCount: u64 = 0,
    iframeCount: u64 = 0,
    hiddenIframeCount: u64 = 0,
    passwordInputCount: u64 = 0,
    hiddenInputCount: u64 = 0,
    metaRefreshCount: u64 = 0,
    sinks: Sinks = .{},
    urls: DedupList(MAX_URLS) = .{},
    scriptSrcs: DedupList(MAX_SCRIPT_SRCS) = .{},
    formActions: DedupList(MAX_FORM_ACTIONS) = .{},
    ipv4s: DedupList(MAX_IPV4S) = .{},
    matchedRulesMask: u16 = 0,
    scanUs: u64 = 0,
};

const Rule = struct {
    id: []const u8,
    all_of: []const []const u8,
    any_of: []const []const u8 = &.{},
};

// Keep in sync with rules/default-rules.json (all patterns lowercase ASCII).
const default_rules = [_]Rule{
    .{
        .id = "phish-credential-harvest",
        .all_of = &.{ "<input", "password" },
        .any_of = &.{ "verify your account", "confirm password", "suspended" },
    },
    .{
        .id = "skimmer-card-exfil",
        .all_of = &.{"cvv"},
        .any_of = &.{ "fetch", "sendbeacon", "xmlhttprequest" },
    },
    .{
        .id = "crypto-drainer-eth",
        .all_of = &.{"approve"},
        .any_of = &.{ "eth_sendtransaction", "eth_sign", "walletconnect", "seaport" },
    },
    .{
        .id = "obfuscation-eval-atob",
        .all_of = &.{ "eval(", "atob(" },
    },
    .{
        .id = "evasion-devtools-trap",
        .all_of = &.{"debugger"},
        .any_of = &.{ "outerwidth", "todataurl", "webdriver" },
    },
    .{
        .id = "hidden-exfil-iframe",
        .all_of = &.{"<iframe"},
        .any_of = &.{ "display:none", "visibility:hidden", "opacity:0" },
    },
    .{
        .id = "brand-login-lure",
        .all_of = &.{"password"},
        .any_of = &.{ "microsoft", "paypal", "apple id", "office 365" },
    },
    .{
        .id = "telegram-bot-exfil",
        .all_of = &.{"api.telegram.org/bot"},
    },
};

const Dispatch = enum(u8) {
    none = 0,
    lt = 1,
    h = 2,
    e = 3,
    n = 4,
    a = 5,
    f = 6,
    d = 7,
    digit = 8,
};

const dispatch_table: [256]Dispatch = blk: {
    var t: [256]Dispatch = @splat(.none);
    t['<'] = .lt;
    t['h'] = .h;
    t['H'] = .h;
    t['e'] = .e;
    t['n'] = .n;
    t['a'] = .a;
    t['f'] = .f;
    t['d'] = .d;
    for ('0'..'9' + 1) |c| {
        t[c] = .digit;
    }
    break :blk t;
};

const url_stop_table: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    for (0..0x21) |c| t[c] = true; // control chars + space
    t['"'] = true;
    t['\''] = true;
    t['<'] = true;
    t['>'] = true;
    t['`'] = true;
    t[')'] = true;
    t[']'] = true;
    t['}'] = true;
    t[';'] = true;
    t[','] = true;
    t[0x7f] = true;
    break :blk t;
};

inline fn isAsciiAlpha(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z');
}

inline fn isAsciiDigit(c: u8) bool {
    return c >= '0' and c <= '9';
}

inline fn isAsciiSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == '\x0c';
}

inline fn isJsIdentChar(c: u8) bool {
    return isAsciiAlpha(c) or isAsciiDigit(c) or c == '_' or c == '$';
}

inline fn isIpBoundaryChar(c: u8) bool {
    return !isAsciiDigit(c) and !isAsciiAlpha(c) and c != '_' and c != '.';
}

inline fn isTagNameChar(c: u8) bool {
    return isAsciiAlpha(c) or isAsciiDigit(c) or c == '-' or c == ':' or c == '_';
}

inline fn toLower(c: u8) u8 {
    return if (c >= 'A' and c <= 'Z') c + 32 else c;
}

inline fn eqlIgnoreCase(a: []const u8, comptime lower_b: []const u8) bool {
    if (a.len != lower_b.len) return false;
    inline for (0..lower_b.len) |k| {
        if (toLower(a[k]) != lower_b[k]) return false;
    }
    return true;
}

inline fn startsWithIgnoreCase(hay: []const u8, comptime lower_prefix: []const u8) bool {
    if (hay.len < lower_prefix.len) return false;
    return eqlIgnoreCase(hay[0..lower_prefix.len], lower_prefix);
}

fn containsIgnoreCase(hay: []const u8, comptime needle_lower: []const u8) bool {
    if (needle_lower.len == 0) return true;
    if (hay.len < needle_lower.len) return false;
    const limit = hay.len - needle_lower.len;
    const c0 = needle_lower[0];
    const is_alpha = comptime (c0 >= 'a' and c0 <= 'z');
    var pos: usize = 0;
    while (pos <= limit) {
        const found = if (is_alpha)
            std.mem.indexOfAnyPos(u8, hay[0 .. limit + 1], pos, &.{ c0, c0 - 32 })
        else
            std.mem.indexOfScalarPos(u8, hay[0 .. limit + 1], pos, c0);
        const idx = found orelse return false;
        if (eqlIgnoreCase(hay[idx .. idx + needle_lower.len], needle_lower)) return true;
        pos = idx + 1;
    }
    return false;
}

fn matchRules(input: []const u8) u16 {
    var mask: u16 = 0;
    inline for (default_rules, 0..) |rule, r_idx| {
        var matched = true;
        inline for (rule.all_of) |pat| {
            if (!containsIgnoreCase(input, pat)) {
                matched = false;
                break;
            }
        }
        if (matched and rule.any_of.len > 0) {
            var any_hit = false;
            inline for (rule.any_of) |pat| {
                if (containsIgnoreCase(input, pat)) {
                    any_hit = true;
                    break;
                }
            }
            matched = any_hit;
        }
        if (matched) {
            mask |= (@as(u16, 1) << @intCast(r_idx));
        }
    }
    return mask;
}

inline fn skipSpaces(input: []const u8, start: usize) usize {
    var i = start;
    while (i < input.len and isAsciiSpace(input[i])) : (i += 1) {}
    return i;
}

/// Finds the closing '>' of an HTML opening tag starting after the tag name,
/// respecting single- and double-quoted attribute values.
fn findTagEnd(input: []const u8, start: usize) usize {
    var i = start;
    var quote: u8 = 0;
    while (i < input.len) : (i += 1) {
        const c = input[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
        } else {
            if (c == '"' or c == '\'') {
                quote = c;
            } else if (c == '>') {
                return i;
            }
        }
    }
    return input.len;
}

/// Extracts an attribute's raw value (without surrounding quotes) from a tag's
/// attribute slice (between tag name end and '>'). Case-insensitive name match.
fn getAttr(attrs: []const u8, comptime target_lower: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < attrs.len) {
        // Skip whitespace and stray '/'
        while (i < attrs.len and (isAsciiSpace(attrs[i]) or attrs[i] == '/')) : (i += 1) {}
        if (i >= attrs.len) break;

        const name_start = i;
        while (i < attrs.len and !isAsciiSpace(attrs[i]) and attrs[i] != '=' and attrs[i] != '/' and attrs[i] != '>') : (i += 1) {}
        const name = attrs[name_start..i];
        const matched = eqlIgnoreCase(name, target_lower);

        i = skipSpaces(attrs, i);
        if (i < attrs.len and attrs[i] == '=') {
            i += 1;
            i = skipSpaces(attrs, i);
            if (i >= attrs.len) {
                return if (matched) "" else null;
            }
            const c = attrs[i];
            if (c == '"' or c == '\'') {
                const q = c;
                i += 1;
                const val_start = i;
                while (i < attrs.len and attrs[i] != q) : (i += 1) {}
                const val = attrs[val_start..i];
                if (i < attrs.len) i += 1;
                if (matched) return val;
            } else {
                const val_start = i;
                while (i < attrs.len and !isAsciiSpace(attrs[i]) and attrs[i] != '>') : (i += 1) {}
                const val = attrs[val_start..i];
                if (matched) return val;
            }
        } else {
            if (matched) return "";
        }
    }
    return null;
}

/// Checks if `attrs` contains a CSS declaration `prop: val` (case-insensitive,
/// allowing optional whitespace around ':').
fn containsCssDecl(attrs: []const u8, comptime prop_lower: []const u8, comptime val_lower: []const u8) bool {
    if (attrs.len < prop_lower.len + 1 + val_lower.len) return false;
    var i: usize = 0;
    const limit = attrs.len - (prop_lower.len + 1);
    while (i <= limit) : (i += 1) {
        if (toLower(attrs[i]) != prop_lower[0]) continue;
        if (i > 0 and isTagNameChar(attrs[i - 1])) continue;
        if (!startsWithIgnoreCase(attrs[i..], prop_lower)) continue;
        var j = skipSpaces(attrs, i + prop_lower.len);
        if (j >= attrs.len or attrs[j] != ':') continue;
        j = skipSpaces(attrs, j + 1);
        if (!startsWithIgnoreCase(attrs[j..], val_lower)) continue;
        const after = j + val_lower.len;
        if (after >= attrs.len) return true;
        const ac = attrs[after];
        if (comptime std.mem.eql(u8, val_lower, "0")) {
            if (!isAsciiDigit(ac) and ac != '.') return true;
        } else {
            if (!isAsciiAlpha(ac) and !isAsciiDigit(ac) and ac != '.') return true;
        }
    }
    return false;
}

fn isHiddenIframe(attrs: []const u8) bool {
    if (containsCssDecl(attrs, "display", "none")) return true;
    if (containsCssDecl(attrs, "visibility", "hidden")) return true;
    if (containsCssDecl(attrs, "opacity", "0")) return true;
    if (containsCssDecl(attrs, "width", "0")) return true;
    if (containsCssDecl(attrs, "height", "0")) return true;
    if (getAttr(attrs, "width")) |w| {
        const tw = std.mem.trim(u8, w, " \t\r\n");
        if (std.mem.eql(u8, tw, "0")) return true;
    }
    if (getAttr(attrs, "height")) |h| {
        const th = std.mem.trim(u8, h, " \t\r\n");
        if (std.mem.eql(u8, th, "0")) return true;
    }
    if (getAttr(attrs, "hidden") != null) return true;
    return false;
}

/// Checks `ident` followed by optional whitespace and '(', with JS word boundary before `i`.
inline fn matchCallSink(input: []const u8, i: usize, comptime ident: []const u8) bool {
    if (i > 0 and isJsIdentChar(input[i - 1])) return false;
    if (i + ident.len >= input.len) return false;
    if (!std.mem.eql(u8, input[i .. i + ident.len], ident)) return false;
    const j = skipSpaces(input, i + ident.len);
    return j < input.len and input[j] == '(';
}

fn parseIpv4(input: []const u8, start: usize) ?usize {
    if (start > 0 and !isIpBoundaryChar(input[start - 1])) return null;
    var i = start;
    var octets: usize = 0;
    while (octets < 4) : (octets += 1) {
        if (i >= input.len or !isAsciiDigit(input[i])) return null;
        var val: u32 = 0;
        var digits: usize = 0;
        while (i < input.len and isAsciiDigit(input[i])) : (i += 1) {
            digits += 1;
            if (digits > 3) return null;
            val = val * 10 + (input[i] - '0');
        }
        if (val > 255) return null;
        if (octets < 3) {
            if (i >= input.len or input[i] != '.') return null;
            i += 1;
        }
    }
    if (i < input.len and !isIpBoundaryChar(input[i])) return null;
    return i;
}

fn scan(alloc: Allocator, input: []const u8) !ScanResult {
    var res: ScanResult = .{ .bytes = input.len };
    const n = input.len;
    var i: usize = 0;

    while (i < n) : (i += 1) {
        switch (dispatch_table[input[i]]) {
            .none => {},
            .lt => {
                if (i + 1 >= n or !isAsciiAlpha(input[i + 1])) continue;
                res.tagCount += 1;
                const name_start = i + 1;
                var name_end = name_start + 1;
                while (name_end < n and isTagNameChar(input[name_end])) : (name_end += 1) {}
                const name = input[name_start..name_end];

                // Ensure valid tag name terminator
                if (name_end < n and !isAsciiSpace(input[name_end]) and input[name_end] != '>' and input[name_end] != '/') {
                    i = name_end - 1;
                    continue;
                }

                switch (name.len) {
                    4 => {
                        if (eqlIgnoreCase(name, "form")) {
                            res.formCount += 1;
                            if (!res.formActions.isFull() and name_end < n and input[name_end] != '>') {
                                const tag_end = findTagEnd(input, name_end);
                                if (getAttr(input[name_end..tag_end], "action")) |act| {
                                    try res.formActions.add(alloc, act);
                                }
                            }
                        } else if (eqlIgnoreCase(name, "meta")) {
                            if (name_end < n and input[name_end] != '>') {
                                const tag_end = findTagEnd(input, name_end);
                                if (getAttr(input[name_end..tag_end], "http-equiv")) |eq| {
                                    const teq = std.mem.trim(u8, eq, " \t\r\n");
                                    if (eqlIgnoreCase(teq, "refresh")) {
                                        res.metaRefreshCount += 1;
                                    }
                                }
                            }
                        }
                    },
                    5 => {
                        if (eqlIgnoreCase(name, "input")) {
                            if (name_end < n and input[name_end] != '>') {
                                const tag_end = findTagEnd(input, name_end);
                                if (getAttr(input[name_end..tag_end], "type")) |ty| {
                                    const tty = std.mem.trim(u8, ty, " \t\r\n");
                                    if (eqlIgnoreCase(tty, "password")) {
                                        res.passwordInputCount += 1;
                                    } else if (eqlIgnoreCase(tty, "hidden")) {
                                        res.hiddenInputCount += 1;
                                    }
                                }
                            }
                        }
                    },
                    6 => {
                        if (eqlIgnoreCase(name, "script")) {
                            res.scriptCount += 1;
                            if (!res.scriptSrcs.isFull() and name_end < n and input[name_end] != '>') {
                                const tag_end = findTagEnd(input, name_end);
                                if (getAttr(input[name_end..tag_end], "src")) |src| {
                                    try res.scriptSrcs.add(alloc, src);
                                }
                            }
                        } else if (eqlIgnoreCase(name, "iframe")) {
                            res.iframeCount += 1;
                            if (name_end < n and input[name_end] != '>') {
                                const tag_end = findTagEnd(input, name_end);
                                if (isHiddenIframe(input[name_end..tag_end])) {
                                    res.hiddenIframeCount += 1;
                                }
                            }
                        }
                    },
                    else => {},
                }
                i = name_end - 1;
            },
            .h => {
                if (res.urls.isFull()) continue;
                if (i + 7 >= n) continue;
                // Quick second-char check
                if (toLower(input[i + 1]) != 't') continue;
                var prefix_len: usize = 0;
                if (startsWithIgnoreCase(input[i..], "http://")) {
                    prefix_len = 7;
                } else if (startsWithIgnoreCase(input[i..], "https://")) {
                    prefix_len = 8;
                } else continue;

                if (i > 0 and (isAsciiAlpha(input[i - 1]) or isAsciiDigit(input[i - 1]) or input[i - 1] == '_' or input[i - 1] == ':')) {
                    continue;
                }

                var end = i + prefix_len;
                while (end < n and !url_stop_table[input[end]]) : (end += 1) {}
                if (end > i + prefix_len) {
                    try res.urls.add(alloc, input[i..end]);
                }
                // Advance past the scheme prefix; stay at end - 1? No, URLs can contain IPv4s (e.g. http://1.2.3.4/x)!
                // Advance past "http://" so we still catch IPv4s embedded in URLs.
                i += prefix_len - 1;
            },
            .e => {
                if (matchCallSink(input, i, "eval")) {
                    res.sinks.evalCount += 1;
                    i += 3;
                }
            },
            .n => {
                if (i > 0 and isJsIdentChar(input[i - 1])) continue;
                if (i + 12 < n and input[i + 1] == 'e' and input[i + 2] == 'w' and isAsciiSpace(input[i + 3])) {
                    const j = skipSpaces(input, i + 4);
                    if (j + 8 < n and std.mem.eql(u8, input[j .. j + 8], "Function")) {
                        const k = skipSpaces(input, j + 8);
                        if (k < n and input[k] == '(') {
                            res.sinks.newFunctionCount += 1;
                            i = k;
                        }
                    }
                } else if (i + 19 <= n and input[i + 1] == 'a' and std.mem.eql(u8, input[i .. i + 19], "navigator.webdriver")) {
                    if (i + 19 == n or !isJsIdentChar(input[i + 19])) {
                        res.sinks.webdriverProbeCount += 1;
                        i += 18;
                    }
                }
            },
            .a => {
                if (matchCallSink(input, i, "atob")) {
                    res.sinks.atobCount += 1;
                    i += 3;
                }
            },
            .f => {
                if (matchCallSink(input, i, "fromCharCode")) {
                    res.sinks.fromCharCodeCount += 1;
                    i += 11;
                }
            },
            .d => {
                if (matchCallSink(input, i, "document.write")) {
                    res.sinks.documentWriteCount += 1;
                    i += 13;
                }
            },
            .digit => {
                if (res.ipv4s.isFull()) continue;
                if (parseIpv4(input, i)) |end| {
                    try res.ipv4s.add(alloc, input[i..end]);
                    i = end - 1;
                }
            },
        }
    }

    res.matchedRulesMask = matchRules(input);
    return res;
}

const hex_digits = "0123456789abcdef";

fn appendJsonString(out: *std.ArrayList(u8), alloc: Allocator, s: []const u8) !void {
    try out.append(alloc, '"');
    var chunk_start: usize = 0;
    for (s, 0..) |c, idx| {
        const needs_escape = c == '"' or c == '\\' or c < 0x20;
        if (!needs_escape) continue;
        if (idx > chunk_start) {
            try out.appendSlice(alloc, s[chunk_start..idx]);
        }
        switch (c) {
            '"' => try out.appendSlice(alloc, "\\\""),
            '\\' => try out.appendSlice(alloc, "\\\\"),
            '\x08' => try out.appendSlice(alloc, "\\b"),
            '\x0c' => try out.appendSlice(alloc, "\\f"),
            '\n' => try out.appendSlice(alloc, "\\n"),
            '\r' => try out.appendSlice(alloc, "\\r"),
            '\t' => try out.appendSlice(alloc, "\\t"),
            else => {
                const esc = [6]u8{ '\\', 'u', '0', '0', hex_digits[c >> 4], hex_digits[c & 0x0f] };
                try out.appendSlice(alloc, &esc);
            },
        }
        chunk_start = idx + 1;
    }
    if (chunk_start < s.len) {
        try out.appendSlice(alloc, s[chunk_start..]);
    }
    try out.append(alloc, '"');
}

fn appendJsonStringArray(out: *std.ArrayList(u8), alloc: Allocator, items: []const []const u8) !void {
    try out.append(alloc, '[');
    for (items, 0..) |item, idx| {
        if (idx > 0) try out.append(alloc, ',');
        try appendJsonString(out, alloc, item);
    }
    try out.append(alloc, ']');
}

fn appendUint(out: *std.ArrayList(u8), alloc: Allocator, val: u64) !void {
    var buf: [24]u8 = undefined;
    var v = val;
    var pos: usize = buf.len;
    if (v == 0) {
        try out.append(alloc, '0');
        return;
    }
    while (v > 0) {
        pos -= 1;
        buf[pos] = @intCast('0' + (v % 10));
        v /= 10;
    }
    try out.appendSlice(alloc, buf[pos..]);
}

fn serializeResult(out: *std.ArrayList(u8), alloc: Allocator, res: *const ScanResult) !void {
    out.clearRetainingCapacity();
    try out.appendSlice(alloc, "{\"bytes\":");
    try appendUint(out, alloc, res.bytes);
    try out.appendSlice(alloc, ",\"tagCount\":");
    try appendUint(out, alloc, res.tagCount);
    try out.appendSlice(alloc, ",\"scriptCount\":");
    try appendUint(out, alloc, res.scriptCount);
    try out.appendSlice(alloc, ",\"formCount\":");
    try appendUint(out, alloc, res.formCount);
    try out.appendSlice(alloc, ",\"iframeCount\":");
    try appendUint(out, alloc, res.iframeCount);
    try out.appendSlice(alloc, ",\"hiddenIframeCount\":");
    try appendUint(out, alloc, res.hiddenIframeCount);
    try out.appendSlice(alloc, ",\"passwordInputCount\":");
    try appendUint(out, alloc, res.passwordInputCount);
    try out.appendSlice(alloc, ",\"hiddenInputCount\":");
    try appendUint(out, alloc, res.hiddenInputCount);
    try out.appendSlice(alloc, ",\"metaRefreshCount\":");
    try appendUint(out, alloc, res.metaRefreshCount);
    try out.appendSlice(alloc, ",\"sinks\":{\"evalCount\":");
    try appendUint(out, alloc, res.sinks.evalCount);
    try out.appendSlice(alloc, ",\"newFunctionCount\":");
    try appendUint(out, alloc, res.sinks.newFunctionCount);
    try out.appendSlice(alloc, ",\"atobCount\":");
    try appendUint(out, alloc, res.sinks.atobCount);
    try out.appendSlice(alloc, ",\"fromCharCodeCount\":");
    try appendUint(out, alloc, res.sinks.fromCharCodeCount);
    try out.appendSlice(alloc, ",\"documentWriteCount\":");
    try appendUint(out, alloc, res.sinks.documentWriteCount);
    try out.appendSlice(alloc, ",\"webdriverProbeCount\":");
    try appendUint(out, alloc, res.sinks.webdriverProbeCount);
    try out.appendSlice(alloc, "},\"urls\":");
    try appendJsonStringArray(out, alloc, res.urls.items.items);
    try out.appendSlice(alloc, ",\"scriptSrcs\":");
    try appendJsonStringArray(out, alloc, res.scriptSrcs.items.items);
    try out.appendSlice(alloc, ",\"formActions\":");
    try appendJsonStringArray(out, alloc, res.formActions.items.items);
    try out.appendSlice(alloc, ",\"ipv4s\":");
    try appendJsonStringArray(out, alloc, res.ipv4s.items.items);
    try out.appendSlice(alloc, ",\"matchedRules\":[");
    var first_rule = true;
    inline for (default_rules, 0..) |rule, r_idx| {
        if ((res.matchedRulesMask & (@as(u16, 1) << @intCast(r_idx))) != 0) {
            if (!first_rule) try out.append(alloc, ',');
            first_rule = false;
            try appendJsonString(out, alloc, rule.id);
        }
    }
    try out.appendSlice(alloc, "],\"scanUs\":");
    try appendUint(out, alloc, res.scanUs);
    try out.appendSlice(alloc, "}\n");
}

const ReadExactResult = enum { ok, eof_clean, eof_truncated };

fn readExact(stdin: File, io: Io, dest: []u8) !ReadExactResult {
    var filled: usize = 0;
    while (filled < dest.len) {
        const n = stdin.readStreaming(io, &.{dest[filled..]}) catch |err| switch (err) {
            error.EndOfStream => return if (filled == 0) .eof_clean else .eof_truncated,
            else => return err,
        };
        filled += n;
    }
    return .ok;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var daemon_mode = false;
    {
        var it = try init.minimal.args.iterateAllocator(gpa);
        defer it.deinit();
        _ = it.skip(); // program name
        while (it.next()) |arg| {
            if (std.mem.eql(u8, arg, "--daemon")) {
                daemon_mode = true;
            }
        }
    }

    const stdin = File.stdin();
    const stdout = File.stdout();

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(gpa);

    var out_buf: std.ArrayList(u8) = .empty;
    defer out_buf.deinit(gpa);
    try out_buf.ensureTotalCapacity(gpa, 4096);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();

    if (daemon_mode) {
        while (true) {
            var hdr: [4]u8 = undefined;
            switch (try readExact(stdin, io, &hdr)) {
                .eof_clean => return,
                .eof_truncated => return error.UnexpectedEndOfStream,
                .ok => {},
            }
            const frame_len = std.mem.readInt(u32, &hdr, .little);
            if (frame_len > MAX_FRAME_LEN) return error.FrameTooLarge;

            try payload.resize(gpa, frame_len);
            if (frame_len > 0) {
                switch (try readExact(stdin, io, payload.items)) {
                    .ok => {},
                    .eof_clean, .eof_truncated => return error.UnexpectedEndOfStream,
                }
            }

            const t0 = Io.Timestamp.now(io, .awake);
            var res = try scan(arena.allocator(), payload.items);
            const t1 = Io.Timestamp.now(io, .awake);
            const dt = t1.nanoseconds - t0.nanoseconds;
            res.scanUs = if (dt > 0) @intCast(@divTrunc(dt, std.time.ns_per_us)) else 0;

            try serializeResult(&out_buf, gpa, &res);
            try stdout.writeStreamingAll(io, out_buf.items);
            _ = arena.reset(.retain_capacity);
        }
    } else {
        var chunk: [65536]u8 = undefined;
        while (true) {
            const n = stdin.readStreaming(io, &.{&chunk}) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            if (n > 0) {
                try payload.appendSlice(gpa, chunk[0..n]);
            }
        }

        const t0 = Io.Timestamp.now(io, .awake);
        var res = try scan(arena.allocator(), payload.items);
        const t1 = Io.Timestamp.now(io, .awake);
        const dt = t1.nanoseconds - t0.nanoseconds;
        res.scanUs = if (dt > 0) @intCast(@divTrunc(dt, std.time.ns_per_us)) else 0;

        try serializeResult(&out_buf, gpa, &res);
        try stdout.writeStreamingAll(io, out_buf.items);
    }
}
