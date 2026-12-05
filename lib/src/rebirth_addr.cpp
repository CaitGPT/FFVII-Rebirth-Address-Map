// rebirth_addr.cpp - see rebirth_addr.h. MIT licence.
#include "rebirth_addr.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstring>

namespace rebirth_addr {
namespace {

enum class Kind : uint8_t { Function, Code, Global, Table };

struct BuildId {
    const char* name;
    uint32_t stamp, size_of_image, text_vsize;
};
struct PerBuild {
    uint32_t rva;
    const char* check;      // Function/Code
    uint32_t via_rva;       // Global: the instruction that reads it
    uint32_t via_len;
    uint32_t via_disp_at;
    const char* via_check;
    uint32_t points_to;     // Table: target RVA of the first pointer
};
struct Entry {
    const char* name;
    Kind kind;
    const char* portable;   // Function: a pattern unique in .text of every mapped copy
    PerBuild b[2];
};
struct Run {
    uint32_t first, end;
    int32_t delta;
};
struct Range {
    uint32_t first, end;
};

#include "rebirth_addr_map.inc"

constexpr size_t kMaxPattern = 256;

struct Pattern {
    uint8_t byte[kMaxPattern];
    bool any[kMaxPattern];
    size_t len = 0;
    bool ok = false;
};

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Pattern parse(const char* text) {
    Pattern p;
    if (!text) return p;
    const char* s = text;
    while (*s) {
        if (*s == ' ') { ++s; continue; }
        if (p.len == kMaxPattern) return p;
        if (*s == '?') {
            p.any[p.len] = true;
            p.byte[p.len++] = 0;
            ++s;
            if (*s == '?') ++s;
        } else {
            int hi = hexval(s[0]);
            int lo = hi < 0 ? -1 : hexval(s[1]);
            if (lo < 0) return p;
            p.any[p.len] = false;
            p.byte[p.len++] = static_cast<uint8_t>(hi * 16 + lo);
            s += 2;
        }
        if (*s && *s != ' ') return p;
    }
    p.ok = p.len > 0;
    return p;
}

struct Module {
    uintptr_t base = 0;
    uint32_t size_of_image = 0;
    uint32_t stamp = 0;
    uint32_t text_rva = 0, text_size = 0;
    Build build = Build::Unknown;
    bool ready = false;
};

Module g_mod;

void load(uintptr_t base) {
    Module m;
    m.base = base;
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (base && dos->e_magic == IMAGE_DOS_SIGNATURE) {
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            m.size_of_image = nt->OptionalHeader.SizeOfImage;
            m.stamp = nt->FileHeader.TimeDateStamp;
            auto sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (std::memcmp(sec[i].Name, ".text\0\0", 6) == 0) {
                    m.text_rva = sec[i].VirtualAddress;
                    m.text_size = sec[i].Misc.VirtualSize;
                    break;
                }
            }
            for (size_t i = 0; i < sizeof(kBuilds) / sizeof(kBuilds[0]); ++i) {
                const BuildId& b = kBuilds[i];
                if (b.stamp == m.stamp && b.size_of_image == m.size_of_image &&
                    b.text_vsize == m.text_size) {
                    m.build = static_cast<Build>(i + 1);
                }
            }
        }
    }
    m.ready = true;
    g_mod = m;
}

const Module& mod() {
    if (!g_mod.ready) load(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
    return g_mod;
}

bool in_image(uintptr_t a, size_t len) {
    const Module& m = mod();
    return a >= m.base && len <= m.size_of_image && a - m.base <= m.size_of_image - len;
}

bool match_at(uintptr_t a, const Pattern& p, size_t from = 0) {
    if (!p.ok || !in_image(a, p.len)) return false;
    auto mem = reinterpret_cast<const uint8_t*>(a);
    for (size_t i = from; i < p.len; ++i)
        if (!p.any[i] && mem[i] != p.byte[i]) return false;
    return true;
}

// Length of a detour jump at a, or 0.
size_t hook_len(uintptr_t a) {
    if (!in_image(a, 16)) return 0;
    auto c = reinterpret_cast<const uint8_t*>(a);
    if (c[0] == 0xE9) return 5;                                          // jmp rel32
    if (c[0] == 0xEB) return 2;                                          // jmp rel8
    if (c[0] == 0xFF && c[1] == 0x25) {                                  // jmp [rip+d]
        int32_t d;
        std::memcpy(&d, c + 2, 4);
        return d == 0 ? 14 : 6;
    }
    if (c[0] == 0x48 && c[1] == 0xB8 && c[10] == 0xFF && c[11] == 0xE0) return 12;  // mov rax; jmp rax
    if (c[0] == 0x49 && c[1] == 0xBB && c[10] == 0x41 && c[11] == 0xFF && c[12] == 0xE3)
        return 13;                                                       // mov r11; jmp r11
    if (c[0] == 0x68 && c[5] == 0xC3) return 6;                          // push imm32; ret
    return 0;
}

Result fail(Status s, const char* why) {
    Result r;
    r.status = s;
    r.detail = why;
    return r;
}

Result ok(uintptr_t a, How how, const char* why) {
    Result r;
    r.address = a;
    r.status = Status::Ok;
    r.how = how;
    r.detail = why;
    return r;
}

const Entry* find(const char* name) {
    if (!name) return nullptr;
    for (const Entry& e : kEntries)
        if (std::strcmp(e.name, name) == 0) return &e;
    return nullptr;
}

Result follow(uintptr_t hit, int offset, int rel32_at) {
    uintptr_t a = hit + static_cast<intptr_t>(offset);
    if (rel32_at >= 0) {
        uintptr_t at = a + static_cast<uintptr_t>(rel32_at);
        if (!in_image(at, 4)) return fail(Status::NotFound, "rel32 outside the image");
        int32_t d;
        std::memcpy(&d, reinterpret_cast<const void*>(at), 4);
        a = at + 4 + static_cast<intptr_t>(d);
        if (!in_image(a, 1)) return fail(Status::NotFound, "rel32 target outside the image");
    }
    return ok(a, How::Pattern, "unique pattern match");
}

Result scan_pattern(const Pattern& p, int offset, int rel32_at) {
    if (!p.ok) return fail(Status::BadPattern, "pattern could not be parsed");
    const Module& m = mod();
    if (!m.text_size || p.len > m.text_size) return fail(Status::NotFound, "no .text section");
    size_t first = 0;
    while (first < p.len && p.any[first]) ++first;
    if (first == p.len) return fail(Status::BadPattern, "pattern is all wildcards");
    auto text = reinterpret_cast<const uint8_t*>(m.base + m.text_rva);
    const size_t last = m.text_size - p.len;
    uintptr_t hit = 0;
    for (size_t i = 0; i <= last;) {
        auto q = static_cast<const uint8_t*>(
            std::memchr(text + i + first, p.byte[first], last - i + 1));
        if (!q) break;
        size_t at = static_cast<size_t>(q - text) - first;
        if (match_at(reinterpret_cast<uintptr_t>(text + at), p)) {
            if (hit) return fail(Status::Ambiguous, "pattern matches more than once");
            hit = reinterpret_cast<uintptr_t>(text + at);
        }
        i = at + 1;
    }
    if (!hit) return fail(Status::NotFound, "pattern matches nothing");
    return follow(hit, offset, rel32_at);
}

Result verify(const Entry& e, const PerBuild& pb, bool allow_hooked) {
    const Module& m = mod();
    uintptr_t a = m.base + pb.rva;
    switch (e.kind) {
    case Kind::Function:
    case Kind::Code: {
        Pattern p = parse(pb.check);
        if (match_at(a, p)) return ok(a, How::Map, "check bytes match");
        size_t hl = e.kind == Kind::Function ? hook_len(a) : 0;
        if (!hl) return fail(Status::CheckFailed, "check bytes differ");
        if (!allow_hooked) return fail(Status::CheckFailed, "starts with a jump: hooked by another mod?");
        size_t known = 0;
        for (size_t i = hl; i < p.len; ++i) known += p.any[i] ? 0 : 1;
        if (known >= 4 && match_at(a, p, hl)) return ok(a, How::Map, "hooked; bytes after the jump match");
        return fail(Status::CheckFailed, "hooked, and too little left to check");
    }
    case Kind::Global: {
        uintptr_t via = m.base + pb.via_rva;
        if (!match_at(via, parse(pb.via_check)))
            return fail(Status::CheckFailed, "referencing instruction differs");
        int32_t d;
        std::memcpy(&d, reinterpret_cast<const void*>(via + pb.via_disp_at), 4);
        if (via + pb.via_len + static_cast<intptr_t>(d) != a)
            return fail(Status::CheckFailed, "referencing instruction reads another address");
        return ok(a, How::Map, "read by its referencing instruction");
    }
    case Kind::Table: {
        if (!in_image(a, 8)) return fail(Status::CheckFailed, "outside the image");
        uint64_t q;
        std::memcpy(&q, reinterpret_cast<const void*>(a), 8);
        if (q != m.base + pb.points_to) return fail(Status::CheckFailed, "first pointer differs");
        return ok(a, How::Map, "first pointer matches");
    }
    }
    return fail(Status::CheckFailed, "unknown entry kind");
}

}  // namespace

void bind_module(uintptr_t image_base) { load(image_base); }

Build current_build() { return mod().build; }

const char* build_name(Build b) {
    size_t i = static_cast<size_t>(b);
    if (i == 0 || i > sizeof(kBuilds) / sizeof(kBuilds[0])) return "unknown";
    return kBuilds[i - 1].name;
}

const char* status_name(Status s) {
    switch (s) {
    case Status::Ok: return "Ok";
    case Status::UnknownBuild: return "UnknownBuild";
    case Status::NotInMap: return "NotInMap";
    case Status::CheckFailed: return "CheckFailed";
    case Status::Ambiguous: return "Ambiguous";
    case Status::NotFound: return "NotFound";
    case Status::BadPattern: return "BadPattern";
    }
    return "?";
}

Result resolve(const char* name, bool allow_hooked) {
    const Module& m = mod();
    if (m.build == Build::Unknown) return fail(Status::UnknownBuild, "this exe is not in the map");
    const Entry* e = find(name);
    if (!e) return fail(Status::NotInMap, "no such name in the map");
    return verify(*e, e->b[static_cast<size_t>(m.build) - 1], allow_hooked);
}

Result resolve_or_scan(const char* name, const char* pattern, int offset, int rel32_at) {
    Result r = resolve(name);
    if (r || (r.status != Status::UnknownBuild && r.status != Status::NotInMap)) return r;
    if (!pattern) {
        const Entry* e = find(name);
        if (!e || !e->portable) return r;
        return scan_pattern(parse(e->portable), 0, -1);
    }
    return scan_pattern(parse(pattern), offset, rel32_at);
}

Result scan(const char* pattern, int offset, int rel32_at) {
    return scan_pattern(parse(pattern), offset, rel32_at);
}

Result translate_steam_rva(uint32_t steam_rva, const char* expected_pattern) {
    const Module& m = mod();
    if (m.build == Build::Unknown) return fail(Status::UnknownBuild, "this exe is not in the map");
    Pattern p = parse(expected_pattern);
    if (!p.ok) return fail(Status::BadPattern, "expected pattern could not be parsed");
    size_t known = 0;
    for (size_t i = 0; i < p.len; ++i) known += p.any[i] ? 0 : 1;
    if (known < 2) return fail(Status::BadPattern, "expected pattern needs at least 2 known bytes");
    for (const Range& x : kExceptions)
        if (steam_rva >= x.first && steam_rva < x.end)
            return fail(Status::NotInMap, "inside a function the map could not pair");
    const Run* run = nullptr;
    size_t lo = 0, hi = sizeof(kRuns) / sizeof(kRuns[0]);
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (kRuns[mid].first <= steam_rva) lo = mid + 1; else hi = mid;
    }
    if (lo && steam_rva < kRuns[lo - 1].end) run = &kRuns[lo - 1];
    if (!run) return fail(Status::NotInMap, "outside the mapped code");
    int64_t delta = m.build == Build::Steam_1_005 ? 0 : run->delta;
    uintptr_t a = m.base + static_cast<uintptr_t>(static_cast<int64_t>(steam_rva) + delta);
    if (!match_at(a, p)) return fail(Status::CheckFailed, "expected bytes not found there");
    Result r = ok(a, How::Translated, "translated by the code layout; expected bytes match");
    return r;
}

bool pattern_at(uintptr_t address, const char* pattern) { return match_at(address, parse(pattern)); }

bool bytes_are(uintptr_t address, const void* expected, size_t len) {
    return expected && in_image(address, len) &&
           std::memcmp(reinterpret_cast<const void*>(address), expected, len) == 0;
}

size_t entry_count() { return sizeof(kEntries) / sizeof(kEntries[0]); }

const char* entry_name(size_t i) { return i < entry_count() ? kEntries[i].name : nullptr; }

uint32_t rva_of(uintptr_t address) {
    const Module& m = mod();
    return in_image(address, 1) ? static_cast<uint32_t>(address - m.base) : 0;
}

}  // namespace rebirth_addr
