// Offline test: map each copy's exe into memory as the loader would (sections at their RVAs,
// relocations applied for a new base), bind the library to it, and check every answer.
// No game process is involved. Usage: map_test [steam.exe] [epic.exe]
#include "rebirth_addr.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <vector>

using namespace rebirth_addr;

static int g_fail = 0, g_pass = 0;
#define CHECK(cond, ...)                                       \
    do {                                                       \
        if (cond) { ++g_pass; }                                \
        else { ++g_fail; std::printf("FAIL %s:%d ", __FILE__, __LINE__); \
               std::printf(__VA_ARGS__); std::printf("\n"); }  \
    } while (0)

struct Image {
    uint8_t* base = nullptr;
    size_t size = 0;
    ~Image() { if (base) VirtualFree(base, 0, MEM_RELEASE); }
};

static bool map_exe(const wchar_t* path, Image& img) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    GetFileSizeEx(f, &sz);
    std::vector<uint8_t> file(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    size_t done = 0;
    while (done < file.size()) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(file.size() - done, 1 << 30));
        if (!ReadFile(f, file.data() + done, want, &got, nullptr) || !got) break;
        done += got;
    }
    CloseHandle(f);
    if (done != file.size()) return false;
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    img.size = nt->OptionalHeader.SizeOfImage;
    img.base = static_cast<uint8_t*>(VirtualAlloc(nullptr, img.size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!img.base) return false;
    std::memcpy(img.base, file.data(), nt->OptionalHeader.SizeOfHeaders);
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        size_t n = std::min<size_t>(sec[i].SizeOfRawData, sec[i].Misc.VirtualSize);
        if (n) std::memcpy(img.base + sec[i].VirtualAddress, file.data() + sec[i].PointerToRawData, n);
    }
    // relocations
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    const int64_t delta = reinterpret_cast<int64_t>(img.base) - static_cast<int64_t>(nt->OptionalHeader.ImageBase);
    size_t off = 0;
    while (off < dir.Size) {
        auto blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(img.base + dir.VirtualAddress + off);
        if (!blk->SizeOfBlock) break;
        auto ent = reinterpret_cast<WORD*>(blk + 1);
        size_t n = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
        for (size_t i = 0; i < n; ++i) {
            if ((ent[i] >> 12) == IMAGE_REL_BASED_DIR64) {
                auto p = reinterpret_cast<int64_t*>(img.base + blk->VirtualAddress + (ent[i] & 0xFFF));
                *p += delta;
            }
        }
        off += blk->SizeOfBlock;
    }
    return true;
}

struct Known {
    const char* name;
    uint32_t steam, epic;
    const char* source;
};

// Independent values: the UE4SS logs of both copies, and the per-build tables Boss Rematch
// carried before it used this library (read from both exes by hand, proven in the game).
static const Known kKnown[] = {
    {"ue.UObject.ProcessEvent", 0x19981F0, 0x1998200, "UE4SS.log"},
    {"game.save.IsSaveBusy", 0xF1321C, 0xF1321C, "Boss Rematch field_load.hpp"},
    {"game.fieldload.Root", 0x91D8580, 0x91D8560, "Boss Rematch field_load.hpp"},
    {"game.flow.SetFlag", 0x1371E4C, 0x1371E58, "Boss Rematch field_load.hpp"},
    {"game.flow.FireRestart", 0x14B6DD4, 0x14B6DE4, "Boss Rematch field_load.hpp"},
    {"game.fieldload.F", 0x1367BFC, 0x1367BFC, "Boss Rematch field_load.hpp"},
    {"game.pause.Hide", 0xFE213C, 0xFE213C, "Boss Rematch field_load.hpp"},
    {"game.Manager", 0x8F325B8, 0x8F325F8, "Boss Rematch field_load.hpp / action_runner.hpp"},
    {"game.fieldload.S", 0x8A5B8C, 0x8A5B8C, "Boss Rematch field_load.hpp"},
    {"game.fieldload.FieldReset", 0x142967C, 0x142968C, "Boss Rematch field_load.hpp"},
    {"game.save.LoadRequest", 0x1352C60, 0x1352C60, "Boss Rematch field_load.hpp"},
    {"game.fieldload.PauseTick", 0xDCE338, 0xDCE338, "Boss Rematch field_load.hpp"},
    {"game.action.RunActionOnLane", 0x1176A58, 0x1176A58, "Boss Rematch action_runner.hpp"},
    {"game.action.RunActionOnLaneName", 0x11769B0, 0x11769B0, "Boss Rematch action_runner.hpp"},
    {"game.action.LaneTable", 0x8FEF240, 0x8FEF240, "Boss Rematch action_runner.hpp"},
};

template <typename T>
static void poke(uintptr_t a, const T& v, T& saved) {
    std::memcpy(&saved, reinterpret_cast<void*>(a), sizeof(T));
    std::memcpy(reinterpret_cast<void*>(a), &v, sizeof(T));
}
template <typename T>
static void unpoke(uintptr_t a, const T& saved) { std::memcpy(reinterpret_cast<void*>(a), &saved, sizeof(T)); }

static void run(const wchar_t* path, Build want) {
    const bool epic = want == Build::Epic_1_005;
    std::printf("== %ls\n", path);
    Image img;
    if (!map_exe(path, img)) { CHECK(false, "cannot map %ls", path); return; }
    const uintptr_t base = reinterpret_cast<uintptr_t>(img.base);
    bind_module(base);
    CHECK(current_build() == want, "build %s", build_name(current_build()));

    // 1. every entry resolves and verifies
    size_t okc = 0;
    for (size_t i = 0; i < entry_count(); ++i) {
        Result r = resolve(entry_name(i));
        CHECK(r.status == Status::Ok, "%s: %s (%s)", entry_name(i), status_name(r.status), r.detail);
        okc += r ? 1 : 0;
    }
    std::printf("resolved %zu of %zu\n", okc, entry_count());

    // 2. independent values agree
    for (const Known& k : kKnown) {
        Result r = resolve(k.name);
        uint32_t want_rva = epic ? k.epic : k.steam;
        CHECK(r && rva_of(r.address) == want_rva, "%s: got %#x, %s says %#x", k.name,
              rva_of(r.address), k.source, want_rva);
    }

    const char* pe_name = "ue.UObject.ProcessEvent";
    Result pe = resolve(pe_name);
    // 4. a changed byte fails the check
    {
        uint8_t saved;
        poke<uint8_t>(pe.address + 3, 0x90, saved);
        Result r = resolve(pe_name);
        CHECK(r.status == Status::CheckFailed && !r.address, "corrupted ProcessEvent: %s", status_name(r.status));
        unpoke(pe.address + 3, saved);
    }
    // 5. a detour jump: refused by default, accepted with allow_hooked when the rest matches
    {
        uint8_t jmp[5] = {0xE9, 0x11, 0x22, 0x33, 0x44}, saved[5];
        std::memcpy(saved, reinterpret_cast<void*>(pe.address), 5);
        std::memcpy(reinterpret_cast<void*>(pe.address), jmp, 5);
        Result r = resolve(pe_name);
        CHECK(r.status == Status::CheckFailed, "hooked ProcessEvent default: %s", status_name(r.status));
        Result h = resolve(pe_name, true);
        CHECK(h && h.address == pe.address, "hooked ProcessEvent allow_hooked: %s (%s)", status_name(h.status), h.detail);
        // a jump followed by changed bytes is refused even with allow_hooked
        uint8_t s2;
        poke<uint8_t>(pe.address + 8, 0xCC, s2);
        CHECK(resolve(pe_name, true).status == Status::CheckFailed, "hooked and changed");
        unpoke(pe.address + 8, s2);
        std::memcpy(reinterpret_cast<void*>(pe.address), saved, 5);
        CHECK(resolve(pe_name).status == Status::Ok, "restored");
    }
    // 6. a global whose referencing instruction changed is refused
    //    (GMalloc is read by 48 8B 0D disp32 at RVA 0x364BEC on both copies)
    {
        CHECK(resolve("ue.GMalloc"), "GMalloc");
        const uintptr_t disp = base + 0x364BEC + 3;
        int32_t saved;
        poke<int32_t>(disp, *reinterpret_cast<int32_t*>(disp) + 8, saved);
        CHECK(resolve("ue.GMalloc").status == Status::CheckFailed, "GMalloc read elsewhere");
        unpoke(disp, saved);
        uint8_t s1;
        poke<uint8_t>(base + 0x364BEC + 1, 0x8D, s1);  // mov -> lea
        CHECK(resolve("ue.GMalloc").status == Status::CheckFailed, "GMalloc instruction changed");
        unpoke(base + 0x364BEC + 1, s1);
        CHECK(resolve("ue.GMalloc"), "GMalloc restored");
    }
    // 7. a table whose first pointer differs is refused
    {
        Result t = resolve("game.ui.EquipWindow.vtable");
        CHECK(t, "vtable");
        uint64_t saved;
        poke<uint64_t>(t.address, 0, saved);
        CHECK(resolve("game.ui.EquipWindow.vtable").status == Status::CheckFailed, "corrupted vtable");
        unpoke(t.address, saved);
    }
    // 8. names not in the map
    CHECK(resolve("no.such.name").status == Status::NotInMap, "unknown name");

    // 9. scanning
    CHECK(scan("48 89 5C 24 08").status == Status::Ambiguous, "ambiguous scan");
    CHECK(scan("0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B CC CC CC").status == Status::NotFound, "absent scan");
    CHECK(scan("48 8G").status == Status::BadPattern, "bad pattern");
    CHECK(scan("?? ??").status == Status::BadPattern, "all-wildcard pattern");

    // 10. translation of a Steam code RVA (Boss Rematch's FireRestart and SetFlag moved on Epic)
    {
        Result f = resolve("game.flow.FireRestart");
        char expect[64];
        const uint8_t* b = reinterpret_cast<const uint8_t*>(f.address);
        std::snprintf(expect, sizeof expect, "%02X %02X %02X %02X %02X %02X", b[0], b[1], b[2], b[3], b[4], b[5]);
        Result t = translate_steam_rva(0x14B6DD4, expect);
        CHECK(t && t.address == f.address && t.how == How::Translated, "translate FireRestart: %s %#x",
              status_name(t.status), rva_of(t.address));
        Result w = translate_steam_rva(0x14B6DD4, "0F 0B 0F 0B");
        CHECK(w.status == Status::CheckFailed, "translate with wrong bytes: %s", status_name(w.status));
        Result o = translate_steam_rva(0x10, "4D 5A");
        CHECK(o.status == Status::NotInMap, "translate outside code: %s", status_name(o.status));
        // a site inside a function: KeyDown + 0
        Result kd = resolve("game.ui.EquipWindow.KeyDown");
        Result tk = translate_steam_rva(0x17F1974, "40 55 53 56 57 41 54");
        CHECK(tk && tk.address == kd.address, "translate KeyDown: %s", status_name(tk.status));
        // a function that moved on its own (not with its neighbours) still translates exactly
        Result mv = translate_steam_rva(0x1371B58, "48 89 5C 24 08 48 89 6C 24 10");
        CHECK(mv && rva_of(mv.address) == (epic ? 0x136FB9Cu : 0x1371B58u), "moved-alone function: %s %#x",
              status_name(mv.status), rva_of(mv.address));
        CHECK(translate_steam_rva(0x14B6DD4, "?? ?? ??").status == Status::BadPattern, "wildcard-only expectation");
    }

    // 11. unknown build: resolve refuses; the portable patterns still find every function
    {
        auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.base);
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.base + dos->e_lfanew);
        std::vector<std::pair<const char*, uintptr_t>> known;
        for (size_t i = 0; i < entry_count(); ++i) known.push_back({entry_name(i), resolve(entry_name(i)).address});
        DWORD saved = nt->FileHeader.TimeDateStamp;
        nt->FileHeader.TimeDateStamp = 0x12345678;
        bind_module(base);
        CHECK(current_build() == Build::Unknown, "patched stamp is unknown");
        CHECK(resolve(pe_name).status == Status::UnknownBuild, "resolve on unknown build");
        CHECK(translate_steam_rva(0x14B6DD4, "48").status == Status::UnknownBuild, "translate on unknown build");
        size_t found = 0, tried = 0;
        for (auto& [name, addr] : known) {
            Result r = resolve_or_scan(name);
            if (r.status == Status::UnknownBuild) continue;  // no portable pattern
            ++tried;
            CHECK(r && r.how == How::Pattern && r.address == addr, "portable %s: %s %#x", name,
                  status_name(r.status), rva_of(r.address));
            found += (r && r.address == addr) ? 1 : 0;
        }
        std::printf("portable patterns: %zu of %zu found the mapped address\n", found, tried);
        // the caller's own pattern, with a rel32 follow: ProcessEvent's call at +0x11 (chkstk)
        Result own = resolve_or_scan("not.in.map", "40 55 56 57 41 54 41 55 41 56 41 57 B8 F0 00 00 00 E8", 0, -1);
        CHECK(own.status == Status::Ok || own.status == Status::Ambiguous, "own pattern: %s", status_name(own.status));
        nt->FileHeader.TimeDateStamp = saved;
        bind_module(base);
        CHECK(current_build() == want, "restored stamp");
    }
}

int main(int argc, char** argv) {
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    wchar_t steam[MAX_PATH] = L"D:\\SteamLibrary\\steamapps\\common\\FINAL FANTASY VII REBIRTH\\End\\Binaries\\Win64\\ff7rebirth_.exe";
    wchar_t epic[MAX_PATH] = L"D:\\Epic Games\\FinalFantasyVIIRebirth\\End\\Binaries\\Win64\\ff7rebirth_.exe";
    if (argc > 1) MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, steam, MAX_PATH);
    if (argc > 2) MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, epic, MAX_PATH);
    run(steam, Build::Steam_1_005);
    run(epic, Build::Epic_1_005);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
