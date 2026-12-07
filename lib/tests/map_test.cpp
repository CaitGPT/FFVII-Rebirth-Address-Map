// Offline oracle test: map each 1.005 copy's exe into memory (sections at their RVAs, relocations
// applied for a new base), bind the library to it, and check that every rule finds exactly the
// address the 1.005 tables hold, then that the checks refuse what they should.
// No game process is involved. Usage: map_test [steam.exe] [epic.exe]
#include "rebirth_addr.h"
#include "image.h"

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace REBIRTH_ADDR_NAMESPACE;

#include "oracle_1005.inc"

static int g_fail = 0, g_pass = 0;
#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        if (cond) { ++g_pass; }                                             \
        else { ++g_fail; std::printf("FAIL %s:%d ", __FILE__, __LINE__);    \
               std::printf(__VA_ARGS__); std::printf("\n"); }               \
    } while (0)

static const OracleEntry* oracle(const char* name) {
    for (const OracleEntry& o : kOracle)
        if (std::strcmp(o.name, name) == 0) return &o;
    return nullptr;
}

template <typename T>
static void poke(uintptr_t a, const T& v, T& saved) {
    std::memcpy(&saved, reinterpret_cast<void*>(a), sizeof(T));
    std::memcpy(reinterpret_cast<void*>(a), &v, sizeof(T));
}
template <typename T>
static void unpoke(uintptr_t a, const T& saved) { std::memcpy(reinterpret_cast<void*>(a), &saved, sizeof(T)); }

// What a rule finds things by, for the coverage report.
static const char* kind_of(const char* rule) {
    if (std::strstr(rule, "|Kn") || std::strstr(rule, "|Kf") || (rule[0] == 'W' && std::strstr(rule, "?48 8D 15")))
        return "reflection name";
    if (rule[0] == 'E') return "from another entry";
    if (rule[0] == 'S' || rule[0] == 'W') return "string";
    return "pattern";
}

static void run(const wchar_t* path, Build want) {
    const bool epic = want == Build::Epic_1_005;
    std::printf("== %ls\n", path);
    Image img;
    if (!map_exe(path, img)) { CHECK(false, "cannot map %ls", path); return; }
    const uintptr_t base = reinterpret_cast<uintptr_t>(img.base);
    bind_module(base);
    CHECK(current_build() == want, "build %s", build_name(current_build()));

    // 1. every entry resolves by its rule, to the 1.005 oracle's address
    double ms = 0;
    size_t n_ok = resolve_all(&ms);
    std::printf("resolve_all: %zu of %zu in %.0f ms\n", n_ok, entry_count(), ms);
    std::map<std::string, std::pair<int, int>> by_kind;
    size_t exact = 0;
    for (size_t i = 0; i < entry_count(); ++i) {
        const char* name = entry_name(i);
        Result r = resolve(name);
        const OracleEntry* o = oracle(name);
        CHECK(o != nullptr, "%s: no oracle value", name);
        if (!o) continue;
        const uint32_t want_rva = epic ? o->epic : o->steam;
        const bool good = r && rva_of(r.address) == want_rva;
        CHECK(good, "%s: %s (%s) got %#x, oracle %#x", name, status_name(r.status), r.detail, rva_of(r.address), want_rva);
        exact += good ? 1 : 0;
        auto& k = by_kind[kind_of(entry_rule(i))];
        ++k.second;
        k.first += good ? 1 : 0;
    }
    std::printf("oracle: %zu of %zu exact\n", exact, entry_count());
    for (auto& [k, v] : by_kind) std::printf("  %-20s %d of %d\n", k.c_str(), v.first, v.second);

    // 2. a resolved function that another mod hooks: refused by default, allowed on request
    const char* pe_name = "ue.UObject.ProcessEvent";
    Result pe = resolve(pe_name);
    CHECK(pe, "ProcessEvent");
    if (pe) {
        uint8_t jmp[5] = {0xE9, 0x11, 0x22, 0x33, 0x44}, saved[5];
        std::memcpy(saved, reinterpret_cast<void*>(pe.address), 5);
        std::memcpy(reinterpret_cast<void*>(pe.address), jmp, 5);
        CHECK(resolve(pe_name).status == Status::CheckFailed, "hooked ProcessEvent default");
        Result h = resolve(pe_name, true);
        CHECK(h && h.address == pe.address, "hooked ProcessEvent allow_hooked: %s", status_name(h.status));
        std::memcpy(reinterpret_cast<void*>(pe.address), saved, 5);
        CHECK(resolve(pe_name), "restored");
    }

    // 3. a rule whose evidence is gone refuses: the class name a rule starts from, changed
    //    (bind_module drops the cache, so the rules run again)
    {
        CHECK(run_rule("WEndEquipWindow|R|-3|?48 8D 15|F"), "class rule");
        Result s = run_rule("WEndEquipWindow|R|-3|?48 8D 15|@3");
        CHECK(s, "the UTF-16 name: %s", status_name(s.status));
        if (s) {
            uint16_t saved;
            poke<uint16_t>(s.address + 2, 'X', saved);
            bind_module(base);
            Result gone = resolve("game.ui.EquipWindow.StaticClass");
            CHECK(gone.status == Status::NotFound && !gone.address, "renamed class: %s", status_name(gone.status));
            CHECK(resolve("game.ui.EquipWindow.execOnEquipIdListSetupItem").status == Status::NotFound,
                  "dependent entry refuses too");
            unpoke(s.address + 2, saved);
            bind_module(base);
            CHECK(resolve("game.ui.EquipWindow.StaticClass"), "restored class name");
        }
    }
    // 4. a vtable whose first pointer is not code is refused
    {
        Result t = resolve("game.ui.EquipWindow.vtable");
        CHECK(t, "vtable");
        if (t) {
            uint64_t saved;
            poke<uint64_t>(t.address, 0, saved);
            bind_module(base);
            CHECK(!resolve("game.ui.EquipWindow.vtable"), "corrupted vtable");
            unpoke(t.address, saved);
            bind_module(base);
        }
    }
    // 5. names not in the map; rules that end on several or no candidates; bad rules
    CHECK(resolve("no.such.name").status == Status::NotInMap, "unknown name");
    CHECK(run_rule("P48 89 5C 24 08").status == Status::Ambiguous, "ambiguous rule");
    CHECK(run_rule("P0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B CC CC").status == Status::NotFound, "empty rule");
    CHECK(run_rule("P48 8G").status == Status::BadPattern, "bad pattern");
    CHECK(run_rule("F|P48 8B").status == Status::BadPattern, "source step not first");
    CHECK(run_rule("Eno.such.entry").status == Status::BadPattern, "unknown entry");
    CHECK(run_rule("P?? ?? 48").status == Status::BadPattern, "pattern without two known bytes");

    // 6. scanning
    CHECK(scan("48 89 5C 24 08").status == Status::Ambiguous, "ambiguous scan");
    CHECK(scan("0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B CC CC CC").status == Status::NotFound, "absent scan");
    CHECK(scan("48 8G").status == Status::BadPattern, "bad pattern");
    CHECK(scan("?? ??").status == Status::BadPattern, "all-wildcard pattern");
    CHECK(resolve_or_scan("not.in.map", "0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B 0F 0B CC CC CC").status == Status::NotFound,
          "resolve_or_scan falls back to the scan");

    // 7. reflection by name, against the map's own entries
    {
        auto same = [&](uintptr_t got, const char* entry) {
            const OracleEntry* o = oracle(entry);
            return o && got && rva_of(got) == (epic ? o->epic : o->steam);
        };
        ClassSites cs = class_sites("EndEquipWindow");
        CHECK(cs, "class_sites EndEquipWindow: %s", cs.detail);
        CHECK(same(cs.class_global, "game.ui.EquipWindow.StaticClass"), "class global %#x", rva_of(cs.class_global));
        CHECK(same(cs.class_load_site, "game.ui.EquipWindow.StaticClassLoad"), "class load %#x", rva_of(cs.class_load_site));
        CHECK(same(cs.natives_table, "game.ui.EquipWindow.Natives"), "natives %#x", rva_of(cs.natives_table));
        CHECK(cs.natives_count == 52, "natives count %u", cs.natives_count);
        CHECK(cs.natives_lea_site != 0, "natives lea");
        CHECK(same(cs.vtable, "game.ui.EquipWindow.vtable"), "vtable %#x", rva_of(cs.vtable));
        CHECK(cs.link_info && cs.link_count > 0, "link info %u", cs.link_count);
        NativeSite ns = native(cs, "OnEquipIdListSetupItem");
        CHECK(ns && same(ns.exec, "game.ui.EquipWindow.execOnEquipIdListSetupItem"), "native exec %#x", rva_of(ns.exec));
        CHECK(!native(cs, "NoSuchFunction"), "absent native");
        ClassSites w = class_sites("Widget");
        CHECK(w, "class_sites Widget: %s", w.detail);
        FunctionSite fs = function(w, "SetVisibility");
        CHECK(fs && same(fs.cache_global, "game.ui.Widget.SetVisibility.Function") && fs.parms_size == 1,
              "function SetVisibility: %s %#x parms %u", fs.detail, rva_of(fs.cache_global), fs.parms_size);
        // Widget's natives table follows UserWidget's straight on: each ends at its own count
        CHECK(w.natives_table && w.natives_count == 51, "Widget natives %#x/%u", rva_of(w.natives_table), w.natives_count);
        ClassSites uw = class_sites("UserWidget");
        CHECK(uw && uw.natives_count == 54, "UserWidget natives %u", uw.natives_count);
        CHECK(!native(uw, "ForceLayoutPrepass") && native(w, "ForceLayoutPrepass"), "a native of the next table");
        // a one-entry table the compiler unrolled
        ClassSites cp = class_sites("CanvasPanel");
        CHECK(cp && cp.natives_count == 1 && native(cp, "AddChildToCanvas"), "CanvasPanel natives %u", cp.natives_count);
        // an abstract class: its constructor stores the vtable with a member's lea in between
        CHECK(w.vtable != 0, "Widget vtable");
        // Each class gets its own vtable, never a subclass's: the game's widgets are mostly End*
        // subclasses of the UMG classes. 1.005 values read from each class's constructor (the lea
        // just after its base constructor returns).
        struct { const char* cls; uint32_t steam, epic; } vt[] = {
            {"CanvasPanelSlot", 0x56EB618, 0x56EB628}, {"EndCanvasPanelSlot", 0x55EB048, 0x55EB048},
            {"SizeBoxSlot", 0x6846E50, 0x68467B8},     {"EndImage", 0x55EB2D0, 0x55EB2D0},
            // its constructor copies an argument register (mov rcx, rdi) between the lea and the store
            {"EndChapterSelectMenu", 0x65AE818, 0x65AECC8},
        };
        for (const auto& e : vt) {
            ClassSites c = class_sites(e.cls);
            CHECK(c && rva_of(c.vtable) == (epic ? e.epic : e.steam), "%s vtable %#x", e.cls, rva_of(c.vtable));
        }
        CHECK(class_sites("PanelSlot").vtable != class_sites("CanvasPanelSlot").vtable &&
                  class_sites("Image").vtable != class_sites("EndImage").vtable,
              "a subclass's vtable differs from its base's");
        CHECK(!class_sites("NoSuchClassAnywhere"), "absent class");
        const char* names[] = {"OnEquipCategorySetupItem", "OnEquipIdListPressedItem"};
        TableRun tr = natives_with(names, 2);
        CHECK(tr && tr.base == cs.natives_table && tr.count == 52, "natives_with: %s", tr.detail);
        // two classes register all three of these: refused as ambiguous
        const char* shared[] = {"SetItemCount", "RefreshItems", "SetPadding"};
        CHECK(link_info_with(shared, 3).status == Status::Ambiguous, "link_info_with: shared names are ambiguous");
        const char* vsb[] = {"SetItemCount", "ScrollToEnd", "SetScrollOffset"};
        TableRun li = link_info_with(vsb, 3);
        ClassSites v = class_sites("EndVirtualScrollBox");
        CHECK(li && v && li.base == v.link_info && li.count == v.link_count, "link_info_with: %s", li.detail);
    }

    // 8. translation of a Steam 1.005 code RVA
    {
        Result f = resolve("game.flow.FireRestart");
        CHECK(f, "FireRestart");
        if (f) {
            char expect[64];
            const uint8_t* b = reinterpret_cast<const uint8_t*>(f.address);
            std::snprintf(expect, sizeof expect, "%02X %02X %02X %02X %02X %02X", b[0], b[1], b[2], b[3], b[4], b[5]);
            Result t = translate_steam_rva(0x14B6DD4, expect);
            CHECK(t && t.address == f.address && t.how == How::Translated, "translate FireRestart: %s %#x",
                  status_name(t.status), rva_of(t.address));
        }
        CHECK(translate_steam_rva(0x14B6DD4, "0F 0B 0F 0B").status == Status::CheckFailed, "translate with wrong bytes");
        CHECK(translate_steam_rva(0x10, "4D 5A").status == Status::NotInMap, "translate outside code");
        Result kd = resolve("game.ui.EquipWindow.KeyDown");
        Result tk = translate_steam_rva(0x17F1974, "40 55 53 56 57 41 54");
        CHECK(tk && tk.address == kd.address, "translate KeyDown: %s", status_name(tk.status));
        Result mv = translate_steam_rva(0x1371B58, "48 89 5C 24 08 48 89 6C 24 10");
        CHECK(mv && rva_of(mv.address) == (epic ? 0x136FB9Cu : 0x1371B58u), "moved-alone function: %s %#x",
              status_name(mv.status), rva_of(mv.address));
        CHECK(translate_steam_rva(0x14B6DD4, "?? ?? ??").status == Status::BadPattern, "wildcard-only expectation");
    }

    // 9. another build: every name still resolves by rule to the same place; only translation
    //    needs a known build
    {
        auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.base);
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.base + dos->e_lfanew);
        std::vector<uintptr_t> known;
        for (size_t i = 0; i < entry_count(); ++i) known.push_back(resolve(entry_name(i)).address);
        DWORD saved = nt->FileHeader.TimeDateStamp;
        nt->FileHeader.TimeDateStamp = 0x12345678;
        bind_module(base);
        CHECK(current_build() == Build::Unknown, "patched stamp is unknown");
        CHECK(translate_steam_rva(0x14B6DD4, "48 89").status == Status::UnknownBuild, "translate on unknown build");
        size_t same = 0;
        for (size_t i = 0; i < entry_count(); ++i) {
            Result r = resolve(entry_name(i));
            same += (r && r.address == known[i]) ? 1 : 0;
        }
        CHECK(same == entry_count(), "unknown build: %zu of %zu resolve the same", same, entry_count());
        nt->FileHeader.TimeDateStamp = saved;
        bind_module(base);
        CHECK(current_build() == want, "restored stamp");
    }
}

int main(int argc, char** argv) {
    background_priority();
    wchar_t steam[MAX_PATH] = L"D:\\SteamLibrary\\steamapps\\common\\FINAL FANTASY VII REBIRTH\\End\\Binaries\\Win64\\ff7rebirth_.exe";
    wchar_t epic[MAX_PATH] = L"D:\\Epic Games\\FinalFantasyVIIRebirth\\End\\Binaries\\Win64\\ff7rebirth_.exe";
    if (argc > 1) MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, steam, MAX_PATH);
    if (argc > 2) MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, epic, MAX_PATH);
    run(steam, Build::Steam_1_005);
    run(epic, Build::Epic_1_005);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
