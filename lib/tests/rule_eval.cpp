// Run rules from a file against one exe, all in one batch (for writing new rules).
// Usage: rule_eval EXE RULES.txt   (one rule per line; '#' lines skipped)
// Prints one line per rule: "<line> <rva or -> <status> <detail>". Map entries are available
// to E/=/X/Z steps.
#include "rebirth_addr.h"
#include "image.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace REBIRTH_ADDR_NAMESPACE;

int main(int argc, char** argv) {
    background_priority();
    if (argc < 3) { std::printf("usage: rule_eval EXE RULES.txt\n"); return 2; }
    wchar_t path[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, path, MAX_PATH);
    Image img;
    if (!map_exe(path, img)) { std::printf("cannot map %s\n", argv[1]); return 2; }
    bind_module(reinterpret_cast<uintptr_t>(img.base));
    if (std::strcmp(argv[2], "--map") == 0) {  // the map's own names, through resolve (kind checks included)
        double ms = 0;
        size_t n = resolve_all(&ms);
        for (size_t i = 0; i < entry_count(); ++i) {
            Result r = resolve(entry_name(i));
            if (r) std::printf("%s %#x Ok\n", entry_name(i), rva_of(r.address));
            else std::printf("%s - %s %s\n", entry_name(i), status_name(r.status), r.detail);
        }
        std::fprintf(stderr, "%zu of %zu in %.0f ms\n", n, entry_count(), ms);
        return 0;
    }
    if (std::strcmp(argv[2], "--class") == 0 && argc > 3) {  // what class_sites finds for each class named
        for (int i = 3; i < argc; ++i) {
            const ClassSites cs = class_sites(argv[i]);
            auto r = [](uintptr_t a) { return a ? rva_of(a) : 0u; };
            std::printf("%s %s (%s) static_class %#x global %#x natives %#x/%u params %#x links %#x/%u ctor %#x vtable %#x\n",
                        argv[i], status_name(cs.status), cs.detail, r(cs.static_class_fn), r(cs.class_global),
                        r(cs.natives_table), cs.natives_count, r(cs.class_params), r(cs.link_info), cs.link_count,
                        r(cs.class_constructor), r(cs.vtable));
        }
        return 0;
    }
    FILE* f = nullptr;
    if (fopen_s(&f, argv[2], "rb") != 0 || !f) { std::printf("cannot read %s\n", argv[2]); return 2; }
    std::vector<std::string> lines;
    char buf[4096];
    while (std::fgets(buf, sizeof buf, f)) {
        std::string s(buf);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        lines.push_back(s);
    }
    std::fclose(f);
    std::vector<const char*> rules;
    std::vector<size_t> idx;
    for (size_t i = 0; i < lines.size(); ++i)
        if (!lines[i].empty() && lines[i][0] != '#') { rules.push_back(lines[i].c_str()); idx.push_back(i); }
    std::vector<Result> out(rules.size());
    LARGE_INTEGER fq, t0, t1;
    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&t0);
    run_rules(rules.data(), rules.size(), out.data());
    QueryPerformanceCounter(&t1);
    for (size_t i = 0; i < rules.size(); ++i) {
        if (out[i]) std::printf("%zu %#x Ok\n", idx[i] + 1, rva_of(out[i].address));
        else std::printf("%zu - %s %s\n", idx[i] + 1, status_name(out[i].status), out[i].detail);
    }
    std::fprintf(stderr, "%zu rules in %.0f ms\n", rules.size(),
                 1000.0 * static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(fq.QuadPart));
    return 0;
}
