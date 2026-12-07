// Map an exe into memory as the loader would (sections at their RVAs, relocations applied for
// a new base). Used by the offline tests; no game process is involved.
#pragma once
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

struct Image {
    uint8_t* base = nullptr;
    size_t size = 0;
    Image() = default;
    Image(const Image&) = delete;
    Image& operator=(const Image&) = delete;
    ~Image() { if (base) VirtualFree(base, 0, MEM_RELEASE); }
};

inline bool map_exe(const wchar_t* path, Image& img) {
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
    if (done != file.size() || file.size() < 0x400) return false;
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

// Windows background mode: low CPU, I/O and memory priority (the game may be running).
inline void background_priority() {
    SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
}
