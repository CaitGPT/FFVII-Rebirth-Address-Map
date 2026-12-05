// rebirth_addr.h - find the same FINAL FANTASY VII REBIRTH function or global on the Steam and
// Epic Games Store copies of the game (1.005) without hard-coding either copy's addresses.
//
// Compile lib/src/rebirth_addr.cpp into your mod. C++17, Windows SDK only, MIT licence.
//
//   * Ask by name ("ue.UObject.ProcessEvent"), not by address.
//   * The library tells the copies apart by the running exe's PE header (timestamp,
//     SizeOfImage, size of .text), not by its folder or launcher.
//   * It checks every answer in memory before returning it. A function or code site must
//     match its check pattern. A global must be read by its referencing instruction. A table's
//     first pointer must point where the map says. If the check fails, you get no address.
//   * It refuses rather than guesses. Nothing here writes to game memory.
#pragma once
#include <cstddef>
#include <cstdint>

namespace rebirth_addr {

enum class Build : uint8_t { Unknown, Steam_1_005, Epic_1_005 };

enum class Status : uint8_t {
    Ok,            // found and verified
    UnknownBuild,  // this exe is not one the map knows
    NotInMap,      // the map has no such name, or does not cover that address
    CheckFailed,   // the map has an address, but the bytes there are not the expected ones
                   // (another mod hooked or patched it, or the exe was modified): treat as absent
    Ambiguous,     // a pattern matched more than once in .text
    NotFound,      // a pattern matched nothing in .text
    BadPattern,    // the pattern text could not be parsed
};

enum class How : uint8_t { Map, Pattern, Translated };

struct Result {
    uintptr_t address = 0;       // absolute address in this process; 0 unless status == Ok
    Status status = Status::NotFound;
    How how = How::Map;
    const char* detail = "";     // short reason, for the mod's log (static storage)
    explicit operator bool() const { return status == Status::Ok; }
};

// The running exe is used by default. bind_module points the library at another loaded image
// (the offline tests map both copies' exes into memory). Not thread-safe: call it before any
// other function, or not at all.
void bind_module(uintptr_t image_base);

Build current_build();
const char* build_name(Build);
const char* status_name(Status);

// Look up a map entry by name and verify it.
// allow_hooked: a function that starts with a jump (another mod's detour) is CheckFailed
// unless you pass true. Then it is Ok when the bytes after the jump still match, and the
// detail string says it is hooked. Pass true only if you just call the function (and go through
// the other mod's hook), never when you will hook or patch it yourself.
Result resolve(const char* name, bool allow_hooked = false);

// resolve(); if this build is unknown or the name is missing, scan .text for a pattern
// instead. If pattern is null, the map's own portable pattern for that name is used (functions
// only). The scan returns a hit only when the pattern matches exactly once.
// Pattern text: IDA style, "48 89 5C 24 ?? 57". offset is added to the hit; if rel32_at >= 0,
// the rel32 at hit + rel32_at is followed (call/jmp/lea target), after the offset is added.
Result resolve_or_scan(const char* name, const char* pattern = nullptr, int offset = 0,
                       int rel32_at = -1);

// Scan .text alone (no map). Same rules as above.
Result scan(const char* pattern, int offset = 0, int rel32_at = -1);

// Port a Steam 1.005 code RVA that an existing mod hard-codes to the running copy. The map's
// code layout gives the candidate. expected_pattern (the bytes your mod expects there, as a
// pattern) must match at that candidate, or the answer is CheckFailed. Code only (not data).
// Addresses in functions the map could not pair with high confidence are refused.
Result translate_steam_rva(uint32_t steam_rva, const char* expected_pattern);

// True when the pattern matches at address. Check again just before every write: another mod
// may have changed the bytes since you resolved the address.
bool pattern_at(uintptr_t address, const char* pattern);
bool bytes_are(uintptr_t address, const void* expected, size_t len);

// The map's entries, for logging or a self-test.
size_t entry_count();
const char* entry_name(size_t index);

// Address -> RVA in the bound module (0 if outside it).
uint32_t rva_of(uintptr_t address);

}  // namespace rebirth_addr
