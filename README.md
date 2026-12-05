# Address map for FINAL FANTASY VII REBIRTH 1.005 (Steam and Epic Games Store)

A named map of game functions and globals for the Steam and Epic Games Store copies of FINAL FANTASY VII REBIRTH
1.005, and a small C++ library that lets a native (DLL) mod find them on either copy.

It is for authors of native mods. Players install nothing: a mod compiles the library in.

We built this with Cait GPT, an AI agent (Claude in Claude Code), with the project owner setting the goals and
reviewing the work.

## Why

The two copies of 1.005 hold the same code, linked in a slightly different order. Most functions sit at a different
address on Epic: code moves in 32 runs of constant offset (0 to +0x1CC), and globals move one by one. A mod that
hard-codes Steam addresses reads and writes the wrong places on Epic.

## What is in it

- `lib/include/rebirth_addr.h`, `lib/src/rebirth_addr.cpp`, `lib/src/rebirth_addr_map.inc`: the library (C++17,
  Windows SDK only). Add the two `.cpp`/`.inc` files and the header to your mod.
- `map/ff7rebirth-1.005.v1.json`: the map. 78 named entries (engine and game functions, code sites, globals,
  vtables), each with its Steam and Epic RVA and a check. The `.inc` is generated from it.
- `data/catalog.json`: the source list the map is built from.
- `tools/`: the matcher and generators (Python 3.13 with `capstone` and `numpy`). They rebuild the map from your own
  copies of the two exes, and write expected-bytes tables for porting.
- `docs/PORTING.md`: porting a mod that hard-codes Steam 1.005 addresses.
- `lib/tests/map_test.cpp`, `lib/Build-Test.ps1`: the offline test.

## Using it

```cpp
#include "rebirth_addr.h"

auto pe = rebirth_addr::resolve("ue.UObject.ProcessEvent");
if (!pe) {
    Log("ProcessEvent hook off: %s (%s)", rebirth_addr::status_name(pe.status), pe.detail);
    return;  // switch the feature off; the game runs on
}
InstallDetour(pe.address, &MyProcessEvent);
```

- `current_build()` tells the copies apart by the running exe's PE header (timestamp, SizeOfImage, size of
  `.text`), not by its folder or launcher.
- `resolve(name)` returns an address only after checking it in memory. A function or code site must match its check
  pattern; a global must be read by the instruction the map names; a table's first pointer must point where the map
  says. Otherwise you get a `Status` with a reason, and no address.
- A function that starts with a jump (another mod's detour) is `CheckFailed` unless you pass `allow_hooked = true`.
  Pass it only when you call the function, never when you hook or patch it.
- `resolve_or_scan(name, pattern)` falls back to a pattern scan when the build is unknown or the name is missing.
  A scan returns a hit only when the pattern matches exactly once in `.text`.
- `translate_steam_rva(rva, expected_pattern)` ports a hard-coded Steam 1.005 code address to the running copy,
  after checking that the bytes there match what your mod expects. See `docs/PORTING.md`.
- `pattern_at` and `bytes_are` check bytes again just before a write. Nothing in the library writes game memory.

Entry names are listed in `map/ff7rebirth-1.005.v1.json`. `ue.*` are engine names; `game.*` are descriptive names
for game code (the game ships no symbols).

## Tested

- Offline: `lib/Build-Test.ps1` maps both real exes into memory with relocations applied and runs 336 checks
  (`/W4 /WX`). All 78 entries resolve on both copies, values agree with independent sources (UE4SS logs, older
  hand-made per-copy tables), the portable patterns find the right address on an unknown build, a Steam code address translates to the Epic
  one, and the refusals
  work (changed byte, detour jump, wrong global, corrupted vtable pointer, ambiguous or absent patterns, unknown
  build).
- In the game, on both copies (December 2026): a port of our Boss Rematch mod's native helper, asking for 13
  names. On each copy a full rematch ran (start, a won fight, return to the field) with no fault.

## Limits

- **1.005 only.** A game update needs a new map and a rebuild of each mod that uses it.
- **It does not fix other mods.** A DLL with fixed Steam addresses keeps using them on Epic until its author
  switches to names or translation.
- **Globals go by name.** `translate_steam_rva` covers code only. If you need a global the map doesn't have, open
  an issue with its Steam RVA and the instruction that reads it.
- **Byte-identical copies of a function** (about 7,000) have no single answer and are not in the map.
- **Struct offsets, vtable slot indices and calling conventions** are the same on both copies (same code), but the
  library does not check them.
- **Hooks from other mods:** it reports them; it can't make two detours on one function cooperate.

## Building the test

```powershell
.\lib\Build-Test.ps1 -SteamExe 'X:\...\End\Binaries\Win64\ff7rebirth_.exe' -EpicExe 'Y:\...\End\Binaries\Win64\ff7rebirth_.exe'
```

It needs Visual Studio 2022 (or its Build Tools) with the C++ workload, and reads the exes from disk; the game does
not run.

## Rebuilding the map

Set `REBIRTH_STEAM_EXE` and `REBIRTH_EPIC_EXE` to the two exes, then, from `tools/`, with a work folder outside the
repo:

```powershell
py -3.13 -m pip install -r requirements.txt
py -3.13 features.py steam WORK\steam.pkl
py -3.13 features.py epic WORK\epic.pkl
py -3.13 match.py WORK
py -3.13 vtables.py WORK
py -3.13 refine.py WORK
py -3.13 map_v1.py WORK
```

`map_v1.py` refuses to build if any catalog entry maps below high confidence or is a byte-identical copy. The scripts
lower their own priority.

## What it contains, and what it doesn't

Names, addresses, and check patterns of at most 16 bytes with relocatable fields wildcarded. No game code, no
executables, no dumps of game data. It reads only the running game's own memory and exe header: it does not touch
launchers, store DRM, Epic Online Services or saves.

## Credits and licence

- The FName constructor pattern comes from UE4SS's `FName_Constructor.lua`
  ([RE-UE4SS](https://github.com/UE4SS-RE/RE-UE4SS), MIT).
- MIT licence: see [LICENSE](LICENSE).
