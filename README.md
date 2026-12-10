# Address map for FINAL FANTASY VII REBIRTH (any build, Steam and Epic Games Store)

A named map of game functions and globals for FINAL FANTASY VII REBIRTH, and a small C++ library that lets a native
(DLL) mod find them at runtime on any copy of the game: Steam or Epic Games Store, 1.005, 1.004 and later patches. It
holds no per-build addresses.

It is for authors of native mods. Players install nothing: a mod compiles the library in.

We built this with Cait GPT, an AI agent (Claude in Claude Code), with the project owner setting the goals and
reviewing the work.

## Why

Hard-coded addresses break twice: the Steam and Epic copies of 1.005 link the same code in a different order, and
every patch moves everything again. A mod that asks by name keeps working as long as the thing it names is still
there.

## How it works

Every name in the map has a rule: a short program that finds the address in the running exe from things a patch is
unlikely to change, and checks what it finds on the way.

- **Reflected classes and functions go by the game's own registration tables.** Each class registers its name, its
  table of native functions, its function list with each function's parameter size, and its constructor, which stores
  the vtable. The library reads those tables by name.
- **Everything else** goes by a string the code uses, by another entry (a call from or to it, a global it reads) or by
  a short byte pattern of at most 16 bytes, with the address read from the instruction that uses it.
- A rule must end on exactly one candidate, and each kind of entry is checked (a function must start a function, a
  global must be in `.data`). Otherwise the name gets a `Status` with a reason, and no address. It refuses rather than
  guesses.
- It reads the exe image only (code, `.rdata`, `.pdata`), so it works at DLL start, before the engine has made any
  objects. All names resolve together the first time you ask, in a few passes over the image, and are cached.

The rule language is in [docs/RULES.md](docs/RULES.md).

## What is in it

- `lib/include/rebirth_addr.h`, `lib/src/rebirth_addr.cpp`, `lib/src/rebirth_addr_rules.inc`,
  `lib/src/rebirth_addr_layout.inc`: the library (C++17, Windows SDK only). Put the four files in one folder of your
  mod, or keep this layout.
- `map/rules.json`: one rule per name. The `.inc` files are generated from it.
- `map/ff7rebirth-1.005.v1.json`: every entry's address on the Steam and Epic 1.005 exes. The library does not use
  them; they are the test oracle, and the Steam-to-Epic code layout for `translate_steam_rva`.
- `tools/`: Python 3.13 (`capstone`, `numpy`) for writing and checking rules, and the 1.0 matcher that built the
  1.005 map.
- `docs/RULES.md`, `docs/PORTING.md`: the rule language, and porting a mod that hard-codes addresses.
- `lib/tests/`, `lib/Build-Test.ps1`: the offline test, and `rule_eval` for trying rules.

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

- `resolve(name)` returns a checked address, or a `Status` and a reason. A function that starts with a jump (another
  mod's detour) is `CheckFailed` unless you pass `allow_hooked = true`. Pass it only when you call the function, never
  when you hook or patch it.
- `resolve_all(&ms)` resolves every name now and says how long it took. Log it once.
- `run_rule(rule)` and `run_rules(rules, n, out)` run your own rules, for names the map does not have.
- `resolve_or_scan(name, pattern)` and `scan(pattern)` fall back to a plain pattern scan; a scan returns a hit only
  when the pattern matches exactly once in `.text`.
- Reflection, by name, from the image: `class_sites("EndEquipWindow")` gives a native class's StaticClass, class
  global, natives table, function list, constructor and vtable; `native(cs, "Name")` a native function's exec;
  `function(cs, "Name")` a function's constructor, cached `UFunction*` global and parameter size;
  `natives_with(names)` and `link_info_with(names)` find a table by names only one class has.
  A class's vtable is its own: most of the game's widgets are `End*` subclasses of the UMG classes (an
  `EndCanvasPanelSlot`, not a `CanvasPanelSlot`), so ask for the class the objects really have.
- Live objects, once the engine runs: `live_find_class`, `live_find_function`, `live_property_offset` (native and
  Blueprint classes), `live_name`. Names compare in full, number suffix included (`Image_68`). The first lookup of a
  class walks the object array; later ones reuse it after checking it again. Every pointer is checked before it is
  read.
- `current_build()` names the Steam and Epic 1.005 exes (by PE header) and says `Unknown` for any other; names resolve
  either way. `translate_steam_rva(rva, expected_pattern)` ports a hard-coded Steam 1.005 code address to the Epic
  1.005 copy; it works on those two builds only. See `docs/PORTING.md`.
- `pattern_at` and `bytes_are` check bytes again just before a write. Nothing in the library writes game memory.
- Two copies of the library in one DLL (yours and one inside a static library you link) must use different
  namespaces: define `REBIRTH_ADDR_NAMESPACE` (for example `/DREBIRTH_ADDR_NAMESPACE=mymod_addr`).

Entry names are listed in `map/rules.json`. `ue.*` are engine names; `game.*` are descriptive names for game code (the
game ships no symbols).

## Tested

- Offline: `lib/Build-Test.ps1` maps the Steam and Epic 1.005 exes into memory with relocations applied and checks
  that every rule gives the known address on both (`/W4 /WX`). It also checks the refusals: a detour jump, a renamed
  class, a corrupted vtable, rules that match nothing or too much, and an exe with an unknown build stamp (all names
  still resolve).
- Across builds: every name resolves, and to the right place, on seven builds: the Steam builds of 2025-01-23
  (launch), 2025-02-03, 2025-02-14, 2025-03-06, 2025-11-04 and 2026-06-03 (1.005), and Epic 1.005. On the older
  builds "the right place" is where independent rules agree (see [docs/RULES.md](docs/RULES.md)), or, for two
  entries, a function read by hand against its 1.005 shape. Four names added in 2.2.0 go through another entry;
  on each build their finds were checked against their 1.005 shape and their calls to entries the rules agree on. Two exceptions, both `NotFound` rather than a wrong
  address: `game.options.MaxMateriaLevels` resolves on 1.005 only (Streamlined Progression's switches first appear
  in that build), and `game.materia.FreeRecordCount` on 1.004 and 1.005 (earlier builds have a differently shaped
  function that we have not confirmed).
- Coverage: 21 names go by the game's registration tables (15 directly, 6 through another such entry), 34 by a
  string (4 through another entry), 45 by a pattern of at most 16 bytes (6 through another entry). The pattern ones
  are the likeliest to need a new rule after a patch.
- Speed: all names in about a quarter of a second on one core (three passes over the image).
- In the game (Steam and Epic 1.005, through a test-only UE4SS mod): every 2.0 name agrees with the known address, and
  the reflection and live lookups agree with UE4SS for seven native classes, twelve Blueprint widget classes and every
  object name. The three names added in 2.1.0 were used in the game by our Mastering Materia mod on Epic 1.005,
  found there by its own longer patterns, which give the same addresses as these rules. The eleven added in 2.2.0
  are the functions our No Popups mod finds and patches in the game on Steam and Epic 1.005, by its own patterns;
  these rules give the same addresses. The five added in 2.3.0 (the Options menu's rows and values) come from an
  offline reading of the exe, for an unreleased mod's Options menu work, and have not been used in the game yet. See
  the changelog for each release.

## Limits

- **A future patch is still a future patch.** The rules hold on every Steam build from launch to 1.005, but a patch can
  still change a function enough that its rule no longer finds it. Then that name returns `NotFound` or `Ambiguous` with a reason, the mod switches that
  feature off, and the rule needs updating. A rule that still ends on one candidate on a changed build is checked for
  its kind, but the library cannot know that the function still means the same thing.
- **Engine layouts are assumed.** The live functions assume Unreal Engine 4.26 object layouts and this game's
  name-pool layout. A wrong layout gives no match, never a bad read.
- **It does not fix other mods.** A DLL with fixed addresses keeps using them until its author switches to names.
- **Struct offsets, vtable slot indices and calling conventions** are yours to check. Rules that pick a vtable slot
  check what the slot's function does (for example, which entry it calls), not its index alone.
- **Hooks from other mods:** it reports them; it can't make two detours on one function cooperate.

## Building the test

```powershell
.\lib\Build-Test.ps1 -SteamExe 'X:\...\End\Binaries\Win64\ff7rebirth_.exe' -EpicExe 'Y:\...\End\Binaries\Win64\ff7rebirth_.exe'
```

It needs Visual Studio 2022 (or its Build Tools) with the C++ workload, and reads the exes from disk; the game does
not run. Writing and checking rules is in [docs/RULES.md](docs/RULES.md).

## What it contains, and what it doesn't

Names, strings, and patterns of at most 16 bytes with relocatable fields wildcarded. No game code, no executables, no
dumps of game data. It reads only the running game's own memory: it does not touch launchers, store DRM, Epic Online
Services or saves.

## Credits and licence

- The FName constructor pattern in the 1.0 map comes from UE4SS's `FName_Constructor.lua`
  ([RE-UE4SS](https://github.com/UE4SS-RE/RE-UE4SS), MIT).
- MIT licence: see [LICENSE](LICENSE).
