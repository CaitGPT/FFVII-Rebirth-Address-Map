# Porting a mod that hard-codes Steam 1.005 addresses

This is for a native mod written against the Steam copy of 1.005 with fixed RVAs.

**The lasting fix is names.** Ask for every address with `resolve(name)` (or your own rule with `run_rule`, see
[RULES.md](RULES.md)) and the mod works on any build: Steam, Epic, 1.004 and later patches. If the map lacks a name you
need, open an issue with its Steam 1.005 RVA and what it is, or write a rule.

The steps below are the quick bridge: the same mod working on the Epic Games Store copy of 1.005, with no Epic address
written by hand and the Steam path unchanged. They do not help on any other build.

## 1. Tell the copies apart

```cpp
switch (rebirth_addr::current_build()) {
case rebirth_addr::Build::Steam_1_005: /* your existing addresses */ break;
case rebirth_addr::Build::Epic_1_005:  /* translate them (below) */ break;
default: /* not 1.005: only names work here */ break;
}
```

You can keep using your own addresses on Steam, and run the translation there too only as a check.

## 2. Code addresses: `translate_steam_rva`

`translate_steam_rva(rva, expected_pattern)` gives the running copy's address for a Steam code RVA, but only when the
bytes there match `expected_pattern`. The pattern is what your mod expects at that address: whole instructions,
relocatable fields as `??`, at least 3 known bytes.

`tools/expect_patterns.py` writes those patterns for you from the Steam exe. Point it at the blocks of your source
that hold the addresses; every `name = 0xHEX` inside a block is taken, and only RVAs in the Steam `.text` are kept:

```powershell
$env:REBIRTH_STEAM_EXE = 'X:\...\End\Binaries\Win64\ff7rebirth_.exe'
py -3.13 tools\expect_patterns.py src\SteamExpected.inc --block src\Addresses.h "namespace steam105 {" "} // namespace steam105" --follow-calls
```

The output is one `{0xRVA, "PATTERN"},  // name` line per RVA, sorted. Run it again whenever your list of addresses
changes. With `--follow-calls`, an address whose first instruction is a `call`/`jmp rel32` also brings in its target
(see step 4).

At start-up, translate every entry once and refuse to start if any fails:

```cpp
struct Expected { uint32_t rva; const char* pattern; };
static const Expected kExpected[] = {
#include "SteamExpected.inc"
};

for (const auto& e : kExpected) {
    const auto r = rebirth_addr::translate_steam_rva(e.rva, e.pattern);
    if (!r) {
        Log("0x%X: %s (%s)", e.rva, rebirth_addr::status_name(r.status), r.detail);
        return false;  // never fall back to the Steam address on Epic
    }
    // keep {e.rva -> rebirth_addr::rva_of(r.address)} in your own lookup
}
```

There is no call that binds a whole table, so keep your own Steam-to-running lookup.

## 3. Addresses inside an instruction

A patch often uses `site + 1` (a call's rel32) or `site + 5` (the next instruction). Translate the instruction's start
(`site`) and add the same offset. Within a function the map pairs with high confidence, offsets are the same on both
copies. That way you need no pattern for each inner address.

## 4. Patched calls: compare the target, not the bytes

A `call rel32` encodes the distance to its target. Caller and callee can move by different amounts, so the rel32 bytes
of the same call differ between copies. To check a call before replacing it, decode it and compare where it goes:

```cpp
uintptr_t CallTarget(uintptr_t site) {               // E8 xx xx xx xx
    const auto rel = *reinterpret_cast<const int32_t*>(site + 1);
    return site + 5 + rel;
}
// ok when *(uint8_t*)site == 0xE8 && CallTarget(site) == translated address of the Steam target
```

`--follow-calls` in step 2 puts the targets in your table. Keep the bytes you read for your rollback, rather than the
Steam bytes.

## 5. Globals and vtable slots: by name

`translate_steam_rva` covers code only; globals move one by one. Use `resolve("ue.GUObjectArray")` and the other
names in `map/rules.json`. If one you need is missing, open an issue with its Steam RVA and an instruction that reads
it.

For a reflected class, `class_sites("ClassName").vtable` gives its vtable from the class's own constructor; read the
slot you need from it. **Resolve before you write a slot**: rules that read a slot see your pointer afterwards.

## 6. Functions another mod has hooked

`translate_steam_rva` has no `allow_hooked`. A function start that another mod has detoured fails the check, which
switches your mod off on that copy. If you only call such a function, ask for it by name with
`resolve(name, /*allow_hooked=*/true)` instead.

## 7. Log one line

Log the build and the count, for example "Address map: epic-1.005, 40 of 40 Steam 1.005 addresses verified.", and
the first failure if there is one. That line is what a user's report needs.
