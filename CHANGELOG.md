# Changelog

## 2.1.0 (2026-12-08)

- New entries, from our Mastering Materia mod: `game.item.AddItemByKey` (adds a count of the item an FName key names,
  as shops, chests and rewards do; a Materia gets a new copy record), `game.materia.FreeRecordCount` (free Materia
  records; at 0 the game's add removes an unequipped Materia to make room) and `game.options.MaxMateriaLevels`
  (whether Streamlined Progression's Max Materia Levels switch is on). 84 names.
- `game.options.MaxMateriaLevels` resolves on 1.005 only, and `game.materia.FreeRecordCount` on 1.004 and 1.005; on
  older builds they return `NotFound`. Every other name still resolves on all seven builds.
- Sources: `game.save.SaveData` and the async loader entries name the released mods that use them.

## 2.0.1 (2026-12-07)

- `class_sites`: a constructor that copies an argument register between loading its vtable and storing it
  (`mov rcx, rdi`, as `EndChapterSelectMenu`'s does) no longer leaves `vtable` at 0.

## 2.0.0 (2026-12-07)

- Any build: every name is found at runtime by a rule (the game's registration tables, a string, another entry or a
  pattern of at most 16 bytes) instead of a per-build address. The library holds no addresses; the 1.005 ones are
  the test oracle. See `docs/RULES.md`.
- New: reflection by name from the image (`class_sites`, `native`, `function`, `natives_with`, `link_info_with`),
  live lookups once the engine runs (`live_find_class`, `live_find_function`, `live_property_offset`, `live_name`),
  your own rules (`run_rule`, `run_rules`), `resolve_all` with its time, and `REBIRTH_ADDR_NAMESPACE` for two copies
  in one DLL.
- New entries: `ue.FNamePool`, `ue.FNamePool.Get`, `ue.FReply.Handled`.
- The 1.005 address file no longer carries 1.0's portable patterns; nothing read them, and every pattern in this
  release is at most 16 bytes.
- Same API as 1.0 otherwise, so a 1.0 mod builds unchanged. On a build other than the two 1.005 copies, `resolve`
  now finds names instead of returning `UnknownBuild`. `translate_steam_rva` is unchanged and still covers Steam to
  Epic 1.005 only.
- `tools/candidates.py` and `tools/pick.py` write and check rules; `lib/build/rule_eval.exe` runs them.
- Coverage: 81 of 81 names, checked on seven builds (Steam launch 2025-01-23 to 1.005, and Epic 1.005): 21 by
  registration tables, 24 by strings, 36 by patterns of at most 16 bytes; about 250 ms for all of them.
- In the game, on Steam and Epic 1.005 (2026-12-07): 81 of 81 names right in about 240 ms at start; `class_sites`,
  `native`, `function` and the live lookups agree with UE4SS for seven native classes, twelve Blueprint widget classes
  and every object name (141 000+).
- `tools/pick_builds.py` picks rules across builds; `rule_eval EXE --map` resolves the map with kind checks, and
  `rule_eval EXE --class NAME...` prints what `class_sites` finds.
- `class_sites`: a natives table ends at the count its register function gives (the next class's table can follow
  straight on), a short table the compiler unrolled is found too, StaticClass is told apart from other code that
  passes the same name, and an abstract class's vtable is found past a member's `lea` or a zeroed argument.
- Live lookups: names compare in full with their number suffix (`Image_68`), and the new
  `live_name(index, number, ...)` gives them; `live_find_class` refuses a class's default object and remembers the
  classes it found; reads check each memory region once per call.
- The offline test checks that `class_sites` gives each class its own vtable, not a subclass's (`CanvasPanelSlot`
  and `EndCanvasPanelSlot`, `SizeBoxSlot`, `EndImage`).

## 1.0.0 (2026-12-05)

- First release: map of 78 named entries for FINAL FANTASY VII REBIRTH 1.005 (Steam and Epic Games Store), the
  `rebirth_addr` library, its offline test, the matcher and generators, and the porting guide.
