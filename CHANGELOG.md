# Changelog

## 2.3.0 (2026-12-10)

- New entries: the Options menu's functions, found for an unreleased mod's Options menu work (an offline reading of
  the Steam 1.005 exe). No mod has used them in the game yet. 100 names.
  - `game.options.Menu.NativeConstruct`: the Options menu's `NativeConstruct` (in `EndNewOptionsMenu`'s vtable), which
    fills the menu's `_OptionItems` with the rows added in native code (Inactive Audio Playback, Song Volume and
    others) each time the menu opens.
  - `game.options.Menu.GetRowValue`: a row's current value (menu, tab, row index), as the list shows it.
  - `game.options.Menu.SetValue`: sets one option (menu, `EOptionCategory`, value) in a copy of the option store and
    writes the copy back; an unknown category changes nothing.
  - `game.options.WriteStore`: copies 0x800 bytes into the game's option store.
  - `game.options.Menu.ApplyChoice`: applies the choice picked in a row's popup (menu, choice index) through
    `SetValue`, then closes the popup.
- All five resolve on all seven builds. Their rules were picked across builds, and on each build the finds were
  also checked by their calls: `ApplyChoice` calls `SetValue`, `SetValue` and `NativeConstruct` call `WriteStore`,
  the `OnOptionListSetupItem` and `OnSelectListPressedItem` natives reach `GetRowValue` and `ApplyChoice`, and
  `NativeConstruct` is in `EndNewOptionsMenu`'s vtable (slot 101 on 1.005, 100 on the older builds).

## 2.2.0 (2026-12-09)

- New entries, from our No Popups mod (1.1.0), which finds and patches these functions in the game on Steam and Epic
  1.005. 95 names.
  - Player control: `game.input.AddLock` and `game.input.RemoveLock` (a control lock by id, under an owner; the
    remove has no guard, so a remove without its add underflows the lock count), and `game.input.SetBlockBit` (sets
    one bit of a block mask; the Intel results presenter sets bit 3, which holds the player in place).
  - Results cards: `game.ui.UiManager.Get` (the UI object the cards go through; the name is ours and uncertain),
    `game.ui.ShowProgressResults` and `game.ui.ShowCompletedResults`.
  - Intel: `game.intel.ResultsPresenter` (the step that locks the player, sets block bit 3 and shows the Results
    cards), `game.intel.LockPlayerForResults` (its lock helper: locks 0x3F and 0x18), and
    `game.intel.HubBattleEndAddLocks` / `game.intel.HubBattleEndRemoveLocks` (locks 0x10 and 0x18 at an Intel hub's
    battle end, the hold of about 15 seconds).
  - Battle: `game.battle.VictoryPose` (the battle-end victory pose routine).
- All eleven resolve on all seven builds. Seven rules were picked across builds; the other four go through
  `game.intel.ResultsPresenter`, `game.input.AddLock` or `game.input.RemoveLock`.
- No Popups' name-pool getter was already in the map as `ue.FNamePool.Get` (and the pool as `ue.FNamePool`).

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
