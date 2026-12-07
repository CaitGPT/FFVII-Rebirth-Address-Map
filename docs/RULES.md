# Rules

Every name in the map has a rule: a short program that finds the address in the running exe from things a patch
is unlikely to change. The rules live in `map/rules.json`; `tools/gen_rules.py` checks them and writes
`lib/src/rebirth_addr_rules.inc`. You can also run your own with `run_rule` / `run_rules`.

A rule is a list of steps separated by `|`. It works on a set of candidate addresses (RVAs in the exe image). The
first step makes the set; each later step filters it, moves each candidate, or replaces it. The rule succeeds when
exactly one candidate is left at the end. No candidate gives `NotFound` (the detail names the step that emptied the
set); more than one gives `Ambiguous`. Then the kind check runs (below), and only then does the name get an address.

## Example

```
WEndEquipWindow|R|-3|?48 8D 15|F|I48 8B 05|@3
```

1. `WEndEquipWindow`: the UTF-16 string `EndEquipWindow` in `.rdata` (the name the class registers).
2. `R`: every instruction in `.text` that references it, rip-relative. The cursor is on the 4-byte displacement.
3. `-3`, `?48 8D 15`: back to the instruction start, and keep only `lea rdx, [rip+...]` (the name passed as the
   second argument).
4. `F`: the function holding it (StaticClass of that class).
5. `I48 8B 05`: the first `mov rax, [rip+...]` from there on.
6. `@3`: decode the displacement at +3: the class global it reads.

## Steps

A rule starts with one source step (`S`, `W`, `P` or `E`), and only the first step is a source.

| Step | Meaning |
| --- | --- |
| `S<text>` | ASCII string `text` followed by a NUL, anywhere in `.rdata` |
| `W<text>` | UTF-16 string `text` followed by a NUL, 2-aligned, in `.rdata` |
| `P<pattern>` | every match of the pattern in `.text` |
| `E<entry>` | the address another map entry resolved to (that entry must resolve first) |
| `R` / `R1` | every place in `.text` that references a candidate: a rip-relative operand or an `E8`/`E9` rel32. The new candidate is the displacement's position. `R` assumes the instruction ends right after the displacement; `R1` finds instructions that end one byte later (`cmp byte ptr [rip+x], imm8`) |
| `Q` | every 8-aligned pointer in `.rdata` to a candidate (tables, vtables, registration parameters) |
| `F` | the function holding the candidate, by `.pdata`; split-off fragments count as their parent |
| `I<pattern>` | the first match at or after the candidate, up to the end of its `.pdata` entry |
| `J<pattern>` | every match anywhere in the function holding the candidate, fragments included |
| `+n` / `-n` | add or subtract a hex offset |
| `@k` / `@k,e` | the target of the rel32 at candidate + k (for an instruction ending at k + 4, or k + 4 + e) |
| `*` | the pointer stored at the candidate |
| `?<pattern>` / `!<pattern>` | keep candidates where the pattern does / does not match |
| `Tt` / `Tr` / `Td` | keep candidates in `.text` / `.rdata` / `.data` |
| `Kn<name>` | in a natives table starting at the candidate (`{const char* name, exec}` pairs), the pair named `name` |
| `Kf<name>` | in a link-info table (`{constructor, const char* name}` pairs), the pair named `name` |
| `N` | keep candidates where a natives table starts |
| `1` / `L` | keep the lowest / highest candidate |
| `C` | the direct calls in the function at the candidate: each `E8` whose target is a function start |
| `Ya,b` | the code pointers in table slots a to b - 1 (hex) from the candidate (a vtable's slots) |
| `X<entry>` | keep functions that call that entry directly |
| `Z<entry>` | keep `E8` call sites whose target is that entry |
| `=<entry>` | keep the candidate equal to that entry (a cross-check) |
| `Vo=v` / `Vo=v/s` | keep candidates where the s-byte value (1, 2, 4 or 8; default 4) at candidate + o is v |
| `V@k+o=v[/s]` | the same, read at o from the target of the rel32 at candidate + k (the candidate stays where it is) |

Numbers are hex, without `0x`. Patterns are bytes in hex separated by spaces; `??` is any byte, and `XX&MM` matches
when the byte ANDed with mask `MM` equals `XX` (for example `48 8D 05&C7` is a `lea` to any register). A pattern has
at most 16 bytes, and one that scans the whole of `.text` (`P`) needs two known bytes in a row.

## Kinds

Whatever its rule, an entry must also pass the check for its kind:

- `func`: the start of a function (a `.pdata` entry that is not a fragment, or a leaf after padding or a return).
  A function that starts with a jump (another mod's detour) is `CheckFailed` unless you ask with `allow_hooked`.
- `code`: inside `.text`.
- `data`: inside `.data`.
- `rdata`: inside `.rdata`, and its first pointer points into `.text` or `.rdata` (a vtable, a natives table).

## What a good rule leans on

In order of preference:

1. **The game's registration tables.** Every reflected class registers its UTF-16 name, its natives table
   (`{name, exec}`), its functions (`{constructor, name}` with a parameter size) and its constructor, which stores
   the vtable. These are names: a patch that keeps the class keeps them. `V28=10/8` after the function parameters
   checks a function's parameter size, so a function with the same name but other parameters is refused.
2. **Strings** a function uses (log text, asset paths, console variable names).
3. **Another entry**: a call from or to it, or the global it reads.
4. **A short pattern** inside the function, at most 16 bytes, with addresses and branch offsets wildcarded.

A vtable slot index (`Y`) is a weak lean: on older builds of this game the Equipment window's key handler sat in a
different slot. Check the slot's function (what it calls) or prefer another way in.

## Making rules

`tools/candidates.py` writes candidate rules (strings, the function's own bytes, windows around a call or a read,
the same scoped to a string or an entry; for a global, up to 40 of the places that read it). `--all` writes them for
entries that already have a rule too.

`tools/pick_builds.py` runs every candidate, and every current rule, on as many exes as you give it, with
`lib/build/rule_eval.exe`. Only candidates exact on both 1.005 copies vote. On another build an entry's address is
the one they agree on: two kinds of rule, or five or more windows of one kind, well ahead of any other address. A rule
that names a registered class and reads a table by name counts on its own, and so does one that checks a call to an
entry already agreed on that build. Each entry keeps the candidate that finds the agreed address on the most builds
and never a different one. `tools/pick.py` is the two-copy version.

`tools/gen_rules.py --check` runs every rule with the Python reference interpreter (`tools/rules.py`) against the
1.005 addresses in `map/ff7rebirth-1.005.v1.json`.

`rule_eval EXE FILE` runs every line of FILE as one batch and prints each result; it is the quickest way to try a
rule by hand. `rule_eval EXE --map` resolves the map's own names through `resolve`, kind checks included.
