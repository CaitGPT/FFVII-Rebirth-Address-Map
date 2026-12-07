"""Check candidate rules (candidates.py) on both 1.005 copies with rule_eval and pick one per entry.

A candidate passes when it gives the oracle RVA on both copies. Among those, strings and rules
scoped to another entry come first, then the function's own bytes, then windows elsewhere;
shorter rules win ties.

Usage: python pick.py CAND_PREFIX [--apply]
Needs lib/build/rule_eval.exe and REBIRTH_STEAM_EXE / REBIRTH_EPIC_EXE. Writes
CAND_PREFIX.picks.json; with --apply also adds the picks to map/rules.json.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
ORDER = ["string", "via-entry", "caller-entry", "via-string", "caller-string", "via-fbytes", "prologue", "body",
         "via-window", "caller-window"]
WHY = {
    "string": "the function that references this string",
    "via-entry": "the global read by that entry's function, at this instruction",
    "caller-entry": "the function that entry's function calls here",
    "via-string": "the global read at this instruction, in the function that references the string",
    "caller-string": "the function called here, in the function that references the string",
    "via-fbytes": "the global read at this instruction, in the function found by its own bytes",
    "prologue": "the function's own first bytes",
    "body": "the function holding these bytes",
    "via-window": "the global read by this instruction",
    "caller-window": "the function called here",
}
IDLE = 0x00000040


def run(exe, txt):
    tool = os.path.join(ROOT, "lib", "build", "rule_eval.exe")
    p = subprocess.run([tool, exe, txt], capture_output=True, text=True, creationflags=IDLE)
    sys.stderr.write(p.stderr)
    out = {}
    for line in p.stdout.splitlines():
        parts = line.split(" ", 3)
        if len(parts) >= 3:
            out[int(parts[0])] = (int(parts[1], 16) if parts[2] == "Ok" else None, " ".join(parts[2:]))
    return out


def main():
    prefix = sys.argv[1]
    meta = json.load(open(prefix + ".json"))
    m = json.load(open(os.path.join(ROOT, "map", "ff7rebirth-1.005.v1.json"), encoding="utf-8"))
    ora = {e["name"]: e for e in m["entries"]}
    res = {w: run(os.environ["REBIRTH_%s_EXE" % w.upper()], prefix + ".txt") for w in ("steam", "epic")}
    passing = {}
    for i, c in enumerate(meta, 1):
        o = ora[c["entry"]]["builds"]
        want = (int(o["steam-1.005"]["rva"], 16), int(o["epic-1.005"]["rva"], 16))
        got = (res["steam"].get(i, (None,))[0], res["epic"].get(i, (None,))[0])
        if got == want:
            passing.setdefault(c["entry"], []).append(c)
    picks = {}
    for name in dict.fromkeys(c["entry"] for c in meta):
        ps = sorted(passing.get(name, []), key=lambda c: (ORDER.index(c["kind"]), len(c["rule"])))
        picks[name] = ps[:4]
        best = ps[0] if ps else None
        print("%-45s %3d pass  %s" % (name, len(ps), best and "%s: %s" % (best["kind"], best["rule"])))
    json.dump(picks, open(prefix + ".picks.json", "w"), indent=1)
    if "--apply" in sys.argv:
        path = os.path.join(ROOT, "map", "rules.json")
        rules = json.load(open(path, encoding="utf-8"))
        have = {e["name"] for e in rules["entries"]}
        for name, ps in picks.items():
            if ps and name not in have:
                rules["entries"].append({"name": name, "kind": ora[name]["kind"], "rule": ps[0]["rule"],
                                         "why": WHY[ps[0]["kind"]]})
        order = [e["name"] for e in m["entries"]]
        rules["entries"].sort(key=lambda e: order.index(e["name"]))
        open(path, "w", newline="\n", encoding="utf-8").write(json.dumps(rules, indent=1) + "\n")
        print("rules.json:", len(rules["entries"]), "entries")


if __name__ == "__main__":
    main()
