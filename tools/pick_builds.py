r"""Pick rules that hold on as many builds as possible (candidates.py --all, then this).

Each candidate rule (and each entry's current rule) runs on every exe given. Only candidates that give the 1.005
oracle address on both 1.005 copies vote. On an older build, an entry's address is taken as the one its voters agree
on: the most voters, from at least two kinds of rule (a string, a caller, the function's own bytes...), with at least
three times the votes of any other address. Then each entry gets the candidate that finds that address on the most
builds and never a different one; ties go to the sturdier kind, then the shorter rule.

    python pick_builds.py CAND_PREFIX OUT.json NAME=EXE [NAME=EXE ...] [--apply]

NAME=EXE pairs must include steam-1.005 and epic-1.005 (the oracle builds). Writes OUT.json: per entry the agreed
address on each build, the pick and the builds it covers. With --apply, puts the picks in map/rules.json (an entry
keeps its current rule unless the pick covers more builds).
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
ORDER = ["current", "string", "via-entry", "caller-entry", "via-string", "caller-string", "via-fbytes", "prologue",
         "body", "via-window", "caller-window"]
IDLE = 0x00000040
sys.path.insert(0, HERE)
from pick import WHY  # noqa: E402


def family(kind):
    return {"string": "string", "prologue": "bytes", "body": "bytes", "current": "current"}.get(
        kind, kind.split("-")[0] + "-" + kind.split("-")[-1] if "-" in kind else kind)


def run(exe, txt):
    tool = os.path.join(ROOT, "lib", "build", "rule_eval.exe")
    p = subprocess.run([tool, exe, txt], capture_output=True, text=True, creationflags=IDLE)
    out = {}
    for line in p.stdout.splitlines():
        m = re.match(r"^(\d+) (\S+) (\S+)", line)
        if m:
            out[int(m.group(1))] = int(m.group(2), 16) if m.group(3) == "Ok" else None
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    apply = "--apply" in sys.argv
    prefix, out_path = args[0], args[1]
    exes = dict(a.split("=", 1) for a in args[2:])
    meta = json.load(open(prefix + ".json", encoding="utf-8"))
    rules_path = os.path.join(ROOT, "map", "rules.json")
    rules = json.load(open(rules_path, encoding="utf-8"))
    current = {e["name"]: e for e in rules["entries"]}
    meta = [{"entry": n, "kind": "current", "rule": e["rule"]} for n, e in current.items()] + meta
    txt = prefix + ".all.txt"
    with open(txt, "w", newline="\n") as f:
        f.write("\n".join(m["rule"] for m in meta) + "\n")
    # results are cached per build for the same rule list (rerun after a library rebuild: delete the cache)
    cache_path = prefix + ".results.json"
    cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
    key = hashlib.sha256("\n".join(m["rule"] for m in meta).encode()).hexdigest()
    res = {}
    for b, exe in exes.items():
        c = cache.get(b)
        if c and c["key"] == key and c["exe"] == exe:
            res[b] = {int(k): v for k, v in c["res"].items()}
        else:
            res[b] = run(exe, txt)
            cache[b] = {"key": key, "exe": exe, "res": res[b]}
        print("ran", b, sum(v is not None for v in res[b].values()), "of", len(meta), file=sys.stderr, flush=True)
    json.dump(cache, open(cache_path, "w"))
    oracle = {e["name"]: e for e in json.load(open(os.path.join(ROOT, "map", "ff7rebirth-1.005.v1.json"),
                                                   encoding="utf-8"))["entries"]}
    def by_name(name, depth=0):
        """The rule finds a registered class by its name and reads a table by name from there (no slot
        index, no byte window), so whatever it finds uniquely is the named thing."""
        r = current.get(name, {}).get("rule", "")
        steps = r.split("|")
        if any(s.startswith(("Y", "P")) for s in steps):
            return False
        if steps[0].startswith("W") and "|R|-3|?48 8D 15|F" in r:
            return True
        return steps[0].startswith("E") and depth < 5 and by_name(steps[0][1:], depth + 1)

    # entries agreed per build in an earlier run (--firm=REPORT.json), for rules that check a call to them
    firm = {}
    for a in sys.argv[1:]:
        if a.startswith("--firm="):
            for n, r in json.load(open(a[7:])).items():
                firm[n] = set(r["current"]["covers"])  # where the built-in rule gives the agreed address
    by_entry = collections.defaultdict(list)
    for i, m in enumerate(meta, 1):
        by_entry[m["entry"]].append((i, m))
    report = {}
    for name, cands in by_entry.items():
        truth = {b: int(oracle[name]["builds"][b]["rva"], 16) for b in ("steam-1.005", "epic-1.005")}
        voters = [(i, m) for i, m in cands if all(res[b].get(i) == truth[b] for b in truth)]
        agreed = dict(truth)
        tally = {}
        for b in exes:
            if b in truth:
                continue
            votes = collections.defaultdict(set)
            fams = collections.defaultdict(set)
            for i, m in voters:
                v = res[b].get(i)
                if v is not None:
                    votes[v].add(i)
                    fams[v].add(family(m["kind"]))
            ranked = sorted(votes, key=lambda v: -len(votes[v]))
            tally[b] = [(hex(v), len(votes[v]), sorted(fams[v])) for v in ranked[:3]]
            if not ranked:
                continue
            top = ranked[0]
            n, second = len(votes[top]), (len(votes[ranked[1]]) if len(ranked) > 1 else 0)
            # two kinds of rule agreeing, or many windows of one kind (different parts of the same
            # function), well ahead of any other address
            if (len(fams[top]) >= 2 and n >= 2 and n >= 3 * second) or (n >= 5 and n >= 5 * second):
                agreed[b] = top
        if by_name(name):  # the rule names the class and the function: a unique hit is the thing itself
            cur_i = next(i for i, m in cands if m["kind"] == "current")
            for b in exes:
                if b not in agreed and res[b].get(cur_i) is not None:
                    agreed[b] = res[b][cur_i]
        # A rule that checks a call to or from an entry already agreed on that build (X, Z, =), and
        # starts from nothing but such entries or its own pattern, confirms what it finds there.
        for b in exes:
            if b in agreed:
                continue
            found = set()
            for i, m in voters:
                steps = m["rule"].split("|")
                refs = [s[1:] for s in steps if s[:1] in "EXZ=" and s[:1] != "" and len(s) > 1 and
                        not s.startswith(("E8", "E9"))]
                checks = [s for s in steps if s[:1] in "XZ="]
                if checks and refs and all(b in firm.get(r, ()) for r in refs) and res[b].get(i) is not None:
                    found.add(res[b][i])
            if len(found) == 1:
                agreed[b] = found.pop()
                tally.setdefault(b, []).append(("checked by a call to an agreed entry",))
        best = None
        for i, m in voters:
            wrong = [b for b in exes if res[b].get(i) is not None and b in agreed and res[b][i] != agreed[b]]
            unknown_hit = [b for b in exes if res[b].get(i) is not None and b not in agreed]
            if wrong or unknown_hit:
                continue
            covered = [b for b in exes if b in agreed and res[b].get(i) == agreed[b]]
            key = (-len(covered), ORDER.index(m["kind"]) if m["kind"] in ORDER else len(ORDER), len(m["rule"]))
            if best is None or key < best[0]:
                best = (key, m, covered)
        cur_i = next(i for i, m in cands if m["kind"] == "current") if name in current else None
        cur_cov = [b for b in exes if cur_i and b in agreed and res[b].get(cur_i) == agreed[b]]
        cur_wrong = [b for b in exes if cur_i and res[b].get(cur_i) is not None and res[b].get(cur_i) != agreed.get(b)]
        report[name] = {
            "agreed": {b: hex(v) for b, v in agreed.items()},
            "voters": len(voters),
            "tally": {b: t for b, t in tally.items() if b not in agreed},
            "current": {"rule": current[name]["rule"] if name in current else None, "covers": cur_cov,
                        "wrong_or_unconfirmed": cur_wrong},
            "pick": {"rule": best[1]["rule"], "kind": best[1]["kind"], "covers": best[2]} if best else None,
        }
        p = report[name]["pick"]
        print(f"{name:58} agreed {len(agreed)}/{len(exes)}  current {len(cur_cov)}{'!' if cur_wrong else ''}  "
              f"pick {len(p['covers']) if p else '-'} {p['kind'] if p else ''}")
    json.dump(report, open(out_path, "w"), indent=1)
    if apply:
        n = 0
        for e in rules["entries"]:
            r = report.get(e["name"])
            if not r or not r["pick"] or r["pick"]["kind"] == "current":
                continue
            if len(r["pick"]["covers"]) > len(r["current"]["covers"]) or r["current"]["wrong_or_unconfirmed"]:
                e["rule"] = r["pick"]["rule"]
                e["why"] = WHY.get(r["pick"]["kind"], r["pick"]["kind"])
                n += 1
        with open(rules_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(rules, f, indent=1, ensure_ascii=False)
            f.write("\n")
        print("applied", n, file=sys.stderr)


if __name__ == "__main__":
    main()
