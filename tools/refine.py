"""Second pass over matches.pkl after vtables.py:

1. Twin tie-break by vtables: where a Steam vtable slot and its Epic counterpart point to
   byte-identical functions that the function map paired differently, follow the vtable
   (structural evidence), swapping the two Epic twins if both are taken.
2. Target consistency: every pair's call/jump targets and RIP data targets are translated through
   the maps; a high pair with any target that disagrees is downgraded to medium.

Updates matches.pkl and adds a "refine" section to stats.json.

Usage: python refine.py WORKDIR
"""
import collections
import json
import os
import pickle
import sys

from pe import low_priority


def main():
    low_priority()
    work = sys.argv[1]
    P = lambda n: os.path.join(work, n)
    m = pickle.load(open(P("matches.pkl"), "rb"))
    g = pickle.load(open(P("globals.pkl"), "rb"))
    S = {f["begin"]: f for f in pickle.load(open(P("steam.pkl"), "rb"))["funcs"]}
    E = {f["begin"]: f for f in pickle.load(open(P("epic.pkl"), "rb"))["funcs"]}
    tw = pickle.load(open(P("vt_twins.pkl"), "rb"))

    def tc(s, e):
        fs, fe = S[s], E[e]
        ok = bad = 0
        for A, B in ((fs["calls"], fe["calls"]), (fs["jmps"], fe["jmps"]), (fs["datas"], fe["datas"])):
            if len(A) != len(B):
                return None
        for A, B in ((fs["calls"], fe["calls"]), (fs["jmps"], fe["jmps"])):
            for a, b in zip(A, B):
                if a[1] in m:
                    ok, bad = (ok + 1, bad) if m[a[1]][0] == b[1] else (ok, bad + 1)
        for a, b in zip(fs["datas"], fe["datas"]):
            if a[1] in g and g[a[1]][2] == 0:
                ok, bad = (ok + 1, bad) if g[a[1]][0] == b[1] else (ok, bad + 1)
        return ok, bad

    # Twin evidence from vtables is recorded but NOT applied: swapping made vtable agreement
    # worse, because different vtables reference different copies of the same identical code.
    swapped = 0
    skipped = len(tw)

    # Truly identical copies: same masked bytes and the same raw call/data targets, more than once
    # in the Steam image. One address cannot stand for "the function" here.
    key = lambda f: (f["masked"], f["end"] - f["begin"], tuple(t for _, t in f["calls"]),
                     tuple(t for _, t in f["jmps"]), tuple(t for _, t, _ in f["datas"]))
    kc = collections.Counter(key(f) for f in S.values())
    identical = 0
    for s, (e, conf, methods) in list(m.items()):
        if kc[key(S[s])] > 1:
            identical += 1
            if "identical-copy" not in methods:
                m[s] = (e, conf, methods + ["identical-copy"])

    cons = collections.Counter()
    downgraded = 0
    for s, (e, conf, methods) in list(m.items()):
        r = tc(s, e)
        if r is None:
            cons[conf, "lists differ"] += 1
        elif r[1]:
            cons[conf, "some target disagrees"] += 1
            if conf == "high":
                m[s] = (e, "medium", methods + ["target-mismatch"])
                downgraded += 1
        elif r[0]:
            cons[conf, "all mapped targets agree"] += 1
        else:
            cons[conf, "no mapped targets"] += 1

    pickle.dump(m, open(P("matches.pkl"), "wb"))
    stats = json.load(open(P("stats.json")))
    n = stats["functions"]["steam"]
    code = stats["functions"]["steam_code_bytes"]
    by = collections.Counter(v[1] for v in m.values())
    stats["refine"] = {
        "vtable_twin_reassigned": swapped, "vtable_twin_evidence_not_applied": skipped,
        "pairs_that_are_identical_copies": identical,
        "target_consistency_before_downgrade": {"%s/%s" % k: c for k, c in cons.items()},
        "downgraded_target_mismatch": downgraded,
        "final_by_confidence": dict(by),
        "final_high_share": by["high"] / n,
        "final_high_byte_share": sum(S[s]["end"] - s for s, v in m.items() if v[1] == "high") / code,
        "final_matched_share": len(m) / n,
        "unmatched": n - len(m),
    }
    json.dump(stats, open(P("stats.json"), "w"), indent=1)
    print(json.dumps(stats["refine"], indent=1))


if __name__ == "__main__":
    main()
