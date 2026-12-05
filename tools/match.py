"""Match functions and globals between the Steam and Epic executables.

Each method runs on its own first, so its share can be reported independently, then all are
combined. Inputs are the pickles from features.py. Outputs (into the work folder):
  matches.pkl   steam_begin -> (epic_begin, confidence, methods)
  globals.pkl   steam data RVA -> (epic RVA, votes, conflicts)
  stats.json    the run's numbers

Usage: python match.py WORKDIR
"""
import bisect
import collections
import json
import os
import pickle
import sys

from pe import PE, STEAM, EPIC, low_priority


def load(work, name):
    with open(os.path.join(work, name + ".pkl"), "rb") as fh:
        return pickle.load(fh)["funcs"]


def unique_index(funcs, key):
    c = collections.Counter(key(f) for f in funcs)
    return {key(f): f["begin"] for f in funcs if c[key(f)] == 1 and key(f) is not None}


def match_by_key(S, E, key):
    us, ue = unique_index(S, key), unique_index(E, key)
    return {us[k]: ue[k] for k in us.keys() & ue.keys()}


# --- string anchors ------------------------------------------------------------------------
def read_string(pe, rva):
    """ASCII or UTF-16LE string at rva in .rdata, else None (at least 6 characters)."""
    if pe.section_of(rva) != ".rdata":
        return None
    b = pe.image[rva:rva + 256]
    n = b.find(b"\0")
    if n >= 6 and all(32 <= c < 127 or c in (9, 10, 13) for c in b[:n]):
        return "a:" + b[:n].decode()
    # utf-16
    out = []
    for i in range(0, len(b) - 1, 2):
        lo, hi = b[i], b[i + 1]
        if lo == 0 and hi == 0:
            break
        if hi != 0 or not (32 <= lo < 127 or lo in (9, 10, 13)):
            return None
        out.append(chr(lo))
    if len(out) >= 6:
        return "w:" + "".join(out)
    return None


def string_keys(pe, funcs):
    cache = {}
    keys = {}
    for f in funcs:
        ss = []
        for (_, t, _) in f["datas"]:
            if t not in cache:
                cache[t] = read_string(pe, t)
            if cache[t]:
                ss.append(cache[t])
        keys[f["begin"]] = tuple(ss) if ss else None
    return keys


# --- call graph / data propagation -----------------------------------------------------------
def propagate(seed, S_by, E_by, rounds=20):
    """Extend a function map through call lists of equal length; returns new map and conflicts."""
    m = dict(seed)
    inv = {v: k for k, v in m.items()}
    conflicts = 0
    frontier = list(m.items())
    for _ in range(rounds):
        nxt = []
        for s, e in frontier:
            fs, fe = S_by.get(s), E_by.get(e)
            if not fs or not fe:
                continue
            cs, ce = fs["calls"], fe["calls"]
            pairs = []
            if len(cs) == len(ce):
                pairs += [(a[1], b[1]) for a, b in zip(cs, ce)]
            js, je = fs["jmps"], fe["jmps"]
            if len(js) == len(je):
                pairs += [(a[1], b[1]) for a, b in zip(js, je)]
            for ts, te in pairs:
                if ts not in S_by or te not in E_by:
                    continue
                if ts in m:
                    if m[ts] != te:
                        conflicts += 1
                    continue
                if te in inv:
                    conflicts += 1
                    continue
                m[ts] = te
                inv[te] = ts
                nxt.append((ts, te))
        if not nxt:
            break
        frontier = nxt
    return m, conflicts


def layout_fill(anchors, S_list, E_list, S_by, E_by):
    """Order-preserving fill between consecutive anchors whose gaps hold equally many functions
    of pairwise equal size."""
    s_pos = {b: i for i, b in enumerate(S_list)}
    e_pos = {b: i for i, b in enumerate(E_list)}
    pts = sorted((s_pos[s], e_pos[e]) for s, e in anchors.items())
    # keep a monotone chain only (longest increasing subsequence on epic positions)
    chain = lis(pts)
    out = {}
    for (si, ei), (sj, ej) in zip(chain, chain[1:]):
        if sj - si == ej - ei and sj - si > 1:
            for k in range(1, sj - si):
                s, e = S_list[si + k], E_list[ei + k]
                fs, fe = S_by[s], E_by[e]
                if fs["end"] - fs["begin"] == fe["end"] - fe["begin"]:
                    out[s] = e
    return out, chain


def lis(pts):
    """Longest chain increasing in both coordinates (pts sorted by first)."""
    tails, prev, idx = [], [None] * len(pts), []
    for i, (_, e) in enumerate(pts):
        k = bisect.bisect_left(tails, e)
        if k == len(tails):
            tails.append(e)
            idx.append(i)
        else:
            tails[k] = e
            idx[k] = i
        prev[i] = idx[k - 1] if k else None
    out, i = [], idx[-1] if idx else None
    while i is not None:
        out.append(pts[i])
        i = prev[i]
    return out[::-1]


def main():
    low_priority()
    work = sys.argv[1]
    S, E = load(work, "steam"), load(work, "epic")
    ps, pe_ = PE(STEAM), PE(EPIC)
    S_by = {f["begin"]: f for f in S}
    E_by = {f["begin"]: f for f in E}
    S_list = [f["begin"] for f in S]
    E_list = [f["begin"] for f in E]
    stats = {"functions": {"steam": len(S), "epic": len(E),
                           "steam_primary": sum(not f["chained"] for f in S),
                           "steam_code_bytes": sum(f["end"] - f["begin"] for f in S)}}

    # --- independent methods
    m_exact = match_by_key(S, E, lambda f: f["raw"])
    m_masked = match_by_key(S, E, lambda f: (f["masked"], f["end"] - f["begin"]))
    sk, ek = string_keys(ps, S), string_keys(pe_, E)
    m_str = match_by_key(S, E, lambda f: None)  # placeholder to keep the shape
    us = collections.Counter(v for v in sk.values() if v)
    ue = collections.Counter(v for v in ek.values() if v)
    inv_e = {v: k for k, v in ek.items() if v and ue[v] == 1}
    m_str = {s: inv_e[v] for s, v in sk.items() if v and us[v] == 1 and v in inv_e}
    m_cg_from_str, cg_conf_str = propagate(m_str, S_by, E_by)
    m_layout_from_str, _ = layout_fill(m_str, S_list, E_list, S_by, E_by)

    # --- combined
    seed = dict(m_masked)
    seed_conf = 0
    for s, e in m_str.items():
        if s in seed and seed[s] != e:
            seed_conf += 1
        seed.setdefault(s, e)
    m_cg, cg_conf = propagate(seed, S_by, E_by)
    m_lay, chain = layout_fill(m_cg, S_list, E_list, S_by, E_by)
    combined = dict(m_cg)
    lay_conf = 0
    for s, e in m_lay.items():
        if s in combined and combined[s] != e:
            lay_conf += 1
        combined.setdefault(s, e)
    # a second propagation round from the layout fill
    combined, cg_conf2 = propagate(combined, S_by, E_by)
    # drop any epic function claimed twice
    cnt = collections.Counter(combined.values())
    dup = {s for s, e in combined.items() if cnt[e] > 1}
    for s in dup:
        del combined[s]

    # --- confidence for each final pair
    final = {}
    for s, e in combined.items():
        fs, fe = S_by[s], E_by[e]
        same_masked = fs["masked"] == fe["masked"] and fs["end"] - fs["begin"] == fe["end"] - fe["begin"]
        methods = []
        if m_exact.get(s) == e:
            methods.append("exact")
        if m_masked.get(s) == e:
            methods.append("masked")
        if m_str.get(s) == e:
            methods.append("strings")
        if m_cg.get(s) == e and s not in seed:
            methods.append("callgraph")
        if m_lay.get(s) == e:
            methods.append("layout")
        if not methods:
            methods.append("callgraph")
        if same_masked:
            conf = "high"
        elif fs["end"] - fs["begin"] == fe["end"] - fe["begin"]:
            conf = "medium"
        else:
            conf = "low"
        final[s] = (e, conf, methods)

    # --- byte-identical twins: functions whose masked bytes occur more than once on a copy.
    # Accept a twin pair as high only if it sits at the same delta as the nearest non-twin
    # high pairs on both sides; otherwise the choice between twins is ambiguous.
    sc = collections.Counter((f["masked"], f["end"] - f["begin"]) for f in S)
    ec = collections.Counter((f["masked"], f["end"] - f["begin"]) for f in E)
    is_twin = lambda s: sc[(S_by[s]["masked"], S_by[s]["end"] - s)] > 1 or         ec[(S_by[s]["masked"], S_by[s]["end"] - s)] > 1
    order = sorted(final)
    anchors_ = [s for s in order if final[s][1] == "high" and not is_twin(s)]
    twins_total = twins_ambiguous = 0
    for s in order:
        e, conf, methods = final[s]
        if conf != "high" or not is_twin(s):
            continue
        twins_total += 1
        i = bisect.bisect_left(anchors_, s)
        lo = anchors_[i - 1] if i else None
        hi = anchors_[i] if i < len(anchors_) else None
        dl = final[lo][0] - lo if lo is not None else None
        dh = final[hi][0] - hi if hi is not None else None
        if (e - s) not in (dl, dh) or dl != dh:
            twins_ambiguous += 1
            final[s] = (e, "medium", methods + ["twin-ambiguous"])
    stats["twins"] = {"high_pairs_in_twin_groups": twins_total, "ambiguous_downgraded": twins_ambiguous}

    # --- deltas and runs (steam order)
    pairs = sorted((s, e) for s, (e, c, _) in final.items() if c == "high")
    runs = []
    for s, e in pairs:
        d = e - s
        if runs and runs[-1][2] == d:
            runs[-1][1] = s
            runs[-1][3] += 1
        else:
            runs.append([s, s, d, 1])
    big_runs = [r for r in runs if r[3] >= 20]

    # --- globals by rip-relative operand votes from high pairs with aligned data lists
    votes = collections.defaultdict(collections.Counter)
    for s, (e, c, _) in final.items():
        if c != "high":
            continue
        ds, de = S_by[s]["datas"], E_by[e]["datas"]
        if len(ds) != len(de):
            continue
        for a, b in zip(ds, de):
            if a[0] == b[0] and a[2] == b[2]:
                votes[a[1]][b[1]] += 1
    gmap = {}
    for t, c in votes.items():
        (best, n), = c.most_common(1)
        gmap[t] = (best, n, sum(c.values()) - n)

    # --- leaf functions (no .pdata entry): call and tail-jump targets of high pairs with aligned lists
    lvotes = collections.defaultdict(collections.Counter)
    for s, (e, c, _) in final.items():
        if c != "high":
            continue
        for key in ("calls", "jmps"):
            cs, ce = S_by[s][key], E_by[e][key]
            if len(cs) != len(ce):
                continue
            for a, b in zip(cs, ce):
                if a[0] == b[0] and a[1] not in S_by:
                    lvotes[a[1]][b[1]] += 1
    lmap = {}
    for t, c in lvotes.items():
        (best, n), = c.most_common(1)
        lmap[t] = (best, n, sum(c.values()) - n)
    with open(os.path.join(work, "leafs.pkl"), "wb") as fh:
        pickle.dump(lmap, fh)
    stats["leafs"] = {"n": len(lmap), "unanimous": sum(1 for v in lmap.values() if v[2] == 0)}

    def share(m, weight=False):
        if weight:
            return sum(S_by[s]["end"] - s for s in m) / stats["functions"]["steam_code_bytes"]
        return len(m) / len(S)

    stats["methods_independent"] = {
        "exact_bytes": {"n": len(m_exact), "share": share(m_exact), "byte_share": share(m_exact, True)},
        "masked_bytes": {"n": len(m_masked), "share": share(m_masked), "byte_share": share(m_masked, True)},
        "string_anchors": {"n": len(m_str), "share": share(m_str), "byte_share": share(m_str, True)},
        "strings_then_callgraph": {"n": len(m_cg_from_str), "share": share(m_cg_from_str),
                                   "byte_share": share(m_cg_from_str, True), "conflicts": cg_conf_str},
        "strings_then_layout": {"n": len(m_layout_from_str) + len(m_str),
                                "share": (len(m_layout_from_str) + len(m_str)) / len(S)},
    }
    # agreement between independent methods
    def agree(a, b):
        common = a.keys() & b.keys()
        return {"common": len(common), "disagree": sum(a[k] != b[k] for k in common)}
    stats["agreement"] = {
        "masked_vs_strings": agree(m_masked, m_str),
        "masked_vs_strings_callgraph": agree(m_masked, m_cg_from_str),
        "masked_vs_strings_layout": agree(m_masked, m_layout_from_str),
    }
    conf_counts = collections.Counter(c for (_, c, _) in final.values())
    stats["combined"] = {
        "n": len(final), "share": len(final) / len(S),
        "byte_share": sum(S_by[s]["end"] - s for s in final) / stats["functions"]["steam_code_bytes"],
        "by_confidence": dict(conf_counts),
        "high_share": conf_counts["high"] / len(S),
        "high_byte_share": sum(S_by[s]["end"] - s for s, v in final.items() if v[1] == "high")
                           / stats["functions"]["steam_code_bytes"],
        "conflicts": {"seed": seed_conf, "callgraph": cg_conf, "layout": lay_conf, "callgraph2": cg_conf2,
                      "epic_claimed_twice_dropped": len(dup)},
        "first_method": dict(collections.Counter(v[2][0] for v in final.values())),
    }
    stats["delta_runs"] = {"runs": len(runs), "runs_ge20": len(big_runs),
                           "runs_ge20_list": [[hex(a), hex(b), hex(d) if d >= 0 else "-" + hex(-d), n]
                                              for a, b, d, n in big_runs]}
    stats["globals"] = {"n": len(gmap), "unanimous": sum(1 for v in gmap.values() if v[2] == 0)}

    with open(os.path.join(work, "matches.pkl"), "wb") as fh:
        pickle.dump(final, fh)
    with open(os.path.join(work, "globals.pkl"), "wb") as fh:
        pickle.dump(gmap, fh)
    with open(os.path.join(work, "stats.json"), "w") as fh:
        json.dump(stats, fh, indent=1)
    print(json.dumps({k: v for k, v in stats.items() if k != "delta_runs"}, indent=1))
    print("delta runs", stats["delta_runs"]["runs"], ">=20:", stats["delta_runs"]["runs_ge20"])


if __name__ == "__main__":
    main()
