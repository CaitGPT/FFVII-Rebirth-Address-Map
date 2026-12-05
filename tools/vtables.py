"""Check the data map on vtables: every .rdata run of relocated pointers into function starts
(a vtable shape) whose start the globals map covers is compared slot by slot.

Usage: python vtables.py WORKDIR
"""
import json
import os
import pickle
import struct
import sys

import numpy as np

from pe import PE, STEAM, EPIC, low_priority


def tables(pe, starts):
    r = pe.sec(".rdata")
    rel = pe.relocs()
    rel = rel[(rel >= r["vaddr"]) & (rel < r["vaddr"] + r["vsize"])]
    img = pe.image
    base = pe.image_base
    out, cur = [], []
    prev = None
    for a in rel.tolist():
        v = struct.unpack_from("<Q", img, a)[0] - base
        ok = v in starts
        if ok and prev is not None and a == prev + 8 and cur:
            cur.append((a, v))
        else:
            if len(cur) >= 3:
                out.append(cur)
            cur = [(a, v)] if ok else []
        prev = a
    if len(cur) >= 3:
        out.append(cur)
    return out


def main():
    low_priority()
    work = sys.argv[1]
    s, e = PE(STEAM), PE(EPIC)
    m = pickle.load(open(os.path.join(work, "matches.pkl"), "rb"))
    g = pickle.load(open(os.path.join(work, "globals.pkl"), "rb"))
    s_starts = set(int(x) for x in s.pdata()[:, 0])
    ts = []
    # split each pointer run wherever code references an address inside it: without RTTI the
    # vtables sit back to back, and each referenced address starts a vtable of its own
    for t in tables(s, s_starts):
        cur = []
        for a, v in t:
            if a in g and cur:
                ts.append(cur)
                cur = []
            cur.append((a, v))
        ts.append(cur)
    S = {f["begin"]: f for f in pickle.load(open(os.path.join(work, "steam.pkl"), "rb"))["funcs"]}
    E = {f["begin"]: f for f in pickle.load(open(os.path.join(work, "epic.pkl"), "rb"))["funcs"]}
    slot_twin = slot_not_func = 0
    twin_fix = []
    checked = slots = slot_ok = slot_unmapped = tables_all_ok = 0
    for t in ts:
        a0 = t[0][0]
        if a0 not in g or g[a0][2]:
            continue
        ea = g[a0][0]
        checked += 1
        all_ok = True
        for k, (a, v) in enumerate(t):
            ev = struct.unpack_from("<Q", e.image, ea + 8 * k)[0] - e.image_base
            slots += 1
            if v not in m:
                slot_unmapped += 1
                continue
            if m[v][0] == ev:
                slot_ok += 1
            else:
                all_ok = False
                fs, fe = S.get(v), E.get(ev)
                if fs and fe and fs["masked"] == fe["masked"] and fs["end"] - v == fe["end"] - ev:
                    slot_twin += 1
                    twin_fix.append((v, ev, m[v][1]))
                elif fe is None:
                    slot_not_func += 1
        tables_all_ok += all_ok
    res = {"steam_vtable_like_arrays": len(ts), "start_mapped_by_globals": checked,
           "slots": slots, "slots_agree": slot_ok, "slots_function_unmapped": slot_unmapped,
           "arrays_all_slots_agree": tables_all_ok,
           "disagreeing_slots_where_epic_slot_is_a_byte_identical_twin": slot_twin,
           "disagreeing_slots_where_epic_slot_is_not_a_function_start": slot_not_func}
    res["twin_conflicts_by_current_confidence"] = {c: sum(1 for x in twin_fix if x[2] == c) for c in ("high", "medium", "low")}
    pickle.dump(twin_fix, open(os.path.join(work, "vt_twins.pkl"), "wb"))
    print(json.dumps(res, indent=1))
    json.dump(res, open(os.path.join(work, "vtables.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
