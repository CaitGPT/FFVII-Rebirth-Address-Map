"""Build the v1 map from data/catalog.json.

Every entry is mapped Steam -> Epic and must come out high confidence (and not an identical
copy) or the build fails. For each build it records:
  func/code  the RVA and a check pattern (whole instructions, <= 16 bytes, relocatables ??)
  data       the RVA and the instruction that references it (RVA, length, displacement offset,
             check pattern), so the library verifies the global through code
  rdata      the RVA and the RVA its first pointer points at (checked after relocation)
Functions also get a portable pattern: grown until it matches exactly once in .text of both
copies, at the right place.

Outputs map/ff7rebirth-1.005.v1.json and lib/src/rebirth_addr_map.inc.

Usage: python map_v1.py WORKDIR
"""
import json
import os
import pickle
import re
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from addrmap import AddrMap
from patterns import masked_tokens, to_text
from pe import low_priority

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
BUILDS = ("steam-1.005", "epic-1.005")
_md = Cs(CS_ARCH_X86, CS_MODE_64)
_md.detail = True


def insn_at(pe, rva):
    ins = next(_md.disasm(pe.image[rva:rva + 16], rva), None)
    if ins is None:
        raise ValueError("no instruction at %#x" % rva)
    return ins


def rip_target(pe, rva):
    """(target, length, disp_at) of the RIP-relative instruction at rva."""
    ins = insn_at(pe, rva)
    if "rip" not in ins.op_str or ins.disp_size != 4:
        raise ValueError("instruction at %#x is not RIP-relative: %s %s" % (rva, ins.mnemonic, ins.op_str))
    d = int.from_bytes(ins.bytes[ins.disp_offset:ins.disp_offset + 4], "little", signed=True)
    return rva + ins.size + d, ins.size, ins.disp_offset


class Scanner:
    def __init__(self, pe):
        t = pe.sec(".text")
        self.base = t["vaddr"]
        self.blob = pe.image[t["vaddr"]:t["vaddr"] + t["vsize"]]

    def hits(self, toks, limit=2):
        rx = re.compile(b"".join(b"." if t is None else re.escape(bytes([t])) for t in toks), re.S)
        out = []
        for m in rx.finditer(self.blob):
            out.append(self.base + m.start())
            if len(out) >= limit:
                break
        return out


def portable_pattern(am, scans, s_rva, e_rva, max_len):
    for n in (24, 32, 40, 48, 64, 80, 96):
        n = min(n, max_len)
        ts = masked_tokens(am.s, s_rva, n, stop_at_ret=False)
        te = masked_tokens(am.e, e_rva, n, stop_at_ret=False)
        if ts != te or len(ts) < 12:
            return None
        hs, he = scans[0].hits(ts), scans[1].hits(te)
        if hs == [s_rva] and he == [e_rva]:
            return to_text(ts)
        if n >= max_len:
            return None
    return None


def main():
    low_priority()
    work = sys.argv[1]
    am = AddrMap(work)
    cat = json.load(open(os.path.join(ROOT, "data", "catalog.json")))["entries"]
    scans = (Scanner(am.s), Scanner(am.e))
    pd = am.s.pdata()
    s_end = {int(b): int(e) for b, e, _ in pd}
    resolved = {}  # name -> {build: rva}
    out_entries, failures = [], []
    for c in cat:
        name, kind = c["name"], c["kind"]
        try:
            if "from" in c:
                fname, off = c["from"][0], int(c["from"][1], 16)
                s = rip_target(am.s, resolved[fname][BUILDS[0]] + off)[0]
            else:
                s = int(c["rva"], 16)
            if kind in ("func", "code"):
                e, conf, method, note = am.code(s, 16)
            else:
                e, conf, method, note = am.data(s)
            if e is None or conf != "high":
                raise ValueError("not high confidence: %s %s %s" % (conf, method, note))
            if kind == "func":
                if s in am.funcs:
                    if "identical-copy" in am.funcs[s][2]:
                        raise ValueError("identical copy: one address cannot stand for it")
                elif s not in am.leafs:
                    raise ValueError("not a function start")
            ent = {"name": name, "kind": kind, "source": c["source"], "method": method}
            per = {BUILDS[0]: {"rva": s}, BUILDS[1]: {"rva": e}}
            if kind in ("func", "code"):
                for b, pe_ in ((BUILDS[0], am.s), (BUILDS[1], am.e)):
                    per[b]["check"] = to_text(masked_tokens(pe_, per[b]["rva"], 16))
                if per[BUILDS[0]]["check"] != per[BUILDS[1]]["check"]:
                    raise ValueError("check patterns differ between builds")
                if kind == "func":
                    max_len = (s_end[s] - s) if s in s_end else 64
                    ent["portable"] = portable_pattern(am, scans, s, e, max_len)
            elif kind == "data":
                if "via" in c:
                    fname, off = c["via"][0], int(c["via"][1], 16)
                    via = {b: resolved[fname][b] + off for b in BUILDS}
                elif "via_code" in c:
                    vs = int(c["via_code"], 16)
                    ve, vconf, _, vnote = am.code(vs, 8)
                    if vconf != "high":
                        raise ValueError("via_code not high: " + vnote)
                    via = {BUILDS[0]: vs, BUILDS[1]: ve}
                else:
                    via = find_via(am, work, s, e)
                for b, pe_ in ((BUILDS[0], am.s), (BUILDS[1], am.e)):
                    tgt, ln, dat = rip_target(pe_, via[b])
                    if tgt != per[b]["rva"]:
                        raise ValueError("%s: via instruction reads %#x, not %#x" % (b, tgt, per[b]["rva"]))
                    per[b].update(via_rva=via[b], via_len=ln, via_disp_at=dat,
                                  via_check=to_text(masked_tokens(pe_, via[b], ln)))
            elif kind == "rdata":
                for b, pe_ in ((BUILDS[0], am.s), (BUILDS[1], am.e)):
                    q = struct.unpack_from("<Q", pe_.image, per[b]["rva"])[0] - pe_.image_base
                    per[b]["points_to"] = q
                if am.start_map(per[BUILDS[0]]["points_to"]) not in (per[BUILDS[1]]["points_to"], None) and \
                        am.data(per[BUILDS[0]]["points_to"])[0] != per[BUILDS[1]]["points_to"]:
                    raise ValueError("first pointer does not map")
            ent["builds"] = per
            out_entries.append(ent)
            resolved[name] = {b: per[b]["rva"] for b in BUILDS}
        except Exception as ex:  # noqa: BLE001 - every failure is reported, none is guessed
            failures.append((name, str(ex)))

    # translation runs and exceptions (Steam ranges whose functions are not high)
    pairs = sorted((s, v[0]) for s, v in am.funcs.items() if v[1] == "high")
    runs = []
    for s, e in pairs:
        d = e - s
        if runs and runs[-1][2] == d:
            runs[-1][1] = s_end[s]
        else:
            runs.append([s, s_end[s], d])
    exc = sorted((int(b), int(en)) for b, en, _ in pd if int(b) not in am.funcs or am.funcs[int(b)][1] != "high")
    merged = []
    for a, b in exc:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])

    builds = {
        BUILDS[0]: {"pe_timestamp": am.s.timestamp, "size_of_image": am.s.size_of_image,
                    "text_vsize": am.s.sec(".text")["vsize"], "exe_sha256": am.s.sha256},
        BUILDS[1]: {"pe_timestamp": am.e.timestamp, "size_of_image": am.e.size_of_image,
                    "text_vsize": am.e.sec(".text")["vsize"], "exe_sha256": am.e.sha256},
    }
    hexify = lambda v: ("0x%X" % v) if isinstance(v, int) else v
    js = {"format": "rebirth-address-map/1", "game": "FINAL FANTASY VII REBIRTH 1.005",
          "builds": {b: {k: hexify(v) for k, v in d.items()} for b, d in builds.items()},
          "entries": [dict(e, builds={b: {k: hexify(v) for k, v in d.items()} for b, d in e["builds"].items()})
                      for e in out_entries],
          "steam_code_runs": [{"steam_first": "0x%X" % a, "steam_end": "0x%X" % b,
                               "delta": ("+0x%X" % d) if d >= 0 else ("-0x%X" % -d)} for a, b, d in runs],
          "steam_code_exceptions": [["0x%X" % a, "0x%X" % b] for a, b in merged]}
    os.makedirs(os.path.join(ROOT, "map"), exist_ok=True)
    json.dump(js, open(os.path.join(ROOT, "map", "ff7rebirth-1.005.v1.json"), "w", newline="\n"), indent=1)
    write_inc(builds, out_entries, runs, merged)
    print("entries", len(out_entries), "failures", len(failures), "runs", len(runs), "exceptions", len(merged))
    print("portable patterns", sum(1 for e in out_entries if e.get("portable")), "of",
          sum(1 for e in out_entries if e["kind"] == "func"))
    for f in failures:
        print("FAIL", f)
    return 1 if failures else 0


def find_via(am, work, s, e):
    S = {f["begin"]: f for f in pickle.load(open(os.path.join(work, "steam.pkl"), "rb"))["funcs"]}
    E = {f["begin"]: f for f in pickle.load(open(os.path.join(work, "epic.pkl"), "rb"))["funcs"]}
    for fs, (fe, conf, methods) in sorted(am.funcs.items()):
        if conf != "high" or "identical-copy" in methods:
            continue
        ds, de = S[fs]["datas"], E[fe]["datas"]
        if len(ds) != len(de):
            continue
        for a, b in zip(ds, de):
            if a[1] == s and b[1] == e and a[0] == b[0] and not a[2].startswith("imgrel"):
                return {BUILDS[0]: fs + a[0], BUILDS[1]: fe + b[0]}
    raise ValueError("no referencing instruction found")


def c_str(s):
    return "nullptr" if s is None else '"%s"' % s


def write_inc(builds, entries, runs, exc):
    kinds = {"func": "Kind::Function", "code": "Kind::Code", "data": "Kind::Global", "rdata": "Kind::Table"}
    L = ["// Generated by tools/map_v1.py from data/catalog.json. Do not edit.",
         "// FINAL FANTASY VII REBIRTH 1.005: Steam and Epic Games Store copies.",
         "// Holds addresses and check patterns of at most 16 bytes, relocatable bytes as ??; no game code.",
         "", "static const BuildId kBuilds[] = {"]
    for b in BUILDS:
        d = builds[b]
        L.append('    {"%s", 0x%08X, 0x%08X, 0x%08X},' % (b, d["pe_timestamp"], d["size_of_image"], d["text_vsize"]))
    L += ["};", "", "static const Entry kEntries[] = {"]
    for e in entries:
        per = []
        for b in BUILDS:
            p = e["builds"][b]
            per.append("{0x%08X, %s, 0x%08X, %d, %d, %s, 0x%08X}" % (
                p["rva"], c_str(p.get("check")), p.get("via_rva", 0), p.get("via_len", 0),
                p.get("via_disp_at", 0), c_str(p.get("via_check")), p.get("points_to", 0)))
        L.append('    {"%s", %s, %s, {%s, %s}},' % (e["name"], kinds[e["kind"]], c_str(e.get("portable")), per[0], per[1]))
    L += ["};", "", "// Steam code ranges that move together, and the Epic offset for each.",
          "static const Run kRuns[] = {"]
    L += ["    {0x%08X, 0x%08X, %d}," % (a, b, d) for a, b, d in runs]
    L += ["};", "", "// Steam functions inside those ranges that are not mapped with high confidence: never translated.",
          "static const Range kExceptions[] = {"]
    L += ["    {0x%08X, 0x%08X}," % (a, b) for a, b in exc]
    L += ["};", ""]
    path = os.path.join(ROOT, "lib", "src", "rebirth_addr_map.inc")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w", newline="\n").write("\n".join(L))


if __name__ == "__main__":
    sys.exit(main())
