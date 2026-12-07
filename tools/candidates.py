"""Write candidate rules for map entries, to be checked in one batch by rule_eval (pick.py).

For a function: strings it references (S/W|R|F), its first bytes (P), short windows inside it
(P|F), windows around calls to it (P|@k), and the same windows scoped to a caller found by a
string or an entry already in map/rules.json (...|J<window>|@k). For a global: windows at the
instruction that reads it, alone or scoped the same way. Only disassembly of the Steam 1.005
exe is done here; nothing is checked (rule_eval does that on both copies).

Usage: python candidates.py OUT_PREFIX [entry-name-substring ...]
Writes OUT_PREFIX.txt (one rule per line, for rule_eval) and OUT_PREFIX.json (line -> entry).
"""
import json
import os
import sys

import numpy as np
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from rx import img

HERE = os.path.dirname(os.path.abspath(__file__))
MAX = 16
_md = Cs(CS_ARCH_X86, CS_MODE_64)
_md.detail = True


def insns(im, lo, hi):
    return list(_md.disasm(bytes(im.img[lo:hi]), lo))


def masked(ins):
    """Instruction bytes with rip displacements and branch targets as None."""
    m = [False] * ins.size
    if ins.disp_size == 4 and ins.disp_offset and "rip" in ins.op_str:
        for i in range(ins.disp_offset, ins.disp_offset + 4):
            m[i] = True
    if ins.mnemonic == "call" or ins.mnemonic.startswith("j") or ins.mnemonic.startswith("loop"):
        if ins.imm_size in (1, 4) and ins.op_str.startswith("0x"):
            for i in range(ins.size - ins.imm_size, ins.size):
                m[i] = True
    return [None if x else b for b, x in zip(ins.bytes, m)]


def window(ilist, i, maxlen=MAX):
    toks = []
    for ins in ilist[i:]:
        m = masked(ins)
        if len(toks) + len(m) > maxlen:
            break
        toks += m
    return toks


def text(toks):
    return " ".join("??" if t is None else "%02X" % t for t in toks)


def known(toks):
    return sum(t is not None for t in toks)


def anchored(toks):
    return any(a is not None and b is not None for a, b in zip(toks, toks[1:]))


def rip_target(ins):
    if ins.disp_size == 4 and "rip" in ins.op_str:
        d = int.from_bytes(ins.bytes[ins.disp_offset:ins.disp_offset + 4], "little", signed=True)
        return ins.address + ins.size + d
    return None


def body(im, root):
    out = []
    for lo, hi in im.fragments(root) or [(root, root + 0x100)]:
        out.append(insns(im, lo, hi))
    return out


def strings_of(im, root, limit=6):
    """S/W|R|F rules for strings the function references (they may also be used elsewhere)."""
    out = []
    for il in body(im, root):
        for ins in il:
            t = rip_target(ins)
            if t is None or im.section(t) != ".rdata":
                continue
            try:
                st, wide = im.string_at(t)
            except Exception:
                continue
            if not (4 <= len(st) <= 100) or "|" in st or not all(32 <= ord(c) < 127 for c in st):
                continue
            r = ("W" if wide else "S") + st + "|R|F"
            if r not in out:
                out.append(r)
            if len(out) >= limit:
                return out
    return out


class Gen:
    def __init__(self):
        self.s = img("steam")
        self.lines = []
        self.meta = []
        self._calls = None

    def add(self, entry, kind, rule):
        if rule in self._seen.setdefault(entry, set()):
            return
        self._seen[entry].add(rule)
        self.lines.append(rule)
        self.meta.append({"entry": entry, "kind": kind, "rule": rule})

    _seen = {}

    def callers(self, targets):
        """target -> [E8 call sites] in .text, for all targets at once."""
        s = self.s
        a, b = s.text
        arr = np.frombuffer(s.img, dtype=np.uint8, count=b - a, offset=a)
        pos = np.nonzero(arr[:-5] == 0xE8)[0]
        d = (arr[pos + 1].astype(np.int64) | (arr[pos + 2].astype(np.int64) << 8) |
             (arr[pos + 3].astype(np.int64) << 16) | (arr[pos + 4].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        tgt = a + pos + 5 + d
        want = np.array(sorted(targets), dtype=np.int64)
        hit = np.isin(tgt, want)
        out = {}
        for p, t in zip(pos[hit], tgt[hit]):
            out.setdefault(int(t), []).append(int(a + p))
        return out

    def site_windows(self, site, disp_at_site, extra, scopes, entry, kind):
        """Windows covering the instruction at site whose rel32 sits at site+disp_at_site."""
        s = self.s
        f = s.func(site)
        if f:
            fr = s.fragment(site)
        else:  # a leaf function with no unwind data: from the padding before it
            lo = site
            while lo > site - 0x200 and s.img[lo - 1] not in (0xCC, 0xC3):
                lo -= 1
            f = fr = (lo, min(lo + 0x200, s.text[1]))
        il = insns(s, fr[0], fr[1])
        idx = next((i for i, ins in enumerate(il) if ins.address == site), None)
        if idx is None:
            return
        dec = ",%X" % extra if extra else ""
        for back in range(0, 4):
            i = idx - back
            if i < 0:
                break
            for n in (MAX, 12, 10, 8):
                toks = window(il, i, n)
                k = site - il[i].address + disp_at_site
                if k + 4 > len(toks) or not anchored(toks):
                    continue
                if known(toks) >= 8:
                    self.add(entry, kind + "-window", "P%s|@%X%s" % (text(toks), k, dec))
                for sc, why in scopes:
                    op = "I" if (why == "entry" and fr[0] == f[0] and back == 0) else "J"
                    self.add(entry, kind + "-" + why, "%s|%s%s|@%X%s" % (sc, op, text(toks), k, dec))

    def scopes_for(self, froot, entries_by_rva, own_bytes=False):
        """Rules that find the function at froot: an entry, its strings and (own_bytes) its bytes."""
        sc = [(r, "string") for r in strings_of(self.s, froot, 4)]
        if froot in entries_by_rva:
            sc.insert(0, ("E" + entries_by_rva[froot], "entry"))
        if own_bytes:
            bl = body(self.s, froot)
            toks = window(bl[0], 0)
            if known(toks) >= 6 and anchored(toks):
                sc.append(("P" + text(toks), "fbytes"))
            il = bl[0]
            for i in range(2, len(il), max(1, len(il) // 6)):
                toks = window(il, i)
                if known(toks) >= 10 and anchored(toks):
                    sc.append(("P%s|F" % text(toks), "fbytes"))
        return sc

    def func(self, name, rva, callers, entries_by_rva):
        s = self.s
        for r in strings_of(s, rva):
            self.add(name, "string", r)
        bl = body(s, rva)
        toks = window(bl[0], 0)
        if known(toks) >= 6 and anchored(toks):
            self.add(name, "prologue", "P" + text(toks))
        n = 0
        for il in bl:
            for i in range(len(il)):
                toks = window(il, i)
                if known(toks) >= 10 and anchored(toks):
                    self.add(name, "body", "P%s|F" % text(toks))
                    n += 1
                if n > 250:
                    break
        for site in callers.get(rva, [])[:12]:
            f = s.func(site)
            if not f:
                continue
            self.site_windows(site, 1, 0, self.scopes_for(f[0], entries_by_rva), name, "caller")

    def data(self, name, via, disp_at, via_len, entries_by_rva, target=None, more=40):
        f = self.s.func(via)
        extra = via_len - disp_at - 4
        scopes = self.scopes_for(f[0], entries_by_rva, own_bytes=True) if f else []
        self.site_windows(via, disp_at, extra, scopes, name, "via")
        if target is None:
            return
        # other code that reads the same global: each is another, independent way to it
        s = self.s
        seen = 0
        for x in s.xrefs(target, kinds=(0, 1)):
            pos = x[0] if isinstance(x, tuple) else x
            fr = s.fragment(pos) if s.func(pos) else None
            if not fr or pos == via + disp_at:
                continue
            ins = next((i for i in insns(s, fr[0], fr[1]) if i.address <= pos < i.address + i.size), None)
            if ins is None or pos - ins.address != ins.disp_offset:
                continue
            fx = s.func(pos)
            sc = self.scopes_for(fx[0], entries_by_rva, own_bytes=True)
            self.site_windows(ins.address, ins.disp_offset, ins.size - ins.disp_offset - 4, sc, name, "via")
            seen += 1
            if seen >= more:
                break


def main():
    args = sys.argv[1:]
    redo = "--all" in args  # also entries that already have a rule (to find ones that hold on more builds)
    args = [a for a in args if a != "--all"]
    prefix = args[0]
    only = args[1:]
    root = os.path.join(HERE, "..")
    m = json.load(open(os.path.join(root, "map", "ff7rebirth-1.005.v1.json"), encoding="utf-8"))
    rules = json.load(open(os.path.join(root, "map", "rules.json"), encoding="utf-8"))
    have = {e["name"] for e in rules["entries"]}
    ora = {e["name"]: e for e in m["entries"]}
    entries_by_rva = {}
    for n in have:
        if ora[n]["kind"] == "func":
            entries_by_rva[int(ora[n]["builds"]["steam-1.005"]["rva"], 16)] = n
    todo = [e for e in m["entries"] if (redo or e["name"] not in have) and (not only or any(o in e["name"] for o in only))]
    g = Gen()
    targets = [int(e["builds"]["steam-1.005"]["rva"], 16) for e in todo if e["kind"] == "func"]
    callers = g.callers(targets)
    for e in todo:
        st = e["builds"]["steam-1.005"]
        # an entry never scopes its own rule
        others = {r: n for r, n in entries_by_rva.items() if n != e["name"]}
        if e["kind"] == "func":
            g.func(e["name"], int(st["rva"], 16), callers, others)
        elif "via_rva" in st:
            g.data(e["name"], int(st["via_rva"], 16), int(st["via_disp_at"], 16), int(st["via_len"], 16),
                   others, target=int(st["rva"], 16) if e["kind"] == "data" else None)
        print(e["name"], sum(1 for x in g.meta if x["entry"] == e["name"]), flush=True)
    open(prefix + ".txt", "w", newline="\n").write("\n".join(g.lines) + "\n")
    json.dump(g.meta, open(prefix + ".json", "w"), indent=0)
    print("candidates", len(g.lines))


if __name__ == "__main__":
    main()
