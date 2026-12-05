"""Translate any Steam RVA to an Epic RVA using the maps from match.py.

Code: the containing .pdata function (or a leaf function found through calls), then the same
offset, accepted only when the instructions there match with relocatable fields masked.
Data: code-reference votes; else string content; else the delta of the two nearest voted
globals, confirmed by content where there is content (a relocated pointer that maps).
"""
import bisect
import os
import pickle
import struct

from patterns import same_masked
from pe import PE, STEAM, EPIC


class AddrMap:
    def __init__(self, work, steam=None, epic=None):
        P = lambda n: os.path.join(work, n)
        self.funcs = pickle.load(open(P("matches.pkl"), "rb"))
        self.globals = pickle.load(open(P("globals.pkl"), "rb"))
        self.leafs = pickle.load(open(P("leafs.pkl"), "rb")) if os.path.exists(P("leafs.pkl")) else {}
        self.s = steam or PE(STEAM)
        self.e = epic or PE(EPIC)
        pd = self.s.pdata()
        self.s_begin = [int(x) for x in pd[:, 0]]
        self.s_end = [int(x) for x in pd[:, 1]]
        self.g_keys = sorted(self.globals)
        self.l_keys = sorted(self.leafs)
        self._srel = self._erel = None

    # --- helpers --------------------------------------------------------------------------
    def containing(self, rva):
        i = bisect.bisect_right(self.s_begin, rva) - 1
        if i >= 0 and self.s_begin[i] <= rva < self.s_end[i]:
            return self.s_begin[i], self.s_end[i]
        return None

    def _rel(self):
        if self._srel is None:
            self._srel = set(self.s.relocs().tolist())
            self._erel = set(self.e.relocs().tolist())
        return self._srel, self._erel

    def start_map(self, rva):
        """Epic counterpart of a known start (function, leaf or voted global), else None."""
        if rva in self.funcs and self.funcs[rva][1] == "high":
            return self.funcs[rva][0]
        if rva in self.leafs and self.leafs[rva][2] == 0:
            return self.leafs[rva][0]
        if rva in self.globals and self.globals[rva][2] == 0:
            return self.globals[rva][0]
        return None

    def pointer_content_agrees(self, s_rva, e_rva):
        """Both hold a relocated pointer and the Steam target maps to the Epic one."""
        srel, erel = self._rel()
        if s_rva not in srel or e_rva not in erel:
            return None
        ps = struct.unpack_from("<Q", self.s.image, s_rva)[0] - self.s.image_base
        pe_ = struct.unpack_from("<Q", self.e.image, e_rva)[0] - self.e.image_base
        m = self.start_map(ps)
        if m is None:
            m, conf, _, _ = self.data(ps, content=False) if self.s.section_of(ps) != ".text" else (None, 0, 0, 0)
        return None if m is None else m == pe_

    def string_at(self, pe, rva):
        if pe.section_of(rva) != ".rdata":
            return None
        b = pe.image[rva:rva + 512]
        n = b.find(b"\0")
        if n >= 4 and all(32 <= c < 127 for c in b[:n]):
            return b[:n + 1]
        out = bytearray()
        for i in range(0, len(b) - 1, 2):
            if b[i] == 0 and b[i + 1] == 0:
                return bytes(out) + b"\0\0" if len(out) >= 8 else None
            if b[i + 1] != 0 or not 32 <= b[i] < 127:
                return None
            out += b[i:i + 2]
        return None

    def string_map(self, rva):
        s = self.string_at(self.s, rva)
        if not s:
            return None
        r = self.e.sec(".rdata")
        blob = self.e.image[r["vaddr"]:r["vaddr"] + r["vsize"]]
        rs = self.s.sec(".rdata")
        sblob = self.s.image[rs["vaddr"]:rs["vaddr"] + rs["vsize"]]
        align = 2 if s.endswith(b"\0\0") else 1
        hits = [i for i in _find_all(blob, s) if i % align == 0]
        shits = [i for i in _find_all(sblob, s) if i % align == 0]
        if len(hits) == 1 and len(shits) == 1:
            return r["vaddr"] + hits[0]
        return None

    # --- code -----------------------------------------------------------------------------
    def code(self, rva, check_len=8):
        """Map a code address. Returns (epic_rva, confidence, method, note)."""
        f = self.containing(rva)
        if f:
            b, _ = f
            if b not in self.funcs:
                return None, "none", "-", "function %#x not matched" % b
            e, conf, methods = self.funcs[b]
            out = e + (rva - b)
            same = same_masked(self.s, rva, self.e, out, check_len)
            if not same:
                conf = "medium" if conf == "high" else conf
            note = "func %#x->%#x +%#x; site %s" % (b, e, rva - b, "matches (masked)" if same else "differs")
            return out, conf, "+".join(methods), note
        # leaf function: the nearest leaf start at or below, with no .pdata function in between
        i = bisect.bisect_right(self.l_keys, rva) - 1
        if i >= 0:
            ls = self.l_keys[i]
            j = bisect.bisect_right(self.s_begin, rva) - 1
            if rva - ls < 0x400 and (j < 0 or self.s_begin[j] < ls):
                le, n, bad = self.leafs[ls]
                out = le + (rva - ls)
                same = same_masked(self.s, rva, self.e, out, check_len) and \
                    same_masked(self.s, ls, self.e, le, 16)
                conf = "high" if same and bad == 0 and n >= 2 else ("medium" if same and bad == 0 else "low")
                return out, conf, "leaf-call-votes", "leaf %#x->%#x +%#x, %d votes, %d dissent; site %s" % (
                    ls, le, rva - ls, n, bad, "matches (masked)" if same else "differs")
        return None, "none", "-", "not inside a .pdata function or a called leaf"

    # --- data -----------------------------------------------------------------------------
    def data(self, rva, window=0x100, content=True):
        """Map a data address. Returns (epic_rva, confidence, method, note)."""
        if rva in self.globals:
            e, n, bad = self.globals[rva]
            if bad == 0 and n >= 2:
                return e, "high", "xref-votes", "%d votes, %d dissent" % (n, bad)
            if bad == 0 and content:
                sm = self.string_map(rva)
                if sm == e:
                    return e, "high", "xref-votes+string", "%d vote; same string, unique on both" % n
                pc = self.pointer_content_agrees(rva, e)
                if pc:
                    return e, "high", "xref-votes+pointer", "%d vote; holds a pointer that maps" % n
            return e, ("medium" if bad == 0 else "low"), "xref-votes", "%d votes, %d dissent" % (n, bad)
        sm = self.string_map(rva)
        if sm is not None:
            return sm, "high", "string", "same string, unique on both copies"
        i = bisect.bisect_right(self.g_keys, rva)
        lo = self.g_keys[i - 1] if i else None
        hi = self.g_keys[i] if i < len(self.g_keys) else None
        if lo is None or hi is None:
            return None, "none", "-", "outside the voted globals"
        (le, ln, lb), (he, hn, hb) = self.globals[lo], self.globals[hi]
        if lb == 0 and hb == 0 and le - lo == he - hi:
            d = le - lo
            out = rva + d
            if content and self.pointer_content_agrees(rva, out):
                return out, "high", "xref-bracketed+pointer", (
                    "inside %#x..%#x, both delta %+#x; holds a pointer that maps" % (lo, hi, d))
            conf = "medium" if rva - lo <= window else "low"
            return out, conf, "xref-bracketed", (
                "not referenced by code; inside %#x..%#x (%d and %d votes), both delta %+#x; %#x past the lower one" % (
                    lo, hi, ln, hn, d, rva - lo))
        return None, "none", "-", "neighbours %#x/%#x disagree" % (lo, hi)


def _find_all(blob, needle):
    i = blob.find(needle)
    while i >= 0:
        yield i
        i = blob.find(needle, i + 1)
