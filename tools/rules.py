"""Reference interpreter for the address map's lookup rules (the C++ library runs the same).

A rule is a list of steps separated by '|'. Each step maps a set of candidate addresses (RVAs
here) to a new set; the rule succeeds when exactly one candidate is left at the end.

  S<text>     the ASCII string <text>, NUL-terminated, in .rdata
  W<text>     the same as UTF-16 (2-aligned)
  P<pattern>  every match of <pattern> in .text
  E<name>     another entry's result
  R           code that reads each candidate rip-relative: the address of the disp32
              (a ModRM rip operand, or E8/E9 rel32), any instruction ending right after it
  R1          the same with one immediate byte after the disp32 (cmp byte [rip+d], imm8)
  Q           every 8-aligned qword in .rdata/.data that points at a candidate
  F           the function holding each candidate (.pdata; chained fragments folded)
  I<pattern>  the first match of <pattern> from the candidate to the end of its .pdata entry
  J<pattern>  every match of <pattern> in the candidate's function, split fragments included
  1           keep only the lowest candidate
  +<hex> -<hex>   add / subtract
  @<k>[,<e>]  rip-relative decode: a = a + k + 4 + e + int32 at (a + k)
  *           read the pointer stored at the candidate (must point into the image)
  ?<pattern>  keep candidates where <pattern> matches at the candidate
  !<pattern>  drop candidates where it matches
  T<t|r|d>    keep candidates in .text / .rdata / .data
  Kn<name>    the candidate is a {const char* name, fn} table: the pair named <name>
  Kf<name>    the same for a {fn, const char* name} table
  N           keep candidates that start a {name, fn} natives table
  =<name>     keep candidates equal to another entry's result
  L           keep only the highest candidate
  C           the direct calls (E8 to a function start) in each candidate's function
  X<name>     keep candidates whose function calls another entry's result directly
  Z<name>     keep call sites (E8) that call another entry's result
  Y<a>,<b>    the code pointers stored at candidate + 8*i, i in [a, b) (vtable slots)
  V<o>=<v>[/<n>]  keep candidates whose n-byte value (default 4) at candidate + o is v

Patterns: hex bytes, ?? for any byte, XX&MM for (byte & MM) == XX.
"""
import re
import struct

import numpy as np

SECT = {"t": ".text", "r": ".rdata", "d": ".data"}


class RuleError(Exception):
    pass


def parse_pattern(text):
    toks = []
    for t in text.split():
        if t.startswith("?"):
            toks.append((0, 0))
        elif "&" in t:
            v, m = t.split("&")
            toks.append((int(v, 16), int(m, 16)))
        else:
            toks.append((int(t, 16), 0xFF))
    return toks


def pattern_regex(toks):
    out = b""
    for v, m in toks:
        if m == 0:
            out += b"."
        elif m == 0xFF:
            out += re.escape(bytes([v]))
        else:
            vals = [b for b in range(256) if b & m == v]
            out += b"[" + b"".join(re.escape(bytes([b])) for b in vals) + b"]"
    return re.compile(out, re.S)


def match_at(img, a, toks):
    if a < 0 or a + len(toks) > len(img):
        return False
    return all(img[a + i] & m == v for i, (v, m) in enumerate(toks))


class VM:
    def __init__(self, im):
        self.im = im
        self.img = im.img
        self.base = im.pe.image_base
        self.results = {}
        self._refcache = {}

    # ---- helpers -------------------------------------------------------------------------
    def in_sec(self, a, s):
        lo, hi = self.im.secs[SECT[s]]
        return lo <= a < hi

    def ptr(self, a):
        if a < 0 or a + 8 > len(self.img):
            return None
        q = struct.unpack_from("<Q", self.img, a)[0] - self.base
        return q if 0 <= q < len(self.img) else None

    def is_ident_string(self, a):
        if a is None or not self.in_sec(a, "r"):
            return False
        end = self.img.find(b"\0", a, a + 256)
        if end <= a:
            return False
        s = self.img[a:end]
        return all(48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c == 95 for c in s)

    def func_range(self, a):
        f = self.im.func(a)
        if f:
            return f
        return None

    def string(self, text, wide):
        raw = text.encode("utf-16le") + b"\0\0" if wide else text.encode() + b"\0"
        lo, hi = self.im.secs[".rdata"]
        out = []
        p = self.img.find(raw, lo, hi)
        while p >= 0:
            if not wide or p % 2 == 0:
                out.append(p)
            p = self.img.find(raw, p + 1, hi)
        return out

    def code_refs(self, targets, extra=0):
        """Positions of a disp32 in .text (after a rip ModRM byte, or E8/E9) that reach a target."""
        key = (tuple(sorted(targets)), extra)
        if key in self._refcache:
            return self._refcache[key]
        a, b = self.im.text
        mem = np.frombuffer(self.img, dtype=np.uint8)
        tset = np.array(sorted(targets), dtype=np.int64)
        out = []
        ch = 1 << 22
        for s in range(a + 1, b - 4, ch):
            e = min(s + ch, b - 4)
            prev = mem[s - 1:e - 1]
            ok = (prev & 0xC7) == 0x05
            if extra == 0:
                ok |= (prev == 0xE8) | (prev == 0xE9)
            pos = np.nonzero(ok)[0].astype(np.int64) + s
            d = (mem[pos].astype(np.int64) | (mem[pos + 1].astype(np.int64) << 8) |
                 (mem[pos + 2].astype(np.int64) << 16) | (mem[pos + 3].astype(np.int64) << 24))
            d = np.where(d >= 1 << 31, d - (1 << 32), d)
            hit = np.isin(pos + 4 + extra + d, tset)
            out += [int(x) for x in pos[hit]]
        out.sort()
        self._refcache[key] = out
        return out

    def qword_refs(self, targets):
        out = []
        want = np.array([t + self.base for t in targets], dtype=np.uint64)
        for s in (".rdata",):
            lo, hi = self.im.secs[s]
            lo = (lo + 7) & ~7
            n = (min(hi, len(self.img)) - lo) // 8
            q = np.frombuffer(self.img, dtype="<u8", count=n, offset=lo)
            hit = np.nonzero(np.isin(q, want))[0]
            out += [lo + 8 * int(i) for i in hit]
        return sorted(out)

    def table_lookup(self, a, name, name_first):
        for i in range(4096):
            e = a + 16 * i
            pn, pf = (self.ptr(e), self.ptr(e + 8)) if name_first else (self.ptr(e + 8), self.ptr(e))
            if pn is None or pf is None or not self.in_sec(pf, "t") or not self.is_ident_string(pn):
                return None
            end = self.img.index(b"\0", pn)
            if self.img[pn:end].decode() == name:
                return e
        return None

    # ---- the interpreter ------------------------------------------------------------------
    def run(self, rule):
        cands = None
        for step in rule.split("|"):
            op, arg = step[0], step[1:]
            if (op in "SWPE") != (cands is None):
                raise RuleError("source step must come first, and only there: " + step)
            if op == "S":
                cands = self.string(arg, False)
            elif op == "W":
                cands = self.string(arg, True)
            elif op == "P":
                lo, hi = self.im.text
                rx = pattern_regex(parse_pattern(arg))
                cands = []
                for m in rx.finditer(self.img, lo, hi):
                    cands.append(m.start())
                    if len(cands) > 64:
                        break
                # finditer skips overlapping matches; patterns here are long enough not to matter
            elif op == "E":
                r = self.results.get(arg)
                if r is None:
                    raise RuleError("needs " + arg)
                cands = [r] if isinstance(r, int) else []
            elif op == "R":
                cands = self.code_refs(cands, int(arg or 0))
            elif op == "Q":
                cands = self.qword_refs(cands)
            elif op == "F":
                out = []
                for c in cands:
                    f = self.func_range(c)
                    if f:
                        out.append(f[0])
                cands = out
            elif op in "IJ":
                toks = parse_pattern(arg)
                rx = pattern_regex(toks)
                out = []
                for c in cands:
                    if op == "I":
                        fr = self.im.fragment(c)
                        ranges = [(c, fr[1] if fr else min(c + 0x200, self.im.text[1]))]
                    else:
                        ranges = self.function_ranges(c)
                    for lo, hi in ranges:
                        i = lo
                        while i <= hi - len(toks):
                            m = rx.search(self.img, i, hi)
                            if not m:
                                break
                            out.append(m.start())
                            if op == "I":
                                break
                            i = m.start() + 1
                cands = out
            elif op in "+-":
                n = int(arg, 16)
                cands = [c + n if op == "+" else c - n for c in cands]
            elif op == "@":
                k, _, e = arg.partition(",")
                k, e = int(k, 16), int(e or "0", 16)
                cands = [c + k + 4 + e + struct.unpack_from("<i", self.img, c + k)[0] for c in cands]
            elif op == "*":
                cands = [p for p in (self.ptr(c) for c in cands) if p is not None]
            elif op in "?!":
                toks = parse_pattern(arg)
                keep = op == "?"
                cands = [c for c in cands if match_at(self.img, c, toks) == keep]
            elif op == "T":
                cands = [c for c in cands if self.in_sec(c, arg)]
            elif op == "K":
                out = []
                for c in cands:
                    e = self.table_lookup(c, arg[1:], arg[0] == "n")
                    if e is not None:
                        out.append(e)
                cands = out
            elif op == "N":
                cands = [c for c in cands if self.table_lookup_valid(c)]
            elif op == "1":
                cands = cands[:1] if cands else cands
            elif op == "=":
                r = self.results.get(arg)
                cands = [c for c in cands if c == r]
            elif op == "L":
                cands = cands[-1:]
            elif op == "C":
                out = []
                for c in cands:
                    out += self.call_sites(c)
                cands = out
            elif op == "X":
                r = self.results.get(arg)
                cands = [c for c in cands if any(self.call_target(s) == r for s in self.call_sites(c))]
            elif op == "Z":
                r = self.results.get(arg)
                cands = [c for c in cands if self.img[c] == 0xE8 and self.call_target(c) == r]
            elif op == "Y":
                a, b = (int(x, 16) for x in arg.split(","))
                out = []
                for c in cands:
                    for i in range(a, b):
                        t = self.ptr(c + 8 * i)
                        if t is not None and self.in_sec(t, "t"):
                            out.append(t)
                cands = out
            elif op == "V":
                off, _, rest = arg.partition("=")
                val, _, size = rest.partition("/")
                via = None
                if off.startswith("@"):  # V@k+o: through the rel32 at +k
                    via, _, off = off[1:].partition("+")
                    via = int(via, 16)
                off, val, size = int(off, 16), int(val, 16), int(size or "4", 16)

                def base(c):
                    return c if via is None else c + via + 4 + struct.unpack_from("<i", self.img, c + via)[0]
                cands = [c for c in cands
                         if int.from_bytes(self.img[base(c) + off:base(c) + off + size], "little") == val]
            else:
                raise RuleError("unknown step " + step)
            cands = sorted(set(cands))
            if not cands:
                return None, "no candidate after step '%s'" % step
        if len(cands) > 1:
            return None, "%d candidates: %s" % (len(cands), " ".join(hex(c) for c in cands[:6]))
        return cands[0], "ok"

    def function_ranges(self, a):
        f = self.im.func(a)
        if f:
            return self.im.fragments(f[0])
        return [(a, min(a + 0x200, self.im.text[1]))]

    def is_function_start(self, a):
        if not self.in_sec(a, "t"):
            return False
        fr = self.im.fragment(a)
        if fr:
            return fr[0] == a and self.im.func(a)[0] == a
        return self.img[a - 1] in (0xCC, 0xC3)

    def call_target(self, site):
        return site + 5 + struct.unpack_from("<i", self.img, site + 1)[0]

    def call_sites(self, a):
        out = []
        for lo, hi in self.function_ranges(a):
            i = lo
            while i + 5 <= hi:
                if self.img[i] == 0xE8:
                    t = self.call_target(i)
                    if 0 <= t < len(self.img) and self.is_function_start(t):
                        out.append(i)
                        i += 5
                        continue
                i += 1
        return out

    def table_lookup_valid(self, a):
        pn, pf = self.ptr(a), self.ptr(a + 8)
        if pn is None or pf is None or not self.in_sec(pf, "t") or not self.is_ident_string(pn):
            return False
        # the entry before must not be a pair (we want the table's start)
        pn0, pf0 = self.ptr(a - 16), self.ptr(a - 8)
        return not (pn0 is not None and pf0 is not None and self.in_sec(pf0, "t") and self.is_ident_string(pn0))
