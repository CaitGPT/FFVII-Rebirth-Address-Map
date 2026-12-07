"""Small analysis helpers for finding rules (names, strings, short patterns) offline.

Loads one exe mapped as the loader would and answers: where does a pattern match, which
function holds an address (.pdata, chained fragments folded), which instructions reference an
address (rip-relative or rel32), what strings an address range references. Runs in Windows
background mode (low CPU, I/O and memory priority) so it can run beside the game.
"""
import bisect
import ctypes
import os
import re
import struct

import numpy as np
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from pe import PE, STEAM, EPIC


def background():
    if os.name == "nt":
        k = ctypes.windll.kernel32
        h = k.GetCurrentProcess()
        k.SetPriorityClass(h, 0x00100000)  # PROCESS_MODE_BACKGROUND_BEGIN
        k.SetPriorityClass(h, 0x40)        # IDLE


def pat_regex(text):
    out = b""
    for tok in text.split():
        out += b"." if tok.startswith("?") else re.escape(bytes([int(tok, 16)]))
    return re.compile(out, re.S)


class Img:
    def __init__(self, which):
        self.which = which
        self.pe = PE(STEAM if which == "steam" else EPIC)
        self.img = self.pe.image
        self.secs = {s["name"]: (s["vaddr"], s["vaddr"] + max(s["vsize"], 0)) for s in self.pe.sections}
        self.text = self.secs[".text"]
        pd = self.pe.pdata()
        self._pd = pd
        self._begins = pd[:, 0]
        self._md = Cs(CS_ARCH_X86, CS_MODE_64)
        self._md.detail = False
        self._xr = None
        self._frags = None

    # bytes
    def u32(self, rva):
        return struct.unpack_from("<I", self.img, rva)[0]

    def i32(self, rva):
        return struct.unpack_from("<i", self.img, rva)[0]

    def u64(self, rva):
        return struct.unpack_from("<Q", self.img, rva)[0]

    def ptr(self, rva):
        """A pointer stored in the image, as an RVA (None if not into the image)."""
        q = self.u64(rva) - self.pe.image_base
        return q if 0 <= q < self.pe.size_of_image else None

    def section(self, rva):
        for n, (a, b) in self.secs.items():
            if a <= rva < b:
                return n
        return None

    def find(self, pattern, sec=".text", limit=10):
        a, b = self.secs[sec] if sec else (0, len(self.img))
        rx = pat_regex(pattern) if isinstance(pattern, str) else re.compile(re.escape(pattern), re.S)
        out = []
        for m in rx.finditer(self.img, a, b):
            out.append(m.start())
            if len(out) > limit:
                break
        return out

    # functions
    def func(self, rva):
        """(begin, end) of the primary function holding rva, or None."""
        i = bisect.bisect_right(self._begins, rva) - 1
        if i < 0:
            return None
        b, e, u = (int(x) for x in self._pd[i])
        if not (b <= rva < e):
            return None
        # fold chained fragments into their parent
        for _ in range(8):
            flags = self.img[u] >> 3
            if not flags & 4:
                break
            nc = self.img[u + 2]
            off = u + 4 + ((nc + 1) & ~1) * 2
            b2, e2, u2 = struct.unpack_from("<III", self.img, off)
            b, u = b2, u2
            e = max(e, e2)
        return b, e

    def fragments(self, root):
        """[(begin, end)] of the function whose primary entry begins at root, fragments included."""
        if self._frags is None:
            fr = {}
            for b, e, u in self._pd:
                b, e, u = int(b), int(e), int(u)
                if (self.img[u] >> 3) & 4:
                    r = self.func(b)
                    if r:
                        fr.setdefault(r[0], []).append((b, e))
            self._frags = fr
        f = self.func(root)
        if not f or f[0] != root:
            return []
        i = bisect.bisect_right(self._begins, root) - 1
        return [(root, int(self._pd[i][1]))] + sorted(self._frags.get(root, []))

    def fragment(self, rva):
        """(begin, end) of the .pdata entry (primary or fragment) holding rva."""
        i = bisect.bisect_right(self._begins, rva) - 1
        if i < 0 or not (self._pd[i][0] <= rva < self._pd[i][1]):
            return None
        return int(self._pd[i][0]), int(self._pd[i][1])

    def dis(self, rva, n=40, stop_ret=True):
        out = []
        for ins in self._md.disasm(self.img[rva:rva + 16 * n], rva):
            out.append(ins)
            if len(out) >= n or (stop_ret and ins.mnemonic in ("ret", "int3")):
                break
        return out

    def show(self, rva, n=40, stop_ret=True):
        for ins in self.dis(rva, n, stop_ret):
            print(f"  {ins.address:08X}  {ins.bytes.hex(' '):<36} {ins.mnemonic} {ins.op_str}")

    # references
    def xrefs(self, target, kinds=(0, 1, 2, 4)):
        """Positions p in .text where int32 at p satisfies p + 4 + k + disp == target."""
        a, b = self.text
        arr = np.frombuffer(self.img, dtype=np.uint8, count=b - a, offset=a)
        out = []
        for phase in range(4):
            n = (len(arr) - phase) // 4
            d = np.frombuffer(arr[phase:phase + 4 * n].tobytes(), dtype="<i4")
            pos = a + phase + 4 * np.arange(n, dtype=np.int64)
            for k in kinds:
                hit = np.nonzero(pos + 4 + k + d.astype(np.int64) == target)[0]
                out += [(int(pos[i]), k) for i in hit]
        return sorted(out)

    def string_at(self, rva, wide=None):
        if wide is None:
            wide = self.img[rva + 1] == 0 and self.img[rva] != 0
        if wide:
            end = rva
            while end < len(self.img) - 1 and (self.img[end] or self.img[end + 1]):
                end += 2
            return self.img[rva:end].decode("utf-16le", "replace"), True
        end = self.img.index(b"\0", rva)
        return self.img[rva:end].decode("latin-1"), False

    def find_string(self, s, wide=False, sec=".rdata"):
        raw = (s.encode("utf-16le") + b"\0\0") if wide else (s.encode() + b"\0")
        a, b = self.secs[sec]
        out = []
        p = self.img.find(raw, a, b)
        while p >= 0:
            if wide and p % 2:
                pass
            elif p == a or (self.img[p - 1] == 0 if not wide else self.img[p - 2:p] == b"\0\0"):
                out.append(p)
            p = self.img.find(raw, p + 1, b)
        return out


_cache = {}


def img(which):
    if which not in _cache:
        background()
        _cache[which] = Img(which)
    return _cache[which]
