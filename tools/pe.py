"""Minimal PE reader for the two FINAL FANTASY VII REBIRTH 1.005 executables.

Reads sections, data directories, the .pdata function table and the base relocation table.
Nothing here writes to the game folder; files are opened read-only.
"""
import ctypes
import hashlib
import os
import struct

import numpy as np

# The two exes: set REBIRTH_STEAM_EXE and REBIRTH_EPIC_EXE.
STEAM = os.environ.get("REBIRTH_STEAM_EXE", "")
EPIC = os.environ.get("REBIRTH_EPIC_EXE", "")


def low_priority():
    """Drop this process to IDLE priority (the game may be running)."""
    if os.name == "nt":
        IDLE_PRIORITY_CLASS = 0x40
        h = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.kernel32.SetPriorityClass(h, IDLE_PRIORITY_CLASS)


class PE:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        d = self.data
        self.sha256 = hashlib.sha256(d).hexdigest()
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        self.timestamp = struct.unpack_from("<I", d, pe + 8)[0]
        nsec = struct.unpack_from("<H", d, pe + 6)[0]
        optsize = struct.unpack_from("<H", d, pe + 20)[0]
        opt = pe + 24
        self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
        self.size_of_image = struct.unpack_from("<I", d, opt + 56)[0]
        self.entry = struct.unpack_from("<I", d, opt + 16)[0]
        ndirs = struct.unpack_from("<I", d, opt + 108)[0]
        self.dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(ndirs)]
        self.sections = []
        for i in range(nsec):
            o = opt + optsize + i * 40
            name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
            chars = struct.unpack_from("<I", d, o + 36)[0]
            self.sections.append(dict(name=name, vaddr=vaddr, vsize=vsize,
                                      rawptr=rawptr, rawsize=rawsize, chars=chars))
        self._image = None

    # --- address translation -------------------------------------------------
    def rva_to_off(self, rva):
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + s["rawsize"]:
                return s["rawptr"] + (rva - s["vaddr"])
        return None

    def section_of(self, rva):
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
                return s["name"]
        return None

    def sec(self, name):
        return next(s for s in self.sections if s["name"] == name)

    @property
    def image(self):
        """The file mapped as the loader would (RVA-indexed bytes, zero filled)."""
        if self._image is None:
            img = bytearray(self.size_of_image)
            img[:0x1000] = self.data[:0x1000]
            for s in self.sections:
                n = min(s["rawsize"], s["vsize"] or s["rawsize"])
                img[s["vaddr"]:s["vaddr"] + n] = self.data[s["rawptr"]:s["rawptr"] + n]
            self._image = bytes(img)
        return self._image

    def read(self, rva, n):
        return self.image[rva:rva + n]

    # --- tables ---------------------------------------------------------------
    def pdata(self):
        """RUNTIME_FUNCTION entries as an (N,3) uint32 array: begin, end, unwind."""
        rva, size = self.dirs[3]
        raw = self.image[rva:rva + size]
        return np.frombuffer(raw, dtype="<u4").reshape(-1, 3).copy()

    def relocs(self):
        """Sorted array of RVAs patched by DIR64 base relocations."""
        rva, size = self.dirs[5]
        img = self.image
        out = []
        p = rva
        end = rva + size
        while p < end:
            page, blk = struct.unpack_from("<II", img, p)
            if blk == 0:
                break
            ents = np.frombuffer(img[p + 8:p + blk], dtype="<u2")
            typ = ents >> 12
            off = ents & 0xFFF
            out.append(page + off[typ == 10].astype(np.uint32))
            p += blk
        return np.sort(np.concatenate(out)) if out else np.zeros(0, np.uint32)

    def chained(self, unwind_rva):
        """True when the unwind info is a chained fragment (UNW_FLAG_CHAININFO)."""
        return (self.image[unwind_rva] >> 3) & 0x4 != 0
