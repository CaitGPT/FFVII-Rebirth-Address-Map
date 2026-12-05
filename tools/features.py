"""Per-function features for one executable, saved as a pickle.

For every primary .pdata entry (chained fragments are folded into their parent):
  begin, end, raw hash, masked hash (rel32 branch targets and RIP-relative displacements
  zeroed), the ordered list of direct call targets, the ordered list of RIP-relative data
  targets, and the instruction offsets of each.

Usage: python features.py steam|epic OUT.pkl
"""
import hashlib
import pickle
import re
import sys
import time

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from pe import PE, STEAM, EPIC, low_priority

RIP = re.compile(r"rip ([+-]) (0x[0-9a-f]+|\d+)")
# image-relative displacement, as in [base + index*8 + rva] with __ImageBase in a register
IMGREL = re.compile(r"\+ (0x[0-9a-f]{5,8})\]")
BRANCH = re.compile(r"^(call|jmp|j[a-z]{1,4}|loop\w*|jrcxz|jecxz)$")


def h(b):
    return hashlib.blake2b(b, digest_size=8).digest()


def main():
    low_priority()
    which, out = sys.argv[1], sys.argv[2]
    p = PE(STEAM if which == "steam" else EPIC)
    img = p.image
    text = p.sec(".text")
    t_lo, t_hi = text["vaddr"], text["vaddr"] + text["vsize"]
    pd = p.pdata()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    funcs = []
    t0 = time.time()
    for k, (b, e, u) in enumerate(pd):
        b, e, u = int(b), int(e), int(u)
        chained = p.chained(u & ~1) if not (u & 1) else False
        code = img[b:e]
        norm = bytearray(code)
        calls, datas, jmps = [], [], []
        pos = 0
        for (addr, size, mnem, ops) in md.disasm_lite(code, b):
            off = addr - b
            pos = off + size
            if BRANCH.match(mnem) and size >= 5 and ops.startswith("0x"):
                tgt = int(ops, 16)
                norm[off + size - 4:off + size] = b"\0\0\0\0"
                if mnem == "call":
                    calls.append((off, tgt))
                elif not (b <= tgt < e):
                    jmps.append((off, tgt))  # tail calls / cross-function jumps
                continue
            m = RIP.search(ops)
            if m:
                disp = int(m.group(2), 0)
                if m.group(1) == "-":
                    disp = -disp
                enc = (disp & 0xFFFFFFFF).to_bytes(4, "little")
                ins = code[off:off + size]
                # the displacement follows ModRM; search from byte 2 so a prefix or opcode
                # byte cannot be mistaken for it, and take the first hit
                i = ins.find(enc, 2)
                if i >= 0:
                    norm[off + i:off + i + 4] = b"\0\0\0\0"
                tgt = addr + size + disp
                datas.append((off, tgt, mnem))
                continue
            m = IMGREL.search(ops)
            if m:
                disp = int(m.group(1), 16)
                if 0x10000 <= disp < p.size_of_image:
                    i = code[off:off + size].find(disp.to_bytes(4, "little"), 2)
                    if i >= 0:
                        norm[off + i:off + i + 4] = b"\0\0\0\0"
                        datas.append((off, disp, "imgrel:" + mnem))
        decoded_to = pos
        funcs.append(dict(
            begin=b, end=e, chained=chained,
            raw=h(code), masked=h(bytes(norm)), decoded=decoded_to == len(code),
            calls=calls, datas=datas, jmps=jmps,
        ))
        if k % 50000 == 0:
            print(which, k, len(pd), "%.0fs" % (time.time() - t0), flush=True)
    with open(out, "wb") as fh:
        pickle.dump(dict(sha256=p.sha256, funcs=funcs), fh, protocol=pickle.HIGHEST_PROTOCOL)
    print(which, "done", len(funcs), "%.0fs" % (time.time() - t0))


if __name__ == "__main__":
    main()
