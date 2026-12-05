"""Short check patterns: whole instructions, with relocatable fields wildcarded."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

_md = Cs(CS_ARCH_X86, CS_MODE_64)
_md.detail = True


def masked_tokens(pe, rva, n=16, stop_at_ret=True):
    """List of byte values or None (wildcard) covering whole instructions up to n bytes."""
    code = pe.image[rva:rva + n + 16]
    toks = []
    for ins in _md.disasm(code, rva):
        if len(toks) + ins.size > n:
            break
        b = list(ins.bytes)
        mask = [False] * ins.size
        if ins.disp_size == 4 and ins.disp_offset:
            d = int.from_bytes(bytes(b[ins.disp_offset:ins.disp_offset + 4]), "little", signed=True)
            if "rip" in ins.op_str or 0x10000 <= d < pe.size_of_image:
                for i in range(ins.disp_offset, ins.disp_offset + 4):
                    mask[i] = True
        if (ins.mnemonic == "call" or ins.mnemonic.startswith("j")) and ins.imm_size == 4:
            for i in range(ins.size - 4, ins.size):
                mask[i] = True
        toks += [None if m else x for x, m in zip(b, mask)]
        if stop_at_ret and ins.mnemonic in ("ret", "jmp", "int3"):
            break
    return toks


def to_text(toks):
    return " ".join("??" if t is None else "%02X" % t for t in toks)


def check_pattern(pe, rva, n=16):
    return to_text(masked_tokens(pe, rva, n))


def same_masked(pe_a, a, pe_b, b, n=16):
    """True when both sites decode to the same instructions up to n bytes, relocatables aside."""
    ta = masked_tokens(pe_a, a, n, stop_at_ret=False)
    tb = masked_tokens(pe_b, b, n, stop_at_ret=False)
    return len(ta) > 0 and ta == tb
