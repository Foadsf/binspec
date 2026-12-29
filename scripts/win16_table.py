#!/usr/bin/env python3
"""Write src/win16.txt from the modules of Windows 3.1: python win16_table.py MODULE... > src/win16.txt

The files must be unpacked (binspec CALC.EX_ --unpack CALC.EXE). Needs the package capstone.
Only names, ordinals and the number of bytes a function takes from the stack are read.
"""
import struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_16


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def names(d, o):
    out = []
    while d[o]:
        n = d[o]
        out.append((d[o + 1 : o + 1 + n].decode("latin-1"), u16(d, o + 1 + n)))
        o += n + 3
    return out


def entries(d, o):
    out, ordinal = {}, 1
    while d[o]:
        count, kind = d[o], d[o + 1]
        o += 2
        for _ in range(count):
            if kind == 0xFF:
                out[ordinal] = (d[o + 3], u16(d, o + 4))
                o += 6
            elif kind:
                out[ordinal] = (kind, u16(d, o + 1))
                o += 3
            ordinal += 1
    return out


def removed(code, at, md):
    """The operand of the first return that the code reaches."""
    first = next(md.disasm(code[at : at + 16], at), None)
    if first is not None and first.mnemonic == "pop":
        return None  # it takes the return address from the stack, and puts it back where it likes
    work, seen = [at], set()
    while work and len(seen) < 20000:
        pc = work.pop()
        while pc not in seen and pc < len(code):
            seen.add(pc)
            i = next(md.disasm(code[pc : pc + 16], pc), None)
            if i is None:
                break
            m = i.mnemonic
            if m in ("retf", "ret", "lret"):
                op = code[pc]
                if op not in (0xCA, 0xCB):
                    return None
                return u16(code, pc + 1) if op == 0xCA else 0
            if m == "iret":
                return None
            if m.startswith(("j", "loop")):
                near = i.op_str.startswith("0x") and ":" not in i.op_str and code[pc] != 0xEA
                if near:
                    work.append(int(i.op_str, 16) & 0xFFFF)
                if m in ("jmp", "ljmp"):
                    break
            pc += i.size
    return None


def main():
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    modules = {}
    for path in sys.argv[1:]:
        d = open(path, "rb").read()
        ne = struct.unpack_from("<I", d, 0x3C)[0]
        if d[ne : ne + 2] != b"NE":
            continue
        resident = names(d, ne + u16(d, ne + 0x26))
        table = {o: n for n, o in names(d, struct.unpack_from("<I", d, ne + 0x2C)[0])[1:] + resident[1:]}
        entry, shift = entries(d, ne + u16(d, ne + 4)), u16(d, ne + 0x32) or 9
        lines = []
        for o in sorted(table):
            n = None
            if o in entry and 1 <= entry[o][0] <= u16(d, ne + 0x1C):
                segment, offset = entry[o]
                sector, length, flags, _ = struct.unpack_from("<4H", d, ne + u16(d, ne + 0x22) + 8 * (segment - 1))
                if not flags & 1:
                    n = removed(d[sector << shift : (sector << shift) + (length or 0x10000)], offset, md)
            lines.append(f"{o} {table[o]} {'-' if n is None else n}")
        modules.setdefault(resident[0][0], lines)
    for m in sorted(modules):
        print("\nMODULE " + m, *modules[m], sep="\n", end="")
    print()


main()
