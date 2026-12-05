#!/usr/bin/env python3
# find_rip_rel.py — given a pointer global's file offset, find the LEA/MOV
# instruction in .text that RIP-references it, extract its sig bytes.
#
# PS4 kernel text: instructions like
#   48 8D 05 XX XX XX XX  = lea rax, [rip + disp32]   -> rip + 7 + disp32 = target_va
#   48 8B 05 XX XX XX XX  = mov rax, [rip + disp32]   -> same math
#   48 8D 1D XX XX XX XX  = lea rbx, [rip + disp32]
#   48 8D 15 XX XX XX XX  = lea rdx, [rip + disp32]
#
# usage:
#   py tools\find_rip_rel.py kernel_1402.bin <name>=0xFILE_OFFSET [<name>=...]
#
# example:
#   py tools\find_rip_rel.py kernel_1402.bin prison0=0x0111fa18 rootvnode=0x02136e90 allproc=0x01b28538 sysent=0x01102b70

import sys
import struct

RIP_REL_PATTERNS = [
    (b"\x48\x8D\x05", "lea rax,[rip+disp32]"),
    (b"\x48\x8B\x05", "mov rax,[rip+disp32]"),
    (b"\x48\x8D\x1D", "lea rbx,[rip+disp32]"),
    (b"\x48\x8D\x15", "lea rdx,[rip+disp32]"),
    (b"\x48\x8D\x0D", "lea rcx,[rip+disp32]"),
    (b"\x49\x8D\x05", "lea rax,[rip+disp32] (rex.b)"),
    (b"\x48\x8B\x1D", "mov rbx,[rip+disp32]"),
    (b"\x48\x8B\x0D", "mov rcx,[rip+disp32]"),
    (b"\x48\x8B\x15", "mov rdx,[rip+disp32]"),
]
INSTR_LEN = 7   # all above are 3-byte opcode + 4-byte disp32

def get_kbase(data: bytes) -> int:
    if data[:4] != b"\x7fELF":
        return 0
    e_phoff   = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum     = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(min(phnum, 32)):
        ph = e_phoff + i * phentsize
        if struct.unpack_from("<I", data, ph)[0] == 1:  # PT_LOAD
            return struct.unpack_from("<Q", data, ph + 0x10)[0]
    return 0

def search_text_range(data: bytes) -> tuple:
    """Return (text_start, text_end) file offsets covering the kernel .text."""
    if data[:4] != b"\x7fELF":
        return (0, len(data))
    e_phoff   = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum     = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(min(phnum, 32)):
        ph = e_phoff + i * phentsize
        if struct.unpack_from("<I", data, ph)[0] == 1:  # PT_LOAD
            p_offset = struct.unpack_from("<Q", data, ph + 0x08)[0]
            p_filesz = struct.unpack_from("<Q", data, ph + 0x20)[0]
            return (p_offset, p_offset + p_filesz)
    return (0, len(data))

def find_references(data: bytes, target_file_off: int) -> list:
    kbase = get_kbase(data)
    target_va = kbase + target_file_off
    text_start, text_end = search_text_range(data)

    hits = []
    for i in range(text_start, min(text_end, len(data)) - INSTR_LEN):
        for pat, desc in RIP_REL_PATTERNS:
            if data[i:i+3] == pat:
                disp = struct.unpack_from("<i", data, i + 3)[0]   # signed
                rip  = kbase + i + INSTR_LEN                       # VA after instr
                resolved_va = rip + disp
                if resolved_va == target_va:
                    hits.append((i, desc, disp))
    return hits

def fmt_sig(data: bytes, file_off: int, siglen: int = 14) -> str:
    sig = list(data[file_off : file_off + siglen])
    # zero out the 4-byte displacement at index 3
    for j in range(3, 7):
        sig[j] = 0x00
    return "{ " + ", ".join(f"0x{b:02X}" for b in sig) + " }"

def main():
    if len(sys.argv) < 3:
        print("usage: py find_rip_rel.py kernel.bin name=0xOFFSET [name=0xOFFSET ...]")
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    kbase = get_kbase(data)
    if not kbase:
        print("[!] no ELF header / PT_LOAD found — cannot compute VAs")
        sys.exit(1)
    print(f"[*] kbase = 0x{kbase:016x}  (from ELF PT_LOAD[0].p_vaddr)")
    print()

    for arg in sys.argv[2:]:
        name, _, val = arg.partition("=")
        file_off = int(val, 16)
        print(f"[{name}]  file_off=0x{file_off:08x}  va=0x{kbase + file_off:016x}")
        hits = find_references(data, file_off)
        if not hits:
            print("  [!] no RIP-relative reference found — widen search or check offset")
        for (instr_off, desc, disp) in hits[:5]:
            sig = fmt_sig(data, instr_off, 14)
            print(f"  instr_off=0x{instr_off:08x}  ({desc})")
            print(f"  sig[14]  = {sig}")
        print()

    print("// paste the sig lines into probe/kprobe.c SIG_* arrays")
    print("// and set mask_at=3 for these (RIP displacement at byte [3..6])")

if __name__ == "__main__":
    main()

