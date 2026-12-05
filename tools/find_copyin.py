#!/usr/bin/env python3
# find_copyin.py — locate copyin() in a PS4 kernel dump
#
# copyin(uaddr, kaddr, len) copies from user to kernel.
# copyout(kaddr, uaddr, len) copies from kernel to user.
#
# In FreeBSD both live in kern/subr_copyout.c (or similar) so they are
# always close together in the binary.  copyin is usually just before copyout.
#
# Strategy: scan for the prologue pattern, then confirm it is NOT copyout
# (which has the same shape but different argument register order).
#
# usage:
#   py tools\find_copyin.py kernel_1402.bin
#
# After finding the offset, add it to offsets_1402_template.txt:
#   copyin=0xHEX_OFFSET

import sys
import struct

COPYOUT_FILE_OFF = 0x002bdc50   # from ksdk table [30] — skip this one

# copyin prologue on PS4/FreeBSD amd64:
#   test rdx, rdx       48 85 D2
#   je   short +N       74 XX
#   test rsi, rsi       48 85 F6  (or test rdi,rdi = 48 85 FF)
#
# We search for 48 85 D2 74 within ±0x8000 of copyout.

def scan(data: bytes, start: int, end: int):
    hits = []
    i = start
    while i < end - 8:
        if data[i] == 0x48 and data[i+1] == 0x85 and data[i+2] == 0xD2 and data[i+3] == 0x74:
            if i != COPYOUT_FILE_OFF:
                hits.append(i)
        i += 1
    return hits

def main():
    if len(sys.argv) < 2:
        print("usage: py find_copyin.py <kernel_dump.bin>")
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    search_start = max(0, COPYOUT_FILE_OFF - 0x8000)
    search_end   = min(len(data), COPYOUT_FILE_OFF + 0x8000)

    hits = scan(data, search_start, search_end)

    if not hits:
        print("[!] no copyin prologue found near copyout — widening search to ±0x20000")
        search_start = max(0, COPYOUT_FILE_OFF - 0x20000)
        search_end   = min(len(data), COPYOUT_FILE_OFF + 0x20000)
        hits = scan(data, search_start, search_end)

    if not hits:
        print("[!] copyin not found — check copyout offset or search manually")
        return

    for h in hits:
        delta = h - COPYOUT_FILE_OFF
        sign  = "+" if delta >= 0 else "-"
        print(f"  candidate copyin: file_off=0x{h:08x}  (copyout {sign} 0x{abs(delta):x})")
        # print first 12 bytes
        hexb = " ".join(f"{b:02x}" for b in data[h:h+12])
        print(f"    bytes: {hexb}")

    print()
    print("[*] add the best candidate to offsets_1402_template.txt as:")
    print(f"    copyin=0x{hits[0]:08x}")

if __name__ == "__main__":
    main()
