#!/usr/bin/env python3
# extract_sigs.py — pull byte signatures from kernel_1402.bin
# for each known offset, extracts N bytes starting there
# and formats them as C array initializer ready to paste into kprobe.c
#
# usage:
#   python3 extract_sigs.py kernel_1402.bin offsets_1402.txt [--siglen 12]
#
# offsets_1402.txt format (one per line):
#   copyin=0x3A1B40
#   copyout=0x3A1C20
#   setuid=0x2F4800
#   prison0=0x...     <- VA of the LEA/MOV instruction that refs prison0
#   rootvnode=0x...
#   allproc=0x...
#   sysent=0x...
#
# kbase must also be in the file:
#   kbase=0xFFFFFFFF82200000
#
# offsets can be VAs (above 0xFFFF...) or file offsets (small numbers)
# the script auto-detects by comparing against kbase

import sys
import argparse
import struct

RIP_REL_NAMES = {"prison0", "rootvnode", "allproc", "sysent"}

def load_offsets(path: str) -> dict:
    result = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            result[k.strip()] = int(v.strip(), 16)
    return result

def va_to_file_offset(va: int, kbase: int) -> int:
    # PS4 kernel: file offset = VA - kbase  (flat mapping, no segment fudge for text)
    return va - kbase

def extract_sig(data: bytes, file_off: int, siglen: int, name: str) -> list:
    if file_off < 0 or file_off + siglen > len(data):
        return None
    return list(data[file_off : file_off + siglen])

def mask_rip_rel(sig: list, mask_at: int = 3) -> list:
    # zero out 4-byte RIP displacement so the sig is portable
    out = sig[:]
    for i in range(mask_at, min(mask_at + 4, len(out))):
        out[i] = 0x00
    return out

def fmt_c_array(name: str, sig: list, mask_at: int = 0) -> str:
    hex_bytes = ", ".join(f"0x{b:02X}" for b in sig)
    comment = f"  // {len(sig)} bytes"
    if mask_at:
        comment += f", wildcard at [{mask_at}..{mask_at+3}] (RIP disp)"
    return f"static const uint8_t SIG_{name.upper()}[] = {{\n    {hex_bytes}\n}};{comment}"

def main():
    ap = argparse.ArgumentParser(description="Extract kernel signatures from a dump")
    ap.add_argument("kernel",   help="path to kernel dump (flat binary)")
    ap.add_argument("offsets",  help="path to offsets file (key=0xVAL)")
    ap.add_argument("--siglen", type=int, default=12, help="bytes to extract (default 12)")
    args = ap.parse_args()

    with open(args.kernel, "rb") as f:
        data = f.read()

    offs = load_offsets(args.offsets)

    kbase = offs.get("kbase", 0)
    if not kbase:
        print("[!] kbase not found in offsets file — add kbase=0x... line", file=sys.stderr)
        sys.exit(1)

    print(f"// ---- sigs extracted from {args.kernel}")
    print(f"// kbase=0x{kbase:016x}  siglen={args.siglen}")
    print()

    targets = ["copyin", "copyout", "setuid", "prison0", "rootvnode", "allproc", "sysent"]

    for name in targets:
        va = offs.get(name)
        if va is None:
            print(f"// {name}: NOT IN OFFSETS FILE — skipping")
            continue

        # auto-detect VA vs file offset
        if va > kbase:
            file_off = va_to_file_offset(va, kbase)
        else:
            file_off = va  # already a file offset

        sig = extract_sig(data, file_off, args.siglen, name)
        if sig is None:
            print(f"// {name}: out of range (file_off=0x{file_off:x}) — skipping")
            continue

        is_rip = name in RIP_REL_NAMES
        mask_at = 3 if is_rip else 0

        if is_rip:
            sig = mask_rip_rel(sig, mask_at)

        print(fmt_c_array(name, sig, mask_at))
        print()

    print("// ---- paste the above into probe/kprobe.c, replacing the FILL stubs")

if __name__ == "__main__":
    main()
