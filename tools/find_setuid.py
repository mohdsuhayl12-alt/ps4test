#!/usr/bin/env python3
# find_setuid.py — extract setuid() syscall handler from a PS4 kernel dump
#
# The sysent[] table is an array of struct sysent:
#   { int sy_narg; sy_call_t *sy_call; ... }
# setuid is syscall #23, so its handler is at sysent[23].sy_call.
#
# struct sysent layout on PS4 (FreeBSD amd64):
#   offset 0x00: int32_t  sy_narg
#   offset 0x04: int32_t  _pad (or sy_flags)
#   offset 0x08: uint64_t sy_call  <-- function pointer (VA, needs kbase subtraction)
#   ...total entry size: 0x30 bytes (confirmed from ps4dev)
#
# usage:
#   py tools\find_setuid.py kernel_1402.bin
#
# After finding the offset, add it to offsets_1402_template.txt:
#   setuid=0xHEX_OFFSET  (file offset = sy_call_va - kbase)

import sys
import struct

SYSENT_FILE_OFF = 0x01102b70   # IMP_SYSENTS [66] from ksdk table
SYSENT_ENTRY_SZ = 0x30         # sizeof(struct sysent) on PS4 amd64
SETUID_SYSCALL  = 23           # setuid() is syscall 23 in FreeBSD/Orbis

# The sysent[] entry at index N stores a VA (kbase-relative after we subtract kbase).
# But we don't know kbase.  Instead: read the pointer, then search backwards from it
# for the ELF header to recover kbase.

def find_kbase_from_va(data: bytes, va: int) -> int:
    # va is a kernel VA like 0xFFFFFFFF82xxxxxx
    # kbase = va - file_offset_of_function
    # We don't know that directly, but we know the binary starts at kbase.
    # Heuristic: scan backward from va mod len(data) for \x7fELF
    # Only works if the dump includes offset 0 (the ELF header).
    if data[:4] == b"\x7fELF":
        # dump starts at kbase offset 0 — kbase is in the ELF e_entry
        # or we infer: file_offset(sysent) = SYSENT_FILE_OFF
        # so kbase = va - file_offset where file_offset = SYSENT_FILE_OFF
        # but we're reading a pointer from the sysent entry, not sysent itself
        return None  # can't tell without more info
    return None

def main():
    if len(sys.argv) < 2:
        print("usage: py find_setuid.py <kernel_dump.bin>")
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    # Read the sysent entry for syscall 23
    entry_off = SYSENT_FILE_OFF + SETUID_SYSCALL * SYSENT_ENTRY_SZ

    if entry_off + 16 > len(data):
        print(f"[!] sysent entry at 0x{entry_off:x} is out of range (dump too small?)")
        return

    sy_narg  = struct.unpack_from("<I", data, entry_off)[0]
    sy_call_va = struct.unpack_from("<Q", data, entry_off + 8)[0]

    print(f"[*] sysent[{SETUID_SYSCALL}] at file offset 0x{entry_off:08x}")
    print(f"    sy_narg  = {sy_narg}")
    print(f"    sy_call  = 0x{sy_call_va:016x}  (kernel VA)")

    # Try to recover file offset from the VA.
    # The dump's ELF header at offset 0 has e_entry — that's the kernel entry VA.
    # From e_entry and the first PT_LOAD p_vaddr we can get kbase.
    if data[:4] == b"\x7fELF":
        e_entry = struct.unpack_from("<Q", data, 0x18)[0]
        # kbase = p_vaddr of first PT_LOAD, usually == e_entry & ~0xFFF for Orbis
        # Simpler: kbase ≈ sy_call_va & 0xFFFFFFFF00000000 (high bits of kernel VA)
        # Actually: file_off = sy_call_va - kbase.  kbase is at e_entry minus its file offset.
        # For PS4 kernel: p_vaddr of PT_LOAD[0] = kbase.
        e_phoff   = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize = struct.unpack_from("<H", data, 0x36)[0]
        phnum     = struct.unpack_from("<H", data, 0x38)[0]
        for i in range(min(phnum, 32)):
            ph_off = e_phoff + i * phentsize
            p_type  = struct.unpack_from("<I", data, ph_off)[0]
            if p_type == 1:  # PT_LOAD
                p_vaddr = struct.unpack_from("<Q", data, ph_off + 0x10)[0]
                kbase   = p_vaddr
                file_off = sy_call_va - kbase
                print(f"    kbase    = 0x{kbase:016x}  (from ELF PT_LOAD[0].p_vaddr)")
                print(f"    file_off = 0x{file_off:08x}  <- use this as setuid= in template")
                # Print the first 12 bytes at that offset
                if 0 <= file_off < len(data) - 12:
                    hexb = " ".join(f"{data[file_off+j]:02x}" for j in range(12))
                    print(f"    bytes    : {hexb}")
                else:
                    print(f"    [!] file_off 0x{file_off:x} out of range")
                print()
                print(f"[*] add to offsets_1402_template.txt:")
                print(f"    setuid=0x{file_off:08x}")
                return
        print("[!] no PT_LOAD found in dump ELF header")
    else:
        print("[!] dump does not start with ELF header — cannot derive kbase")
        print(f"    if you know kbase, file_off = 0x{sy_call_va:x} - kbase")

if __name__ == "__main__":
    main()
