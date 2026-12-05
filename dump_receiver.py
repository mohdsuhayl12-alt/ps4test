#!/usr/bin/env python3
# dump_receiver.py — receives kernel dump stream from PS4 kdump.c
# writes a flat binary kernel dump + a summary
#
# usage:
#   python3 dump_receiver.py [--port 9998] [--out kernel_1404.bin]

import socket
import struct
import argparse
import os
import sys
import time
from datetime import datetime

DUMP_MAGIC   = 0x344F5053345350   # "PS4DUMP4"
DUMP_TRAILER = 0xDEADC0DEDEADC0DE
PAGE_SIZE    = 0x1000
STATUS_DATA  = 0x01
STATUS_ZERO  = 0x00

def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"connection closed after {len(buf)}/{n} bytes")
        buf += chunk
    return buf

def recv_u64_le(conn):
    return struct.unpack_from("<Q", recv_exact(conn, 8))[0]

def recv_u8(conn):
    return struct.unpack_from("B", recv_exact(conn, 1))[0]

def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"

def receive_dump(conn, out_path):
    print(f"[+] connected — receiving header...")

    magic = recv_u64_le(conn)
    if magic != DUMP_MAGIC:
        raise ValueError(f"bad magic: 0x{magic:016x} (expected 0x{DUMP_MAGIC:016x})")

    kbase     = recv_u64_le(conn)
    kern_size = recv_u64_le(conn)
    npages    = (kern_size + PAGE_SIZE - 1) // PAGE_SIZE

    print(f"[+] kbase      = 0x{kbase:016x}")
    print(f"[+] kern_size  = {human_size(kern_size)}  ({npages} pages)")
    print(f"[+] writing to {out_path}")
    print()

    zero_page  = b"\x00" * PAGE_SIZE
    pages_data = 0
    pages_zero = 0
    start_time = time.time()

    with open(out_path, "wb") as f:
        for i in range(npages):
            status = recv_u8(conn)

            if status == STATUS_DATA:
                page = recv_exact(conn, PAGE_SIZE)
                f.write(page)
                pages_data += 1
            elif status == STATUS_ZERO:
                f.write(zero_page)
                pages_zero += 1
            else:
                raise ValueError(f"unknown page status 0x{status:02x} at page {i}")

            # progress every 256 pages (~1 MB)
            if i % 256 == 0:
                elapsed = time.time() - start_time
                pct     = (i + 1) / npages * 100
                rate    = (i + 1) * PAGE_SIZE / max(elapsed, 0.001)
                eta     = (npages - i - 1) * PAGE_SIZE / max(rate, 1)
                print(f"\r  {pct:5.1f}%  page {i+1}/{npages}"
                      f"  {human_size(rate)}/s  ETA {eta:.0f}s      ",
                      end="", flush=True)

    print(f"\r  100.0%  page {npages}/{npages}                              ")
    print()

    # verify trailer
    trailer = recv_u64_le(conn)
    if trailer != DUMP_TRAILER:
        print(f"[!] bad trailer 0x{trailer:016x} — dump may be truncated")
    else:
        print(f"[+] trailer OK")

    elapsed = time.time() - start_time
    total   = pages_data * PAGE_SIZE
    rate    = total / max(elapsed, 0.001)

    print()
    print("=" * 60)
    print(f"  dump complete  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  output     : {out_path}")
    print(f"  kbase      : 0x{kbase:016x}")
    print(f"  size       : {human_size(total)}")
    print(f"  pages ok   : {pages_data}")
    print(f"  pages zero : {pages_zero}  (unmapped, zeroed in output)")
    print(f"  time       : {elapsed:.1f}s  ({human_size(rate)}/s avg)")
    print("=" * 60)
    print()
    print(f"[*] next step:")
    print(f"    python3 tools/extract_sigs.py {out_path} tools/offsets_1402_template.txt")
    print(f"    (after filling in 14.02 offsets as a reference baseline)")

    return kbase, kern_size

def write_meta(kbase, kern_size, out_path):
    meta_path = out_path.replace(".bin", "_meta.txt")
    with open(meta_path, "w") as f:
        f.write(f"# kernel dump metadata\n")
        f.write(f"# generated {datetime.now().isoformat()}\n")
        f.write(f"kbase=0x{kbase:016x}\n")
        f.write(f"kern_size=0x{kern_size:x}\n")
        f.write(f"dump_file={os.path.basename(out_path)}\n")
    print(f"[+] metadata written to {meta_path}")

def main():
    ap = argparse.ArgumentParser(description="PS4 kernel dump receiver")
    ap.add_argument("--port", type=int, default=9998, help="listen port (default 9998)")
    ap.add_argument("--out",  default="kernel_1404.bin", help="output binary")
    ap.add_argument("--once", action="store_true", help="exit after one dump")
    args = ap.parse_args()

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(1)

    print(f"[*] listening on 0.0.0.0:{args.port}  (waiting for PS4 dump)")
    print(f"[*] output -> {args.out}")
    print()

    while True:
        try:
            conn, addr = srv.accept()
            print(f"[+] connection from {addr[0]}:{addr[1]}")
        except KeyboardInterrupt:
            print("\n[*] stopped.")
            break

        try:
            kbase, kern_size = receive_dump(conn, args.out)
            write_meta(kbase, kern_size, args.out)
        except Exception as e:
            print(f"[!] error: {e}")
        finally:
            conn.close()

        if args.once:
            break

    srv.close()

if __name__ == "__main__":
    main()
