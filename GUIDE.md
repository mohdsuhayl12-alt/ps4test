# PhantomHEN 14.04 — Offset Discovery Guide

> **Goal:** run the kprobe payload on your PS4 (fw 14.04), have it phone
> home to your PC, and get a ready-to-use `offsets_1404.h` header file.

---

## 🗺️ What's happening (plain English)

```
PS4 browser                     Your PC
─────────────────               ──────────────────────
1. visit exploit page           
2. webkit RCE fires             
3. kprobe.c runs:               
   • finds kernel base          
   • scans for 7 functions      
   • sends results ──────────▶  receiver.py prints table
                                writes offsets_1404.h
```

The PS4 never had the offsets for 14.04 — this tool finds them
automatically by scanning the live kernel in memory.

---

## 📋 What you need

| Thing | Where to get it |
|-------|----------------|
| Python 3.x | already on your PC |
| OpenOrbis toolchain | https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain |
| Your PS4 on fw 14.04 | you have this |
| PS4 and PC on same Wi-Fi | same router is fine |

---

## 🔧 Step 1 — Find your PC's IP address

You need to put your PC's IP into two files so the PS4 knows where to send results.

**On Windows — open PowerShell and run:**
```
ipconfig
```
Look for the line that says **IPv4 Address** under your Wi-Fi adapter.
It'll look like `192.168.1.X` — write down that number.

> 💡 Example: if it says `192.168.1.42`, your IP is `192.168.1.42`

---

## ✏️ Step 2 — Put your IP into the two entry files

Open **`probe/payload_entry.c`** in any text editor.

Find this line near the top:
```c
#define RECEIVER_HOST  "192.168.1.X"   // FILL
```
Replace `192.168.1.X` with your actual IP. Example:
```c
#define RECEIVER_HOST  "192.168.1.42"
```

Now open **`probe/kdump_entry.c`** and do the exact same thing:
```c
#define DUMP_HOST  "192.168.1.X"   // FILL
```
→ becomes:
```c
#define DUMP_HOST  "192.168.1.42"
```

> ⚠️ Both files need the same IP. If they're different, the dump stage
> will connect to the wrong place.

---

## 🔌 Step 3 — Wire up the socket functions

Open **`probe/orbis_net.c`**.

Your webkit RCE loader needs to give us a pointer to `sceKernelDlsym`
(it's how PS4 payloads look up system functions at runtime).

Find this line:
```c
dlsym_fn g_dlsym = 0;
```

In your loader code (wherever you call `ps4_probe_entry()`), add:
```c
// set this BEFORE calling ps4_probe_entry()
extern dlsym_fn g_dlsym;
g_dlsym = (dlsym_fn)your_resolve("sceKernelDlsym");
```

> 💡 If your Akatsuki loader already has sceKernelDlsym wired somewhere,
> just point `g_dlsym` at it. The variable is a plain function pointer
> in orbis_net.c — you can set it from anywhere in your payload.

---

## 📖 Step 4 — Wire the kernel read (for the dump stage only)

> ⏭️ **Skip this if you only want offsets** (kprobe stage). The dump
> stage is optional — kprobe works without it.

Open **`probe/kread_stub.c`**. The comments show three shapes.
Pick whichever matches your Akatsuki build:

**Shape A** (most common — direct copyout function pointer):
```c
// you already have something like:
//   typedef int (*copyout_t)(uint64_t kva, uint64_t uva, size_t len);
//   extern copyout_t g_copyout;

int chain_kread(uint64_t kva, void *dst, size_t len) {
    return g_copyout(kva, (uint64_t)dst, len);
}
```

**Shape B** (Akatsuki exports a named read function):
```c
extern int sce_kernel_read(uint64_t kaddr, void *buf, size_t sz);

int chain_kread(uint64_t kva, void *dst, size_t len) {
    return sce_kernel_read(kva, dst, len);
}
```

Just replace the `return -1;` placeholder body with whichever fits.

---

## 🔨 Step 5 — Build the payload

Make sure the OpenOrbis toolchain is installed and on your PATH, then:

```bash
cd probe/
make
```

You should see:
```
clang ... -c kprobe.c -o kprobe.o
clang ... -c kdump.c  -o kdump.o
...
clang ... -o ps4probe.elf
```

> ❌ If you get `clang: command not found`, edit the top of `Makefile`
> and set `TOOLCHAIN_PREFIX` to the full path of your OpenOrbis clang.

The output is **`ps4probe.elf`** — this is what your JS payload loads.

---

## 🖥️ Step 6 — Start the receiver on your PC

Open a terminal (PowerShell or cmd) and `cd` to the `receiver/` folder.

Run:
```bash
python3 receiver.py
```

You should see:
```
[*] listening on 0.0.0.0:9999  (waiting for PS4 probe)
[*] output -> offsets.txt  |  header -> offsets_1404.h
```

> 💡 Leave this running. It waits for the PS4 to connect.

> ⚠️ **Windows Firewall:** if Windows asks "do you want to allow Python
> to access the network?" — click **Allow**. If it doesn't ask and
> nothing arrives, open Windows Firewall and manually allow inbound
> TCP on port 9999.

---

## 🎮 Step 7 — Trigger the payload on your PS4

1. Make sure your PS4 is on the **same Wi-Fi network** as your PC
2. Open the PS4 browser
3. Navigate to your exploit host (Akatsuki jailbreak page)
4. Wait for the exploit to run — it'll fire `ps4_probe_entry()` automatically

---

## ✅ Step 8 — Read the results

Back on your PC, the receiver will print something like:

```
[+] connection from 192.168.1.55:XXXXX

============================================================
  PS4 kernel probe result  —  2026-12-04 10:45:00
  firmware guess: 14.0x (label: 1404)
============================================================
  kbase      = 0xffffffff96810000  (27.2 MB image)

  [OK ]  copyin       = 0xffffffff96a1b0b0  (+0x002b88b0) ✓ wait no, kASLR shifts this
  [OK ]  copyout      = 0xffffffff96a68c50  (+0x002bdc50)
  [OK ]  setuid       = 0xffffffff9687d000  (+0x000c3000)  ← example values
  [OK ]  prison0      = 0xffffffff979cfa18  (+0x0111fa18)
  [OK ]  rootvnode    = 0xffffffff98946e90  (+0x02136e90)
  [OK ]  allproc      = 0xffffffff98338538  (+0x01b28538)
  [OK ]  sysent       = 0xffffffff97912b70  (+0x01102b70)

  found:   copyin, copyout, setuid, prison0, rootvnode, allproc, sysent
============================================================
```

**🎉 All 7 showing `[OK]` = success.**

Two files are written automatically:
- `offsets.txt` — raw key=value pairs
- `offsets_1404.h` — ready-to-paste C header with `#define OFFSET_*` macros

---

## 🩺 Troubleshooting

### Nothing arrives on the receiver

| Symptom | Fix |
|---------|-----|
| Receiver just sits there | PS4 and PC not on same network — check router |
| Windows Firewall blocked it | Allow Python inbound on port 9999 |
| Wrong IP in payload | Re-check Step 2 — `ipconfig` on the PC |
| `g_dlsym` is null | orbis_net_init returns -1 — set g_dlsym in your loader |

### Some offsets show `[MISS]`

A `[MISS]` means the byte signature for that function wasn't found in
the 14.04 kernel. The sig was extracted from 14.02 — Sony may have
changed enough code around that function that the surrounding bytes differ.

**How to fix a missing sig:**

1. Wait until you can dump the full 14.04 kernel (dump stage, Steps 4+)
2. Run `tools/extract_sigs.py kernel_1404.bin <known_offset_hex> 14`
3. Update the matching `SIG_*` array in `probe/kprobe.c`
4. Rebuild and re-run

### `error=` appears instead of offsets

| Error code | Meaning |
|-----------|---------|
| `error=-1` | null result pointer (shouldn't happen) |
| `error=-2` | kbase not found — SIDT walk failed |

`-2` means the IDT walk couldn't find the ELF header. This can happen
if SMAP is still on (kexploit didn't fully run yet). Make sure the
kexploit fires before `ps4_probe_entry()` is called.

---

## 📁 File map

```
kern_dumper/
├── probe/
│   ├── kprobe.c          ← scanner — real 14.02 sigs baked in
│   ├── kprobe.h          ← result struct + API
│   ├── kdump.c           ← kernel dump streamer
│   ├── kdump.h
│   ├── orbis_net.c       ← sceNet* resolver  ✏️ set g_dlsym
│   ├── kread_stub.c      ← chain_kread       ✏️ wire your kread
│   ├── payload_entry.c   ← stage 1 entry     ✏️ set RECEIVER_HOST
│   ├── kdump_entry.c     ← stage 2 entry     ✏️ set DUMP_HOST
│   └── Makefile
├── receiver/
│   ├── receiver.py       ← run this on PC (port 9999)
│   └── dump_receiver.py  ← run this for kernel dump (port 9998)
└── tools/
    ├── extract_sigs.py   ← extract new sigs from a kernel bin
    └── offsets_1402_template.txt
```

**Items marked ✏️ are the only things you need to change.**

---

## 🔄 After you get the offsets

Copy `offsets_1404.h` into your PhantomHEN source tree and replace the
`offsets_1402` values with the new ones. The macros are named
`OFFSET_COPYIN_1404`, `OFFSET_COPYOUT_1404`, etc. — drop them into
your firmware detection table alongside the existing 14.02 entries.
