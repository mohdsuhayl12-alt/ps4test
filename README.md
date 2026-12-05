# 👻 PhantomHEN 14.04 — Tester Guide
> Step-by-step walkthrough to probe, dump, and collect kernel offsets from PS4 FW 14.04

---

## 🧰 What You Need Before Starting

| Item | Details |
|------|---------|
| 💻 PC | Windows 10/11, Python 3.10+, LLVM clang installed |
| 🎮 PS4 | Firmware **14.04**, on the same LAN as your PC |
| 🌐 Network | PS4 and PC on the same router (same subnet) |
| 📂 Project | `C:\Users\iDntUseModz\Desktop\kern_dumper\` |

---

## 🔢 Step 1 — Find Your IPs

**On your PC:**
1. Press `Win + R` → type `cmd` → hit Enter
2. Type `ipconfig` and hit Enter
3. Find your **IPv4 Address** under your network adapter
   - Example: `192.168.1.171`

**On your PS4:**
1. Go to ⚙️ **Settings** → **Network** → **View Connection Status**
2. Note down the **IP Address**
   - Example: `192.168.1.59`

---

## 🖥️ Step 2 — Launch the Control Panel

1. Open **File Explorer** and go to:
   ```
   C:\Users\iDntUseModz\Desktop\kern_dumper\
   ```
2. Double-click **`phantom_gui.py`**
   - Or right-click → **Open with** → **Python**
3. The black/red control panel window will appear ✅

---

## 📡 Step 3 — Set Your IPs in the GUI

1. In the **PC (receiver) IP** field:
   - Clear the existing IP
   - Type your PC's IP (from Step 1)
   - Press **Enter** ← this patches the source files automatically!

2. In the **PS4 target IP** field:
   - Clear the existing IP
   - Type your PS4's IP (from Step 1)
   - Press **Enter**

> 💡 You'll see `[HH:MM:SS] PC IP → x.x.x.x (patched)` in the log if it worked

---

## ▶️ Step 4 — Start the Receivers

Start **both** receivers before triggering anything on the PS4.

### 4a — Start the Probe Receiver
1. Click the red **START** button next to **Probe Receiver :9999**
2. The dot next to it turns 🔴 red = running
3. Log shows: `[HH:MM:SS] receiver started (port 9999)` ✅

### 4b — Start the Dump Receiver
1. Click the red **START** button next to **Dump Receiver :9998**
2. Dot turns 🔴 red = running
3. Log shows: `[HH:MM:SS] dump_receiver started (port 9998)` ✅

> ⚠️ If either says `already running` — that's fine, it was already going

---

## 🔨 Step 5 — Build the ELF Payload

1. Click **START** next to **Build ELF**
2. The log will stream clang output — watch for errors
3. A successful build ends with **no error lines** and creates:
   ```
   C:\Users\iDntUseModz\Desktop\kern_dumper\ps4probe.elf
   ```
4. The build process dot goes grey again when finished (it's a one-shot, not a daemon)

> ❌ If you see `error:` lines in the log — screenshot them and share

---

## 🌍 Step 6 — Serve the ELF to Your PS4

1. Click **START** next to **Deploy (HTTP serve)**
2. Dot turns 🔴 red = HTTP server is live on port 8080
3. Log shows the URL your PS4 will fetch from:
   ```
   http://192.168.1.171:8080/ps4probe.elf
   ```
4. Test it on your PC browser — navigate to that URL, it should download the file ✅

---

## 🎮 Step 7 — Trigger the Exploit on PS4

1. On your PS4, open the **Internet Browser**
2. Navigate to your Akatsuki exploit host URL
   - Example: `http://192.168.1.171:8000` (or your cloudflare tunnel URL)
3. The exploit chain runs:
   - Webkit RCE fires 💥
   - Kernel exploit escalates privileges 🔑
   - `ps4_probe_entry()` is called
   - Probe connects back to your PC on **port 9999**
   - Kernel pages stream back on **port 9998**

---

## 📊 Step 8 — Check the Results

After the PS4 browser loads the exploit page and runs:

**In the GUI log**, you should see incoming data like:
```
[receiver] connected: 192.168.1.59:XXXXX
[receiver] copyin     offset: 0x...
[receiver] copyout    offset: 0x...
[receiver] setuid     offset: 0x...
[receiver] prison0    ptr:    0x...
[receiver] rootvnode  ptr:    0x...
[receiver] allproc    ptr:    0x...
[receiver] sysent     ptr:    0x...
```

**Output files created in `kern_dumper\`:**
| File | Contents |
|------|---------|
| 📄 `offsets_1404.txt` | Human-readable offset list |
| 📄 `offsets_1404.h` | C header — drop into HEN source |

---

## 🛑 Step 9 — Stopping Everything

When done:
1. Click **STOP** next to each running process (dots go grey)
2. Close the GUI window

---

## 🔁 Doing It Again (Re-run)

If you need to re-run after changing something:
1. Update IPs if needed (just type + Enter in the fields)
2. Click **START** on Build ELF first if you changed source
3. Click **START** on both receivers
4. Trigger exploit on PS4 again

---

## 🚨 Troubleshooting

| Problem | Fix |
|---------|-----|
| 🔴 Build has `error:` lines | Check log, likely a missing file — verify all `.c` files are in `probe\` folder |
| 📡 No connection in log after exploit | Check PS4 and PC are on same network; check Windows Firewall isn't blocking ports 9998/9999/8080 |
| 🌐 PS4 can't reach exploit page | Make sure your exploit host (forward.py / cloudflare tunnel) is running |
| ❓ GUI won't open | Right-click `phantom_gui.py` → Open with Python 3 |
| 📄 `offsets_1404.txt` is empty | Exploit ran but probe didn't connect — receiver may not have been started first |

---

## 🔥 Firewall Quick-Fix (if connections are blocked)

Run this in an **Admin PowerShell**:
```powershell
New-NetFirewallRule -DisplayName "PhantomHEN" -Direction Inbound -Protocol TCP -LocalPort 8080,9998,9999 -Action Allow
```

---

## ✅ Success Checklist

- [ ] Both receiver dots are 🔴 red before triggering PS4
- [ ] `ps4probe.elf` exists in `kern_dumper\` after build
- [ ] HTTP server dot is 🔴 red (port 8080)
- [ ] PS4 browser shows exploit page loaded
- [ ] Log shows `connected:` from PS4's IP
- [ ] `offsets_1404.h` exists with 7+ offset definitions

---

*PhantomHEN — FW 14.04 offset probe // iDntUseModz*
