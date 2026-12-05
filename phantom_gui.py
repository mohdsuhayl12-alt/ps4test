#!/usr/bin/env python3
# phantom_gui.py — PhantomHEN control panel
# black/red/white theme | realtime IP patching | start/stop all components

import tkinter as tk
from tkinter import ttk, font as tkfont
import subprocess, threading, re, os, sys, queue, time

# ── paths ──────────────────────────────────────────────────────────────────
BASE   = os.path.dirname(os.path.abspath(__file__))
PROBE  = os.path.join(BASE, "probe")
CLANG  = r"C:\Program Files\LLVM\bin\clang.exe"
MAKE   = "make"

PAYLOAD_ENTRY = os.path.join(PROBE, "payload_entry.c")
KDUMP_ENTRY   = os.path.join(PROBE, "kdump_entry.c")
RECEIVER_PY   = os.path.join(BASE, "receiver.py")
DUMP_RX_PY    = os.path.join(BASE, "dump_receiver.py")

# ── theme ──────────────────────────────────────────────────────────────────
BG      = "#0d0d0d"
BG2     = "#1a1a1a"
BG3     = "#252525"
RED     = "#cc0000"
RED2    = "#ff2222"
WHITE   = "#f0f0f0"
GREY    = "#555555"
GREYL   = "#888888"
FONT    = ("Consolas", 10)
FONT_B  = ("Consolas", 10, "bold")
FONT_H  = ("Consolas", 12, "bold")
FONT_T  = ("Consolas", 9)

# ── ip patch helpers ───────────────────────────────────────────────────────
def patch_ip_in_file(path, old_ip, new_ip):
    """replace all quoted IP occurrences in a C source file"""
    if not os.path.isfile(path):
        return False
    with open(path, "r") as f:
        src = f.read()
    # match "192.168.x.x" style strings
    new_src = src.replace(f'"{old_ip}"', f'"{new_ip}"')
    if new_src == src:
        # try without quotes (for bat/py files)
        new_src = re.sub(re.escape(old_ip), new_ip, src)
    if new_src != src:
        with open(path, "w") as f:
            f.write(new_src)
        return True
    return False

def current_ip_in_file(path, pattern):
    """extract first IP-like string matching pattern from file"""
    if not os.path.isfile(path):
        return ""
    with open(path, "r") as f:
        src = f.read()
    m = re.search(pattern, src)
    return m.group(1) if m else ""

# ── process manager ────────────────────────────────────────────────────────
class ManagedProcess:
    def __init__(self, label, cmd, cwd=None, log_cb=None):
        self.label   = label
        self.cmd     = cmd
        self.cwd     = cwd or BASE
        self.log_cb  = log_cb
        self.proc    = None
        self._thread = None

    def _stream(self):
        for line in iter(self.proc.stdout.readline, b""):
            txt = line.decode("utf-8", errors="replace").rstrip()
            if self.log_cb:
                self.log_cb(f"[{self.label}] {txt}")
        self.proc.wait()
        if self.log_cb:
            self.log_cb(f"[{self.label}] process exited (rc={self.proc.returncode})")

    def start(self):
        if self.proc and self.proc.poll() is None:
            return False  # already running
        self.proc = subprocess.Popen(
            self.cmd, cwd=self.cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform=="win32" else 0
        )
        self._thread = threading.Thread(target=self._stream, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try: self.proc.wait(timeout=3)
            except: self.proc.kill()
        self.proc = None

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None

# ── main app ───────────────────────────────────────────────────────────────
class PhantomGUI:
    def __init__(self, root):
        self.root = root
        root.title("PhantomHEN — Control Panel")
        root.configure(bg=BG)
        root.resizable(False, False)

        # read current IPs from source files on startup
        pc_ip  = current_ip_in_file(PAYLOAD_ENTRY, r'RECEIVER_HOST\s+\"([^"]+)\"') or "192.168.1.171"
        ps4_ip = current_ip_in_file(PAYLOAD_ENTRY, r'PS4_IP\s+\"([^"]+)\"')       or "192.168.1.59"

        self._pc_ip  = pc_ip
        self._ps4_ip = ps4_ip

        self.procs = {}  # label -> ManagedProcess
        self._build_ui()
        self._refresh_buttons()

    # ── ui construction ────────────────────────────────────────────────────
    def _build_ui(self):
        r = self.root
        pad = {"padx": 12, "pady": 6}

        # title bar
        hdr = tk.Frame(r, bg=RED, height=4)
        hdr.pack(fill="x")
        tk.Label(r, text="⬡ PHANTOM HEN", bg=BG, fg=RED, font=("Consolas",16,"bold"),
                 anchor="w").pack(fill="x", padx=14, pady=(10,2))
        tk.Label(r, text="PS4 FW 14.04 offset probe + dump control",
                 bg=BG, fg=GREYL, font=FONT_T, anchor="w").pack(fill="x", padx=14)
        tk.Frame(r, bg=GREY, height=1).pack(fill="x", padx=14, pady=8)

        # ── IP section ────────────────────────────────────────────────────
        ip_frame = tk.Frame(r, bg=BG2, bd=0, highlightthickness=1,
                            highlightbackground=GREY)
        ip_frame.pack(fill="x", padx=14, pady=4)
        tk.Label(ip_frame, text="  NETWORK CONFIG", bg=BG2, fg=RED,
                 font=FONT_B, anchor="w").pack(fill="x", padx=8, pady=(8,2))

        self._make_ip_row(ip_frame, "PC (receiver) IP",
                          self._pc_ip,  self._on_pc_ip_change,  "_pc_entry")
        self._make_ip_row(ip_frame, "PS4 target IP",
                          self._ps4_ip, self._on_ps4_ip_change, "_ps4_entry")
        tk.Frame(ip_frame, bg=BG2, height=6).pack()

        # ── process controls ───────────────────────────────────────────────
        ctrl_frame = tk.Frame(r, bg=BG2, bd=0, highlightthickness=1,
                              highlightbackground=GREY)
        ctrl_frame.pack(fill="x", padx=14, pady=4)
        tk.Label(ctrl_frame, text="  PROCESSES", bg=BG2, fg=RED,
                 font=FONT_B, anchor="w").pack(fill="x", padx=8, pady=(8,2))

        self._btn_refs = {}
        self._status_refs = {}
        procs_def = [
            ("receiver",    "Probe Receiver :9999",    self._start_receiver,    self._stop_receiver),
            ("dump_rx",     "Dump Receiver  :9998",    self._start_dump_rx,     self._stop_dump_rx),
            ("build",       "Build ELF",               self._start_build,       self._stop_build),
            ("deploy",      "Deploy (HTTP serve)",     self._start_deploy,      self._stop_deploy),
        ]
        for key, label, start_fn, stop_fn in procs_def:
            self._make_proc_row(ctrl_frame, key, label, start_fn, stop_fn)
        tk.Frame(ctrl_frame, bg=BG2, height=6).pack()

        # ── log console ───────────────────────────────────────────────────
        tk.Frame(r, bg=GREY, height=1).pack(fill="x", padx=14, pady=6)
        log_hdr = tk.Frame(r, bg=BG)
        log_hdr.pack(fill="x", padx=14)
        tk.Label(log_hdr, text="LOG", bg=BG, fg=RED, font=FONT_B).pack(side="left")
        tk.Button(log_hdr, text="clear", bg=BG3, fg=GREYL, font=FONT_T,
                  relief="flat", bd=0, cursor="hand2",
                  command=self._clear_log).pack(side="right")

        self._log = tk.Text(r, bg=BG3, fg=WHITE, font=FONT_T,
                            height=12, width=70, bd=0,
                            insertbackground=RED, state="disabled",
                            relief="flat")
        self._log.pack(padx=14, pady=(2,10))
        self._log.tag_config("err",    foreground=RED2)
        self._log.tag_config("ok",     foreground="#44ff88")
        self._log.tag_config("info",   foreground=GREYL)

        # bottom bar
        tk.Frame(r, bg=RED, height=3).pack(fill="x")

    # ── widget helpers ─────────────────────────────────────────────────────
    def _make_ip_row(self, parent, label, default, on_change, attr):
        row = tk.Frame(parent, bg=BG2)
        row.pack(fill="x", padx=12, pady=3)
        tk.Label(row, text=label, bg=BG2, fg=WHITE, font=FONT, width=22,
                 anchor="w").pack(side="left")
        var = tk.StringVar(value=default)
        entry = tk.Entry(row, textvariable=var, bg=BG3, fg=WHITE,
                         font=FONT, bd=0, insertbackground=RED,
                         highlightthickness=1, highlightcolor=RED,
                         highlightbackground=GREY, width=18)
        entry.pack(side="left", padx=4)
        setattr(self, attr, entry)
        # patch on Enter or FocusOut
        entry.bind("<Return>",    lambda e: on_change(var.get()))
        entry.bind("<FocusOut>",  lambda e: on_change(var.get()))

    def _make_proc_row(self, parent, key, label, start_fn, stop_fn):
        row = tk.Frame(parent, bg=BG2)
        row.pack(fill="x", padx=12, pady=3)
        # status dot
        dot = tk.Label(row, text="●", bg=BG2, fg=GREY, font=FONT_B)
        dot.pack(side="left", padx=(0,6))
        self._status_refs[key] = dot
        # label
        tk.Label(row, text=label, bg=BG2, fg=WHITE, font=FONT,
                 width=22, anchor="w").pack(side="left")
        # stop btn
        stop_b = tk.Button(row, text="STOP", bg=BG3, fg=GREYL,
                           font=FONT_B, relief="flat", bd=0, padx=10,
                           cursor="hand2", command=lambda k=key, fn=stop_fn: self._toggle_proc(k,"stop",fn))
        stop_b.pack(side="right", padx=2)
        # start btn
        start_b = tk.Button(row, text="START", bg=RED, fg=WHITE,
                            font=FONT_B, relief="flat", bd=0, padx=10,
                            cursor="hand2", command=lambda k=key, fn=start_fn: self._toggle_proc(k,"start",fn))
        start_b.pack(side="right", padx=2)
        self._btn_refs[key] = (start_b, stop_b)

    # ── ip patching ────────────────────────────────────────────────────────
    def _on_pc_ip_change(self, new_ip):
        new_ip = new_ip.strip()
        if new_ip == self._pc_ip: return
        files = [PAYLOAD_ENTRY, KDUMP_ENTRY]
        ok = all(patch_ip_in_file(f, self._pc_ip, new_ip) for f in files if os.path.isfile(f))
        # also patch bat
        bat = os.path.join(BASE, "build_and_deploy.bat")
        patch_ip_in_file(bat, self._pc_ip, new_ip)
        self._pc_ip = new_ip
        self._log_line(f"PC IP → {new_ip} ({'patched' if ok else 'check paths'})", "ok" if ok else "err")

    def _on_ps4_ip_change(self, new_ip):
        new_ip = new_ip.strip()
        if new_ip == self._ps4_ip: return
        bat = os.path.join(BASE, "build_and_deploy.bat")
        patch_ip_in_file(bat, self._ps4_ip, new_ip)
        self._ps4_ip = new_ip
        self._log_line(f"PS4 IP → {new_ip} (bat patched)", "ok")

    # ── process start/stop ─────────────────────────────────────────────────
    def _toggle_proc(self, key, action, fn):
        fn()
        self.root.after(300, self._refresh_buttons)

    def _start_receiver(self):
        p = self._get_or_create("receiver",
            [sys.executable, RECEIVER_PY,
             "--port", "9999", "--out", "offsets_1404.txt",
             "--header", "offsets_1404.h", "--fw", "1404"])
        if p.start():
            self._log_line("receiver started (port 9999)", "ok")
        else:
            self._log_line("receiver already running", "info")

    def _stop_receiver(self):
        self._stop_key("receiver")

    def _start_dump_rx(self):
        p = self._get_or_create("dump_rx",
            [sys.executable, DUMP_RX_PY, "--port", "9998"])
        if p.start():
            self._log_line("dump_receiver started (port 9998)", "ok")
        else:
            self._log_line("dump_receiver already running", "info")

    def _stop_dump_rx(self):
        self._stop_key("dump_rx")

    def _start_build(self):
        cmd = [
            CLANG, f"--target=x86_64-scei-ps4",
            "-O2", "-std=c11", "-ffreestanding",
            "-fno-stack-protector", "-fPIC", "-fvisibility=hidden",
            "-nostdlib", "-shared", "-Wl,--gc-sections",
            "kprobe.c", "kdump.c", "orbis_net.c",
            "kread_stub.c", "payload_entry.c", "kdump_entry.c",
            "-o", "../ps4probe.elf"
        ]
        p = self._get_or_create("build", cmd, cwd=PROBE)
        p.stop()  # always rebuild fresh
        self.procs["build"] = ManagedProcess("build", cmd, cwd=PROBE, log_cb=self._log_line)
        self.procs["build"].start()
        self._log_line("build started…", "info")
        self.root.after(300, self._refresh_buttons)

    def _stop_build(self):
        self._stop_key("build")

    def _start_deploy(self):
        # simple HTTP server to serve ps4probe.elf to PS4
        cmd = [sys.executable, "-m", "http.server", "8080"]
        p = self._get_or_create("deploy", cmd, cwd=BASE)
        if p.start():
            self._log_line(f"HTTP server started → http://{self._pc_ip}:8080/ps4probe.elf", "ok")
        else:
            self._log_line("HTTP server already running", "info")

    def _stop_deploy(self):
        self._stop_key("deploy")

    def _get_or_create(self, key, cmd, cwd=None):
        if key not in self.procs:
            self.procs[key] = ManagedProcess(key, cmd, cwd=cwd or BASE, log_cb=self._log_line)
        return self.procs[key]

    def _stop_key(self, key):
        if key in self.procs:
            self.procs[key].stop()
            self._log_line(f"{key} stopped", "info")
        self._refresh_buttons()

    # ── ui refresh ─────────────────────────────────────────────────────────
    def _refresh_buttons(self):
        for key, (start_b, stop_b) in self._btn_refs.items():
            running = key in self.procs and self.procs[key].running
            dot = self._status_refs[key]
            if running:
                dot.config(fg=RED2)
                start_b.config(bg=BG3, fg=GREYL, state="disabled")
                stop_b.config(bg=RED, fg=WHITE, state="normal")
            else:
                dot.config(fg=GREY)
                start_b.config(bg=RED, fg=WHITE, state="normal")
                stop_b.config(bg=BG3, fg=GREYL, state="disabled")
        # poll every 2s
        self.root.after(2000, self._refresh_buttons)

    # ── log ────────────────────────────────────────────────────────────────
    def _log_line(self, msg, tag=None):
        def _do():
            self._log.config(state="normal")
            ts = time.strftime("%H:%M:%S")
            self._log.insert("end", f"[{ts}] {msg}\n", tag or "")
            self._log.see("end")
            self._log.config(state="disabled")
        self.root.after(0, _do)

    def _clear_log(self):
        self._log.config(state="normal")
        self._log.delete("1.0", "end")
        self._log.config(state="disabled")


# ── entry ──────────────────────────────────────────────────────────────────
def main():
    root = tk.Tk()
    root.tk_setPalette(background=BG, foreground=WHITE,
                       activeBackground=BG3, activeForeground=WHITE)
    # style scrollbar etc
    style = ttk.Style()
    style.theme_use("default")
    style.configure(".", background=BG, foreground=WHITE)

    app = PhantomGUI(root)

    # center window
    root.update_idletasks()
    w, h = root.winfo_width(), root.winfo_height()
    sw = root.winfo_screenwidth(); sh = root.winfo_screenheight()
    root.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")

    root.mainloop()

if __name__ == "__main__":
    main()
