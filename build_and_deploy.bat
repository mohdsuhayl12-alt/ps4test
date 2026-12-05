@echo off
REM build_and_deploy.bat — one-click build + deploy for PhantomHEN kprobe
REM run this on your Windows PC from the kern_dumper\ folder
REM requires: OpenOrbis toolchain installed (adds clang to PATH)
REM           Python 3 installed
REM           PS4 and PC on same network

setlocal

REM ── config ────────────────────────────────────────────────────────
set PS4_IP=192.168.0.107
set PC_IP=192.168.0.118
set PROBE_PORT=9999
set DUMP_PORT=9998
REM ──────────────────────────────────────────────────────────────────

echo.
echo ============================================================
echo  PhantomHEN 14.04 kprobe build + deploy
echo  PS4 : %PS4_IP%
echo  PC  : %PC_IP%:%PROBE_PORT%
echo ============================================================
echo.

REM ── step 1: build ─────────────────────────────────────────────────
echo [1/3] Building payload...
cd probe

REM try OpenOrbis clang first, fall back to plain clang
where x86_64-scei-ps4-clang >nul 2>&1
if %errorlevel%==0 (
    set CC=x86_64-scei-ps4-clang
) else (
    where clang >nul 2>&1
    if %errorlevel%==0 (
        set CC=clang --target=x86_64-elf
    ) else (
        echo [ERROR] No clang found. Install OpenOrbis toolchain first.
        echo         https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain
        pause
        exit /b 1
    )
)

make CC="%CC%" 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Build failed. Check errors above.
    pause
    exit /b 1
)
echo [OK] Build complete: probe\ps4probe.elf
cd ..

REM ── step 2: copy payload to your exploit host folder ───────────────
echo.
echo [2/3] Payload ready at probe\ps4probe.elf
echo       Copy it to your Akatsuki exploit host's payload folder.
echo       (see your Akatsuki setup — usually a payloads\ or www\ subfolder)
echo.

REM ── step 3: start receiver ────────────────────────────────────────
echo [3/3] Starting receiver on port %PROBE_PORT%...
echo       Waiting for PS4 to connect from %PS4_IP%
echo.
echo  >>> Now go trigger the exploit on your PS4 browser <<<
echo.

cd receiver
python3 receiver.py --port %PROBE_PORT% --out offsets_1404.txt --header offsets_1404.h --fw 1404
cd ..

echo.
echo Done. offsets_1404.h is in receiver\offsets_1404.h
echo Copy it into your PhantomHEN source tree.
pause
