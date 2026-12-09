"""Check, without a board, that the real Uno's watchdog will never reset it.

    python host/watchdog_check.py            (about a minute)

The firmware arms the ATmega328P watchdog with a 64 ms period: if the code
ever runs 64 ms without calling plat_alive(), the chip resets. QEMU does not
emulate the watchdog, so a too-long stretch would only show up on hardware.

This script builds a probe variant of the firmware (-DWDT_PROBE) in which
plat_alive() records the longest gap between two calls, runs it in QEMU with
a fixed 1 ns per instruction (-icount shift=0), drives the complete system
test against it (ping, CoAP, OSCORE, replay/tamper, EDHOC, fuzzing), and
converts the longest gap into time on a real 16 MHz chip:

    QEMU's Timer1 ticks every 62.5 ns of virtual time = 62.5 instructions
    the AVR averages at most ~1.42 cycles per instruction on this code
    (measured with measure_cycles.py; 1.5 is used to be safe)
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "firmware"))
sys.path.insert(0, HERE)
from build import CFLAGS, SRC, find_tool  # noqa: E402
from qemu_run import find_qemu  # noqa: E402

PORT = 5688
PERIOD_MS = 64.0
CPI = 1.5


def main():
    tmp = tempfile.mkdtemp(prefix="wdt_probe_")
    qemu = None
    try:
        elf = os.path.join(tmp, "probe.elf")
        print("building the probe firmware (-DWDT_PROBE) ...")
        subprocess.run([find_tool("avr-gcc")] + CFLAGS + ["-DWDT_PROBE", "-DSCRATCH_MAX=112"] +
                       [os.path.join(ROOT, "firmware", "src", s) for s in SRC] + ["-o", elf], check=True)
        q = find_qemu()
        env = dict(os.environ, PATH=os.path.dirname(q) + os.pathsep + os.environ["PATH"])
        qemu = subprocess.Popen([q, "-machine", "arduino-uno", "-bios", elf, "-nographic", "-monitor", "none",
                                 "-icount", "shift=0,sleep=off",
                                 "-serial", "tcp:127.0.0.1:%d,server=on,wait=off" % PORT],
                                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        print("running the full system test against it (EDHOC included) ...")
        venv_py = os.path.join(os.environ.get("USERPROFILE", ""), "venvs", "uno-iot", "Scripts", "python.exe")
        py = venv_py if os.path.exists(venv_py) else sys.executable
        r = subprocess.run([py, os.path.join(HERE, "test_system.py"), "--link", "tcp:127.0.0.1:%d" % PORT,
                            "--fuzz", "300"], capture_output=True, text=True, timeout=1500)
        out = r.stdout + r.stderr
        res = re.findall(r"^\s*(PASS|FAIL)\s+(.*)$", out, re.M)
        fails = [t for s, t in res if s == "FAIL"]
        m = re.search(r"gap=(\d+)", out)
        if not m:
            print(out)
            sys.exit("could not read gap= from /stats")
        ticks = int(m.group(1))
        instr = ticks * 62.5
        ms = instr * CPI / 16e6 * 1e3
        print("\nsystem test under the probe: %d/%d checks passed" % (len(res) - len(fails), len(res)))
        if fails:
            print(out[-3000:])         # the system test's own output, to see why
        for t in fails:
            print("  FAIL", t)
        print("longest stretch without feeding the watchdog:")
        print("  %d timer ticks = %.0f instructions = about %.1f ms on a real 16 MHz Uno" % (ticks, instr, ms))
        print("  watchdog period %.0f ms -> %s" % (PERIOD_MS, "OK, %.1fx margin" % (PERIOD_MS / ms) if ms < PERIOD_MS / 2
                                                     else "TOO CLOSE: the board could reset"))
        sys.exit(0 if ms < PERIOD_MS / 2 and not fails else 1)
    finally:
        if qemu:
            qemu.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
