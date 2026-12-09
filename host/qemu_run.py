"""Run the firmware in QEMU's Arduino Uno emulator (no board needed).

    python host/qemu_run.py                 serial on tcp:127.0.0.1:5678
    python host/qemu_run.py --port 6000

Then, in a second window:
    python host/gateway.py --link tcp:127.0.0.1:5678

The emulated ATmega328P runs the exact firmware.elf that would be flashed.
QEMU emulates the CPU, UART and timers; it does not emulate the ADC (temp
and vcc read as fixed values), EEPROM persistence or the watchdog.
"""
import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_qemu():
    for c in (os.environ.get("QEMU"), shutil.which("qemu-system-avr"),
              r"C:\msys64\ucrt64\bin\qemu-system-avr.exe", r"C:\Program Files\qemu\qemu-system-avr.exe"):
        if c and os.path.exists(c):
            return c
    sys.exit("qemu-system-avr not found: install it with MSYS2  pacman -S mingw-w64-ucrt-x86_64-qemu")


def command(port, elf=None):
    elf = elf or os.path.join(ROOT, "firmware", "firmware.elf")
    if not os.path.exists(elf):
        sys.exit("build the firmware first:  python firmware/build.py")
    return [find_qemu(), "-machine", "arduino-uno", "-bios", elf, "-nographic", "-monitor", "none",
            "-serial", "tcp:127.0.0.1:%d,server=on,wait=off" % port]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=5678)
    ap.add_argument("--elf")
    a = ap.parse_args()
    cmd = command(a.port, a.elf)
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(cmd[0]) + os.pathsep + env["PATH"]
    print("QEMU Arduino Uno: serial on tcp:127.0.0.1:%d  (Ctrl+C to stop)" % a.port, flush=True)
    try:
        subprocess.run(cmd, env=env)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
