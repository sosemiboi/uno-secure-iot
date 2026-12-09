"""Build / flash the Uno firmware without needing make.

    python firmware/build.py            build firmware.elf + firmware.hex, print sizes
    python firmware/build.py size       per-function flash use (largest last)
    python firmware/build.py flash COM5 upload to a real Arduino Uno on COM5
    python firmware/build.py clean

Finds avr-gcc in this order: $AVR_BIN, PATH, the Arduino IDE's copy under
%LOCALAPPDATA%\\Arduino15.
"""
import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = ["main.c", "plat_avr.c", "slip.c", "net.c", "coap.c", "oscore.c", "edhoc.c",
       "cbor.c", "p256.c", "aes.c", "sha256.c", "keys.c"]
CFLAGS = ["-mmcu=atmega328p", "-DF_CPU=16000000UL", "-Os", "-flto", "-std=gnu99",
          "-Wall", "-Wextra", "-Wno-unused-parameter", "-ffunction-sections",
          "-fdata-sections", "-Wl,--gc-sections", "-I" + os.path.join(HERE, "include")]


def find_tool(name):
    exe = name + (".exe" if os.name == "nt" else "")
    if os.environ.get("AVR_BIN"):
        return os.path.join(os.environ["AVR_BIN"], exe)
    p = shutil.which(name)
    if p:
        return p
    base = os.environ.get("LOCALAPPDATA", os.path.expanduser("~/AppData/Local"))
    hits = sorted(glob.glob(os.path.join(base, "Arduino15", "packages", "arduino", "tools",
                                         "*", "*", "bin", exe)))
    if hits:
        return hits[-1]
    sys.exit("cannot find %s: install the Arduino IDE (AVR boards) or set AVR_BIN" % name)


def run(cmd):
    shown = [os.path.basename(cmd[0])] + [c.replace(HERE + os.sep, "") for c in cmd[1:]]
    print(" ".join(shown)[:160])
    subprocess.run(cmd, check=True)


def build():
    if not os.path.exists(os.path.join(HERE, "src", "keys.c")):
        sys.exit("no device keys yet: run  python host/provision.py  once (needs the packages in "
                 "requirements.txt). It writes firmware/src/keys.c, firmware/include/keys.h and "
                 "host/credentials/, which stay on your machine and are never committed.")
    elf = os.path.join(HERE, "firmware.elf")
    run([find_tool("avr-gcc")] + CFLAGS + [os.path.join(HERE, "src", s) for s in SRC] + ["-o", elf])
    run([find_tool("avr-objcopy"), "-O", "ihex", "-R", ".eeprom", elf, os.path.join(HERE, "firmware.hex")])
    subprocess.run([find_tool("avr-size"), "-C", "--mcu=atmega328p", elf], check=True)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    elf = os.path.join(HERE, "firmware.elf")
    if cmd == "build":
        build()
    elif cmd == "size":
        build()
        out = subprocess.run([find_tool("avr-nm"), "--size-sort", "-S", "-C", elf],
                             capture_output=True, text=True, check=True).stdout
        print("\n".join(out.splitlines()[-30:]))
    elif cmd == "flash":
        if len(sys.argv) < 3:
            sys.exit("usage: build.py flash COMx")
        build()
        dude = find_tool("avrdude")
        conf = os.path.join(os.path.dirname(os.path.dirname(dude)), "etc", "avrdude.conf")
        run([dude, "-C", conf, "-p", "atmega328p", "-c", "arduino", "-P", sys.argv[2],
             "-b", "115200", "-D", "-U", "flash:w:%s:i" % os.path.join(HERE, "firmware.hex")])
    elif cmd == "clean":
        for f in ("firmware.elf", "firmware.hex"):
            p = os.path.join(HERE, f)
            if os.path.exists(p):
                os.remove(p)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
