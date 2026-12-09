"""Count how many CPU cycles an operation takes on the real ATmega328P,
using QEMU's instruction-counting plugins (no board needed).

    python host/measure_cycles.py            P-256, AES block, AES-CCM
    python host/measure_cycles.py p256       just one of them

How it works: a small variant of main.c calls the operation between two
marker functions. QEMU runs it with the "hotblocks" plugin (how many times
each basic block executed) and "stoptrigger" (stop at a marker). Every
instruction in every block is given its cycle count from the AVR datasheet;
the difference between the two markers is the operation's cost.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "firmware"))
from build import find_tool, SRC  # noqa: E402

COST = {"mul": 2, "muls": 2, "mulsu": 2, "fmul": 2, "ld": 2, "st": 2, "ldd": 2, "std": 2, "lds": 2,
        "sts": 2, "lpm": 3, "push": 2, "pop": 2, "call": 4, "rcall": 3, "ret": 4, "reti": 4,
        "jmp": 3, "rjmp": 2, "ijmp": 2, "icall": 3, "adiw": 2, "sbiw": 2, "sbi": 2, "cbi": 2,
        "cpse": 1.5, "sbrc": 1.5, "sbrs": 1.5, "sbic": 1.5, "sbis": 1.5}

OPS = {
    "p256": ("one P-256 scalar multiplication",
             "static uint8_t k[32] = {0xe2,0xf4,0x12,0x67,0x77,0x20,0x5e,0x85,0x3b,0x43,0x7d,0x6e,0xac,"
             "0xa1,0xe1,0xf7,0x53,0xcd,0xcc,0x3e,0x2c,0x69,0xfa,0x88,0x4b,0x0a,0x1a,0x64,0x09,0x77,0xe4,0x18};"
             "static uint8_t out[32];", "p256_mul(out, k, 0, 0, 0);"),
    "aes": ("one AES-128 block",
            "static uint8_t key[16] = {1}, blk[16];", "aes128_encrypt(key, blk, blk);"),
    "ccm": ("AES-CCM encrypt + decrypt (32 B message, 20 B AAD)",
            "static uint8_t key[16] = {1}, nonce[13], aad[20], msg[32], tag[8];",
            "ccm_encrypt(key, nonce, aad, 20, msg, 32, tag); ccm_decrypt(key, nonce, aad, 20, msg, 32, tag);"),
}

MAIN = """#include <stdint.h>
#include "plat.h"
#include "crypto.h"
#include "p256.h"
void plat_init(void);
__attribute__((noinline, used)) void mark_a(void) { __asm__ volatile("nop"); }
__attribute__((noinline, used)) void mark_b(void) { __asm__ volatile("nop"); }
%s
int main(void) { plat_init(); mark_a(); %s mark_b(); for (;;) ; }
"""


def qemu():
    for c in (shutil.which("qemu-system-avr"), r"C:\msys64\ucrt64\bin\qemu-system-avr.exe"):
        if c and os.path.exists(c):
            return c
    sys.exit("qemu-system-avr not found")


def plugin(name):
    base = os.path.join(os.path.dirname(os.path.dirname(qemu())), "lib", "qemu", "plugins")
    for sub in ("contrib", "test"):
        for ext in (".dll", ".so"):
            p = os.path.join(base, sub, "lib" + name + ext)
            if os.path.exists(p):
                return p
    sys.exit("QEMU plugin %s not found (MSYS2's qemu package ships them)" % name)


def block_cycles(profile, disasm):
    ins = {}
    for line in disasm.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*\t(\S+)", line)
        if m:
            ins[int(m.group(1), 16)] = m.group(2)
    addrs = sorted(ins)
    idx = {a: i for i, a in enumerate(addrs)}
    cyc = n = 0
    for line in profile.splitlines():
        m = re.match(r"0x([0-9a-f]+), \d+, (\d+), (\d+)", line)
        if not m or int(m.group(1), 16) not in idx:
            continue
        pc, ic, ec = int(m.group(1), 16), int(m.group(2)), int(m.group(3))
        c = sum(COST.get(op, 1.5 if op.startswith("br") else 1)
                for op in (ins[addrs[idx[pc] + k]] for k in range(ic)))
        cyc += c * ec
        n += ic * ec
    return cyc, n


def measure(key):
    what, decl, call = OPS[key]
    tmp = tempfile.mkdtemp(prefix="unocyc_")
    try:
        src = [os.path.join(ROOT, "firmware", "src", s) for s in SRC if s != "main.c"]
        mainc = os.path.join(tmp, "main.c")
        open(mainc, "w").write(MAIN % (decl, call))
        elf = os.path.join(tmp, "m.elf")
        subprocess.run([find_tool("avr-gcc"), "-mmcu=atmega328p", "-DF_CPU=16000000UL", "-Os", "-flto",
                        "-std=gnu99", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                        "-I" + os.path.join(ROOT, "firmware", "include"), mainc] + src + ["-o", elf], check=True)
        syms = subprocess.run([find_tool("avr-nm"), elf], capture_output=True, text=True).stdout
        dis = subprocess.run([find_tool("avr-objdump"), "-d", elf], capture_output=True, text=True).stdout
        res = []
        for mark in ("mark_a", "mark_b"):
            addr = re.search(r"([0-9a-f]+) T %s\n" % mark, syms).group(1)
            out = subprocess.run([qemu(), "-machine", "arduino-uno", "-bios", elf, "-nographic", "-monitor", "none",
                                  "-serial", "null", "-plugin", plugin("hotblocks") + ",limit=10000",
                                  "-plugin", plugin("stoptrigger") + ",addr=0x" + addr, "-d", "plugin"],
                                 capture_output=True, text=True, timeout=1800)
            res.append(block_cycles(out.stdout + out.stderr, dis))
        cyc, n = res[1][0] - res[0][0], res[1][1] - res[0][1]
        t = cyc / 16e6
        print("%-55s %12d instr %13d cycles  %s" % (what, n, cyc, "%.2f s" % t if t >= 1 else "%.2f ms" % (t * 1e3)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    keys = sys.argv[1:] or ["aes", "ccm", "p256"]
    bad = [k for k in keys if k not in OPS]
    if bad:
        sys.exit(__doc__.split("How it works")[0].rstrip() + chr(10)*2 + "choices: " + ", ".join(OPS))
    for k in keys:
        measure(k)
