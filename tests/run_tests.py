"""Build and run the PC unit tests.

    python tests/run_tests.py                 normal build (gcc: MSYS2 UCRT64)
    python tests/run_tests.py --sanitize      AddressSanitizer + UBSan build (clang: MSYS2 CLANG64)
                                              plus the randomised fuzz test of the whole stack
    python tests/run_tests.py --sanitize --fuzz 200000

The firmware's protocol code is compiled for the PC unchanged; only the
platform layer is replaced (tests/plat_host.c). Test keys come from the
RFC 9529 trace (tests/trace_keys), so results can be compared with the
RFC byte for byte.

Install the compilers once in an MSYS2 shell:
    pacman -S mingw-w64-ucrt-x86_64-gcc                       (normal build)
    pacman -S mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-compiler-rt   (--sanitize)
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.join(os.path.dirname(HERE), "firmware")
BUILD = os.path.join(HERE, "build")
COMMON = ["oscore.c", "edhoc.c", "cbor.c", "p256.c", "aes.c", "sha256.c"]
STACK = ["../firmware/src/coap.c", "../firmware/src/net.c", "../firmware/src/slip.c"]
TESTS = {
    "test_crypto": ["test_crypto.c"],
    "test_stack": ["test_stack.c"] + STACK,
}
FUZZ = {"fuzz_stack": ["fuzz_stack.c"] + STACK}


def find(names, fallbacks, hint):
    for c in [os.environ.get("CC")] + [shutil.which(n) for n in names] + fallbacks:
        if c and os.path.exists(c):
            return c
    sys.exit("compiler not found: " + hint)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sanitize", action="store_true", help="ASan + UBSan build with clang, and run the fuzz test")
    ap.add_argument("--fuzz", type=int, default=30000, help="fuzz iterations with --sanitize (default 30000)")
    a = ap.parse_args()

    subprocess.run([sys.executable, os.path.join(HERE, "gen_vectors.py")], check=True, stdout=subprocess.DEVNULL)
    if a.sanitize:
        cc = find(["clang"], [r"C:\msys64\clang64\bin\clang.exe"],
                  "install MSYS2 clang:  pacman -S mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-compiler-rt")
        flags = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
        out = os.path.join(BUILD, "sanitize")
        progs = dict(TESTS, **FUZZ)
    else:
        cc = find(["gcc"], [r"C:\msys64\ucrt64\bin\gcc.exe"],
                  "install MSYS2 gcc:  pacman -S mingw-w64-ucrt-x86_64-gcc")
        flags = ["-O1", "-g"]
        out = BUILD
        progs = TESTS
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(cc) + os.pathsep + env["PATH"]   # compiler + runtime DLLs
    failed = 0
    for name, srcs in progs.items():
        exe = os.path.join(out, name + ".exe")
        files = [os.path.join(HERE, s) for s in srcs] + [os.path.join(FW, "src", s) for s in COMMON] + \
                [os.path.join(HERE, "plat_host.c"), os.path.join(HERE, "trace_keys", "keys.c")]
        cmd = [cc] + flags + ["-std=gnu99", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-unused-function",
                              "-I" + os.path.join(HERE, "trace_keys"), "-I" + os.path.join(FW, "include"),
                              "-I" + HERE, "-o", exe] + files
        print("== building", name, "(sanitizers)" if a.sanitize else "")
        if subprocess.run(cmd, env=env).returncode:
            failed += 1
            continue
        print("== running", name)
        args = [exe] + ([str(a.fuzz)] if name in FUZZ else [])
        failed += subprocess.run(args, env=env).returncode != 0
    print("\nALL TEST PROGRAMS PASSED" if not failed else "\n%d TEST PROGRAM(S) FAILED" % failed)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
