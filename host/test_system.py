"""End-to-end system test: the real firmware, real packets, a real CoAP
library on the other side.

    python host/test_system.py                  start QEMU + gateway itself
    python host/test_system.py --link COM5      test a real Uno instead
    python host/test_system.py --skip-edhoc     leave out the slow key exchange

Runs: ping, plain CoAP, access control, OSCORE (aiocoap), Echo freshness
recovery, replay + tamper attacks, EDHOC + OSCORE (aiocoap/lakers),
fuzzing, and reads the device's own RAM / timing statistics at the end.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from iplink import udp, parse, COAP_PORT  # noqa: E402
from ping import ping  # noqa: E402
from fuzz import fuzz  # noqa: E402

PY = sys.executable
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name, ("   " + detail) if detail else ""), flush=True)


def client(*args, timeout=60):
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    t0 = time.time()
    r = subprocess.run([PY, os.path.join(HERE, "client.py")] + list(args) + ["--timeout", str(timeout)],
                       capture_output=True, text=True, timeout=timeout + 30, env=env)
    return r.stdout.strip() + r.stderr.strip(), time.time() - t0


# ------------------------------------------------------------ raw OSCORE
# A from-scratch OSCORE client (RFC 8613), independent of aiocoap, used
# to send replayed and tampered messages that a normal library never would.
def hkdf(salt, ikm, info, n):
    import hmac
    import hashlib
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


def cbor_bstr(b):
    return bytes([0x40 | len(b)]) + b


class RawOscore:
    def __init__(self, settings):
        import cbor2
        sid = bytes.fromhex(settings["sender-id_hex"])
        rid = bytes.fromhex(settings["recipient-id_hex"])
        secret = bytes.fromhex(settings["secret_hex"])
        salt = bytes.fromhex(settings["salt_hex"])
        info = lambda i, t, l: cbor2.dumps([i, None, 10, t, l])  # noqa: E731
        self.sid, self.rid = sid, rid
        self.skey = hkdf(salt, secret, info(sid, "Key", 16), 16)
        self.rkey = hkdf(salt, secret, info(rid, "Key", 16), 16)
        self.civ = hkdf(salt, secret, info(b"", "IV", 13), 13)

    def nonce(self, idb, piv):
        n = bytes([len(idb)]) + bytes(7 - len(idb)) + idb + bytes(5 - len(piv)) + piv
        return bytes(a ^ b for a, b in zip(n, self.civ))

    def aad(self, piv):
        arr = bytes([0x85, 0x01, 0x81, 0x0A]) + cbor_bstr(self.sid) + cbor_bstr(piv) + b"\x40"
        return b"\x83\x68Encrypt0\x40" + cbor_bstr(arr)

    def request(self, seq, inner, mid):
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        piv = seq.to_bytes((seq.bit_length() + 7) // 8 or 1, "big")
        ct = AESCCM(self.skey, 8).encrypt(self.nonce(self.sid, piv), inner, self.aad(piv))
        opt = bytes([0x08 | len(piv)]) + piv + self.sid
        return bytes([0x41, 0x02, mid >> 8, mid & 255, 0x99, 0x90 | len(opt)]) + opt + b"\xff" + ct

    def response(self, msg, seq):
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        piv = seq.to_bytes((seq.bit_length() + 7) // 8 or 1, "big")
        tkl = msg[0] & 15
        p, num, osc = 4 + tkl, 0, None
        while p < len(msg) and msg[p] != 0xFF:
            d, l = msg[p] >> 4, msg[p] & 15
            p += 1
            if d == 13:
                d, p = 13 + msg[p], p + 1
            num += d
            if num == 9:
                osc = msg[p:p + l]
            p += l
        if osc is None:
            return msg[1], None
        nonce = self.nonce(self.rid, osc[1:1 + (osc[0] & 7)]) if osc else self.nonce(self.sid, piv)
        pt = AESCCM(self.rkey, 8).decrypt(nonce, msg[p + 1:], self.aad(piv))
        return msg[1], pt


def raw_exchange(sock, payload, sport, timeout=3):
    sock.settimeout(timeout)
    sock.sendto(udp(sport, COAP_PORT, payload), ("127.0.0.1", 5699))
    try:
        while True:
            d, _ = sock.recvfrom(4096)
            proto, x = parse(d)
            if proto == 17 and x["dport"] == sport and len(x["data"]) >= 4 and (x["data"][0] >> 4) & 3 != 2 or \
               proto == 17 and x["dport"] == sport and x["data"][1] != 0:
                return x["data"]
    except socket.timeout:
        return None


# ------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--link", help="COMx of a real Uno (default: start QEMU)")
    ap.add_argument("--skip-edhoc", action="store_true")
    ap.add_argument("--fuzz", type=int, default=1000)
    a = ap.parse_args()
    if not os.path.isdir(os.path.join(HERE, "credentials")):
        sys.exit("no credentials in host/credentials: run  python host/provision.py  once, then  python firmware/build.py")
    if not a.link and not os.path.exists(os.path.join(os.path.dirname(HERE), "firmware", "firmware.elf")):
        sys.exit("firmware/firmware.elf not found: run  python firmware/build.py  first")

    procs = []
    log = open(os.path.join(os.environ.get("TEMP", "."), "uno_gateway.log"), "w")
    try:
        if not a.link:
            sys.path.insert(0, HERE)
            from qemu_run import command
            cmd = command(5678)
            env = dict(os.environ, PATH=os.path.dirname(cmd[0]) + os.pathsep + os.environ["PATH"])
            procs.append(subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            time.sleep(1)
            link = "tcp:127.0.0.1:5678"
        else:
            link = a.link
        procs.append(subprocess.Popen([PY, os.path.join(HERE, "gateway.py"), "--link", link], stdout=log, stderr=log))
        time.sleep(3 if a.link else 2)
        if procs[-1].poll() is not None:
            log.close()
            sys.exit("the gateway did not start:\n" + open(log.name).read()[-600:])
        print("target: %s\n" % ("real Uno on " + a.link if a.link else "QEMU arduino-uno (firmware/firmware.elf)"))

        print("[link]")
        check("ICMP ping, 4/4 replies with intact data", ping(4, quiet=True) == 4)

        print("\n[plain CoAP]")
        out, _ = client("get", "/info")
        check("GET /info -> 2.05", "2.05" in out and "uno-secure-iot" in out, out[:70])
        out, _ = client("get", "/.well-known/core")
        check("GET /.well-known/core lists resources", "</temp>" in out)
        out, _ = client("get", "/temp")
        check("GET /temp without security -> 4.01 refused", "4.01" in out)
        out, _ = client("put", "/led", "1")
        check("PUT /led without security -> 4.01 refused", "4.01" in out)
        out, _ = client("get", "/nope")
        check("GET /nope -> 4.04", "4.04" in out)

        print("\n[OSCORE, pre-shared keys, aiocoap client]")
        out, dt = client("--oscore", "get", "/temp")
        check("first OSCORE request after boot succeeds (Echo handled)", "2.05" in out, "%s  %.2fs" % (out[-40:], dt))
        out, _ = client("--oscore", "put", "/led", "1")
        check("OSCORE PUT /led 1 -> 2.04", "2.04" in out)
        out, _ = client("--oscore", "get", "/led")
        check("OSCORE GET /led -> '1'", "2.05" in out and "'1'" in out)
        out, _ = client("--oscore", "put", "/led", "0")
        out, _ = client("--oscore", "get", "/vcc", "--repeat", "5")
        check("5 OSCORE requests in a row", out.count("2.05") == 5)

        print("\n[attacks, independent raw OSCORE client]")
        settings = json.load(open(os.path.join(HERE, "credentials", "oscore_psk", "settings.json")))
        raw = RawOscore(settings)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        seq = int(time.time()) & 0xFFFFFF
        req = raw.request(seq, b"\x01\xb4info", 0x7001)
        r1 = raw_exchange(s, req, 41001)
        code, pt = raw.response(r1, seq) if r1 else (None, None)
        check("hand-built OSCORE request accepted", pt is not None and pt[:1] == b"\x45", "inner %s" % (pt[:1].hex() if pt else None))
        r2 = raw_exchange(s, req[:2] + b"\x70\x02" + req[4:], 41002)
        check("exact replay (new MID) -> 4.01, not executed", r2 is not None and r2[1] == 0x81)
        bad = bytearray(raw.request(seq + 1, b"\x01\xb4info", 0x7003))
        bad[-3] ^= 0x01
        r3 = raw_exchange(s, bytes(bad), 41003)
        check("tampered ciphertext -> 4.00", r3 is not None and r3[1] == 0x80)
        bad = bytearray(raw.request(seq + 2, b"\x03\xb3led\xff1", 0x7004))
        bad[7] ^= 0x01                                         # Partial IV changed in transit
        r4 = raw_exchange(s, bytes(bad), 41004)
        check("tampered OSCORE option (PIV) -> refused", r4 is not None and r4[1] in (0x80, 0x81),
              "code %d.%02d" % (r4[1] >> 5, r4[1] & 31) if r4 else "no reply")
        r5 = raw_exchange(s, raw.request(seq + 3, b"\x01\xb4info", 0x7005), 41005)
        c5, p5 = raw.response(r5, seq + 3) if r5 else (None, None)
        check("next genuine request still accepted", p5 is not None and p5[:1] == b"\x45")

        if not a.skip_edhoc:
            print("\n[EDHOC key exchange (lakers) + OSCORE, aiocoap client]")
            out, dt = client("--edhoc", "get", "/temp", "--repeat", "3", timeout=600)
            check("EDHOC handshake + 3 OSCORE requests", out.count("2.05") == 3, "total %.1f s" % dt)
            out2, _ = client("get", "/stats")
            counts = " ".join(w.strip("'") for w in out2.split() if w.startswith(("edhoc=", "ms=")))
            check("exactly one EDHOC handshake was needed", "edhoc=1/" in out2, counts)
            for line in out.splitlines():
                print("        " + line)

        print("\n[robustness]")
        ok = fuzz(a.fuzz, seed=int(time.time()), quiet=True)
        check("%d malformed packets, device still answers" % a.fuzz, ok)

        out, _ = client("get", "/stats")
        print("\n[device statistics]\n        " + out)
        try:
            kv = dict(x.split("=") for x in out.split("'")[1].split())
            stack, static = int(kv["stack"]), int(kv["static"])
            if a.link:
                check("RAM: static + peak stack < 2048 bytes", static + stack < 2048, "%d + %d = %d bytes" % (static, stack, static + stack))
            else:
                print("        (RAM numbers in QEMU: static %d B, peak stack %d B)" % (static, stack))
        except Exception:  # noqa: BLE001
            pass
    finally:
        for p in procs[::-1]:
            p.kill()
        log.close()

    npass = sum(ok for _, ok in results)
    print("\n%d/%d checks passed" % (npass, len(results)))
    sys.exit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
