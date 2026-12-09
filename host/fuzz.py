"""Throw malformed packets at the Uno and check it survives.

    python host/fuzz.py              1000 packets
    python host/fuzz.py -n 5000 --seed 7

Mixes: random bytes, truncated/oversized IPv4, bad checksums, valid UDP
carrying mutated CoAP (bit flips, random options, huge lengths), and
mutated OSCORE / EDHOC payloads. Afterwards the Uno must still answer a
ping and GET /info. Every packet goes in through gateway.py's raw port.
"""
import argparse
import os
import random
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iplink import udp, ipv4, parse, COAP_PORT  # noqa: E402
from ping import ping  # noqa: E402

SEEDS = [
    bytes.fromhex("4101aaaa77b4696e666f"),                            # GET /info
    bytes.fromhex("4102bbbb6692090142ff") + os.urandom(20),          # OSCORE-ish
    bytes.fromhex("4102cccc66bb2e77656c6c2d6b6e6f776e056564686f63fff503820602"),  # EDHOC m1 start
    bytes.fromhex("40000001"),                                       # CoAP ping
]


def mutate(rng, b):
    b = bytearray(b)
    for _ in range(rng.randint(1, 6)):
        op = rng.randint(0, 4)
        if op == 0 and b:
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif op == 1:
            b.insert(rng.randrange(len(b) + 1), rng.randrange(256))
        elif op == 2 and len(b) > 1:
            del b[rng.randrange(len(b))]
        elif op == 3:
            b += os.urandom(rng.randint(1, 40))
        elif op == 4 and b:
            b[rng.randrange(len(b))] = rng.choice([0x00, 0xFF, 0xDD, 0xED, 0x0D, 0xC0, 0xDB])
    return bytes(b)


def make(rng):
    k = rng.randint(0, 9)
    if k == 0:
        return os.urandom(rng.randint(1, 200))                          # garbage
    if k == 1:
        p = bytearray(udp(40001, COAP_PORT, rng.choice(SEEDS)))
        p[rng.randrange(20)] ^= 0xFF                                   # broken IPv4 header
        return bytes(p)
    if k == 2:
        p = udp(40001, COAP_PORT, rng.choice(SEEDS))
        return p[:rng.randint(1, len(p))]                              # truncated
    if k == 3:
        return udp(40001, COAP_PORT, os.urandom(rng.randint(0, 160)))  # random CoAP
    if k == 4:
        return ipv4(rng.choice([1, 6, 17, 50, 255]), os.urandom(rng.randint(0, 60)))
    if k == 5:
        return udp(40001, COAP_PORT, b"\x41\x01\x00\x01\x77" + bytes([0xEE, 0xFF, 0xFF]) + os.urandom(8))  # huge option
    return udp(40001, COAP_PORT, mutate(rng, rng.choice(SEEDS)))       # mutated valid CoAP


def fuzz(n=1000, seed=1, host="127.0.0.1", raw_port=5699, quiet=False):
    rng = random.Random(seed)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.01)
    for i in range(n):
        s.sendto(make(rng), (host, raw_port))
        time.sleep(0.004)                     # 115200 baud is ~11 kB/s: don't flood the UART
        try:
            while True:
                s.recvfrom(4096)              # drain replies
        except (socket.timeout, ConnectionResetError):
            pass
        if not quiet and (i + 1) % 250 == 0:
            print("sent %d/%d" % (i + 1, n), flush=True)
    # Let the device work through its backlog (a real Uno spends ~45 ms of
    # crypto on every OSCORE-shaped packet): wait until it is quiet for 1.5 s.
    s.settimeout(1.5)
    end = time.time() + 60
    try:
        while time.time() < end:
            s.recvfrom(4096)
    except (socket.timeout, ConnectionResetError):
        pass
    alive = ping(3, host, raw_port, quiet=True)
    s.settimeout(3)
    s.sendto(udp(40002, COAP_PORT, bytes.fromhex("4101abcd77b4696e666f")), (host, raw_port))
    info = b""
    try:
        while True:
            d, _ = s.recvfrom(4096)
            proto, x = parse(d)
            if proto == 17 and x["dport"] == 40002:
                info = x["data"]
                break
    except socket.timeout:
        pass
    ok = alive == 3 and b"uno-secure-iot" in info
    if not quiet:
        print("after %d malformed packets: ping %d/3, GET /info %s -> %s" % (n, alive, "ok" if info else "no reply", "SURVIVED" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    sys.exit(0 if fuzz(a.n, a.seed) else 1)
