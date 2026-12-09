"""ICMP ping to the Uno through gateway.py's raw port.

    python host/ping.py            4 pings
    python host/ping.py -n 20
"""
import argparse
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iplink import icmp_echo, parse  # noqa: E402


def ping(n=4, host="127.0.0.1", raw_port=5699, quiet=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    ok, rtts = 0, []
    for i in range(n):
        payload = b"uno-ping-%04d" % i
        t0 = time.time()
        s.sendto(icmp_echo(0x5555, i, payload), (host, raw_port))
        try:
            while True:
                data, _ = s.recvfrom(2048)
                proto, info = parse(data)
                if proto == 1 and info["type"] == 0 and info["seq"] == i:
                    break
            dt = (time.time() - t0) * 1000
            good = info["ok"] and info["data"] == payload
            ok += good
            rtts.append(dt)
            if not quiet:
                print("reply from 10.0.0.2: seq=%d bytes=%d time=%.1f ms %s" % (i, len(payload), dt, "" if good else "(BAD DATA)"))
        except socket.timeout:
            if not quiet:
                print("seq=%d: timeout" % i)
        time.sleep(0.2)
    if not quiet:
        print("%d/%d replies%s" % (ok, n, ", avg %.1f ms" % (sum(rtts) / len(rtts)) if rtts else ""))
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=4)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    sys.exit(0 if ping(a.n, a.host) == a.n else 1)
