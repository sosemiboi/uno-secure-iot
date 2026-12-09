"""Bridge between normal UDP on the PC and the Uno's SLIP serial link.

    python host/gateway.py --link COM5              real Uno on COM5
    python host/gateway.py --link tcp:127.0.0.1:5678  Uno running in QEMU

Then any CoAP client can talk to coap://127.0.0.1:5683 (default) and the
packets reach the Uno as real IPv4/UDP. A second port (5699) takes raw
IPv4 packets, used by ping.py and fuzz.py; replies that are not UDP for a
known client go back to whoever last used that raw port.

Every frame is logged with its direction, size and a short description,
so the gateway window doubles as a protocol monitor (-q to silence).
"""
import argparse
import socket
import sys
import threading
import time

sys.path.insert(0, __import__("os").path.dirname(__file__))
from iplink import Link, SlipDecoder, slip_encode, udp, parse, COAP_PORT  # noqa: E402

COAP_CODES = {0: "empty", 1: "GET", 2: "POST", 3: "PUT", 4: "DELETE"}


def describe(data: bytes) -> str:
    if len(data) < 4:
        return "short"
    t = "CON NON ACK RST".split()[(data[0] >> 4) & 3]
    c = data[1]
    code = COAP_CODES.get(c) if c < 32 else "%d.%02d" % (c >> 5, c & 31)
    mid = (data[2] << 8) | data[3]
    extra = ""
    tkl = data[0] & 15
    if len(data) > 4 + tkl and (data[4 + tkl] >> 4) == 9:
        extra = " [OSCORE]"
    return "%s %s mid=%d len=%d%s" % (t, code, mid, len(data), extra)


class Gateway:
    def __init__(self, link, target, listen, raw_port, quiet=False):
        self.link = link
        self.target = target
        self.quiet = quiet
        self.coap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.coap.bind(listen)
            self.raw.bind((listen[0], raw_port))
        except OSError:
            sys.exit("gateway: UDP port %d or %d is already in use. Another gateway.py is probably still "
                     "running: close it (or, in PowerShell:  Get-Process python* | Stop-Process)."
                     % (listen[1], raw_port))
        self.clients = {}              # UDP source port -> client address
        self.raw_peer = None
        self.lock = threading.Lock()
        self.stats = {"to_uno": 0, "from_uno": 0}

    def log(self, s):
        if not self.quiet:
            print(time.strftime("%H:%M:%S"), s, flush=True)

    def send(self, pkt):
        with self.lock:
            try:
                self.link.write(slip_encode(pkt))
            except OSError as e:
                self.log("send failed: %s" % e)
                return
        self.stats["to_uno"] += 1

    def coap_loop(self):
        while True:
            data, addr = self.coap.recvfrom(2048)
            self.clients[addr[1]] = addr
            self.log("PC  -> Uno  %s" % describe(data))
            self.send(udp(addr[1], COAP_PORT, data))

    def raw_loop(self):
        while True:
            data, addr = self.raw.recvfrom(2048)
            self.raw_peer = addr
            self.log("raw -> Uno  %d bytes" % len(data))
            self.send(data)

    def read_link(self):
        """Read from the Uno; if the link drops (QEMU restarted, USB
        unplugged), keep retrying until it is back."""
        try:
            return self.link.read()
        except (ConnectionError, OSError) as e:
            self.log("link lost (%s), reconnecting ..." % e)
            while True:
                time.sleep(0.5)
                try:
                    with self.lock:
                        self.link = Link(self.target)
                    self.log("link back")
                    return b""
                except OSError:
                    pass

    def uno_loop(self):
        dec = SlipDecoder()
        while True:
            for frame in dec.feed(self.read_link()):
                self.stats["from_uno"] += 1
                proto, info = parse(frame)
                if proto == 17 and info["dport"] in self.clients and info["sport"] == COAP_PORT:
                    self.log("Uno -> PC   %s" % describe(info["data"]))
                    self.coap.sendto(info["data"], self.clients[info["dport"]])
                elif self.raw_peer:
                    self.log("Uno -> raw  %d bytes (proto %s)" % (len(frame), proto))
                    self.raw.sendto(frame, self.raw_peer)
                else:
                    self.log("Uno -> ?    %d bytes (proto %s), nobody to deliver to" % (len(frame), proto))

    def run(self):
        for f in (self.coap_loop, self.raw_loop):
            threading.Thread(target=f, daemon=True).start()
        self.uno_loop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--link", required=True, help="COMx for a real Uno, or tcp:HOST:PORT for QEMU")
    ap.add_argument("--listen", default="127.0.0.1:5683", help="CoAP UDP address for clients")
    ap.add_argument("--raw-port", type=int, default=5699)
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()
    host, port = a.listen.rsplit(":", 1)
    link = None
    for attempt in range(50):                 # QEMU may still be starting
        try:
            link = Link(a.link)
            break
        except (ConnectionRefusedError, OSError) as e:
            if not a.link.lower().startswith("tcp:") or attempt == 49:
                sys.exit("cannot open %s: %s" % (a.link, e))
            time.sleep(0.2)
    print("gateway: CoAP on udp://%s  raw IPv4 on udp://%s:%d  <->  Uno on %s" % (a.listen, host, a.raw_port, a.link), flush=True)
    try:
        Gateway(link, a.link, (host, int(port)), a.raw_port, a.quiet).run()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
