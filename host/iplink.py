"""SLIP framing and minimal IPv4/UDP/ICMP packet building for the PC side.

The Uno speaks raw IPv4 inside SLIP frames over its serial line. These
helpers wrap/unwrap packets; gateway.py uses them to bridge a normal UDP
socket on the PC to the Uno.
"""
import socket
import struct

END, ESC, ESC_END, ESC_ESC = 0xC0, 0xDB, 0xDC, 0xDD
PC_IP, UNO_IP = "10.0.0.1", "10.0.0.2"
COAP_PORT = 5683


def slip_encode(pkt: bytes) -> bytes:
    out = bytearray([END])
    for b in pkt:
        if b == END:
            out += bytes([ESC, ESC_END])
        elif b == ESC:
            out += bytes([ESC, ESC_ESC])
        else:
            out.append(b)
    out.append(END)
    return bytes(out)


class SlipDecoder:
    def __init__(self):
        self.buf, self.esc = bytearray(), False

    def feed(self, data: bytes):
        """Yield every complete frame found in data."""
        for b in data:
            if b == END:
                if self.buf:
                    yield bytes(self.buf)
                self.buf, self.esc = bytearray(), False
            elif self.esc:
                self.buf.append(END if b == ESC_END else ESC if b == ESC_ESC else b)
                self.esc = False
            elif b == ESC:
                self.esc = True
            else:
                self.buf.append(b)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


_ident = 0


def ipv4(proto: int, payload: bytes, src=PC_IP, dst=UNO_IP) -> bytes:
    global _ident
    _ident = (_ident + 1) & 0xFFFF
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), _ident, 0x4000, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
    return h + payload


def udp(sport: int, dport: int, data: bytes, src=PC_IP, dst=UNO_IP) -> bytes:
    ln = 8 + len(data)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, ln)
    u = struct.pack("!HHHH", sport, dport, ln, 0) + data
    c = checksum(pseudo + u) or 0xFFFF
    return ipv4(17, u[:6] + struct.pack("!H", c) + u[8:], src, dst)


def icmp_echo(ident: int, seq: int, data: bytes) -> bytes:
    m = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + data
    m = m[:2] + struct.pack("!H", checksum(m)) + m[4:]
    return ipv4(1, m)


def parse(pkt: bytes):
    """Return (proto, info) for a packet from the Uno, after checking it."""
    if len(pkt) < 20 or pkt[0] != 0x45 or checksum(pkt[:20]) != 0:
        return None, "bad IPv4 header"
    total = struct.unpack("!H", pkt[2:4])[0]
    proto, body = pkt[9], pkt[20:total]
    if proto == 17:
        sport, dport, ln, _ = struct.unpack("!HHHH", body[:8])
        return 17, {"sport": sport, "dport": dport, "data": body[8:ln]}
    if proto == 1:
        t, _, _, ident, seq = struct.unpack("!BBHHH", body[:8])
        return 1, {"type": t, "id": ident, "seq": seq, "data": body[8:], "ok": checksum(body) == 0}
    return proto, body


class Link:
    """A byte pipe to the Uno: a serial port (real board) or TCP (QEMU)."""

    def __init__(self, target: str, baud: int = 115200):
        self.sock = self.ser = None
        if target.lower().startswith("tcp:"):
            host, port = target[4:].rsplit(":", 1)
            self.sock = socket.create_connection((host, int(port)), timeout=10)
            self.sock.settimeout(0.05)
        else:
            import serial  # pyserial
            self.ser = serial.Serial(target, baud, timeout=0.05)
            # opening the port resets the Uno (DTR): its bootloader waits ~1.5 s
            import time
            time.sleep(2.0)
            self.ser.reset_input_buffer()

    def write(self, data: bytes):
        if self.sock:
            self.sock.sendall(data)
        else:
            self.ser.write(data)

    def read(self) -> bytes:
        if self.sock:
            try:
                d = self.sock.recv(4096)
                if not d:
                    raise ConnectionError("emulator closed the serial connection")
                return d
            except socket.timeout:
                return b""
        return self.ser.read(4096)

    def close(self):
        (self.sock or self.ser).close()
