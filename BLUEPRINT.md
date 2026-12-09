# Blueprint: Secure IoT on a 2 KB Microcontroller

**Working title:** Secure IoT on a 2 KB Microcontroller: Implementing OSCORE and EDHOC on an RFC 7228 Class 0 Device

**Board:** Arduino Uno (ATmega328P: 2 KB RAM, 32 KB flash, 1 KB EEPROM, 16 MHz, 8-bit). No extra hardware.

**Companion document:** `docs/Learning_Guide.pdf` explains every concept used here, from scratch.

---

## 0. Status: built and verified (December 2026)

Every milestone below is implemented. The plan was followed, with these differences:

| Planned | As built | Why |
|---|---|---|
| EDHOC cipher suite 0 (X25519) | **Suite 2 (P-256)**, `firmware/src/p256.c` | The RFC 9529 method-3 trace and lakers (aiocoap's EDHOC library) use suite 2, so every value is checked byte for byte and interop with aiocoap works |
| Separate files per layer (`uart.c`, `ipv4.c`, `hmac.c`, ...) | Fewer, larger modules: `net.c` (IPv4/ICMP/UDP), `sha256.c` (SHA/HMAC/HKDF), `plat_avr.c` (UART, timer, WDT, ADC, EEPROM, RNG, stack paint) | Easier to read; LTO removes the cost |
| `slip_proxy.py` / `client_*.py` | `host/gateway.py` (UDP <-> SLIP bridge, serial or QEMU), `host/client.py` (`--oscore`, `--edhoc`), `host/test_system.py` | One client with modes; one end-to-end test harness |
| Unit tests with a Makefile | `tests/run_tests.py` (MSYS2 gcc), vectors extracted from the RFC texts by `tests/gen_vectors.py` | No make needed on Windows |
| Board needed for every test | QEMU `arduino-uno` runs the exact firmware.elf; TCG plugins count cycles | Full verification without hardware |
| EDHOC "a few seconds" | **~78 s** handshake on a real 16 MHz Uno (P-256 in C, 16-bit limbs) | Measured; one-time cost. Speed-up is future work (assembly field multiply) |

Results (details in `measurements/results.md`): 23.4 KB flash, 750 B static RAM +
1229 B peak stack = 1979 of 2048 B; 53 + 44 unit tests and 18 end-to-end checks pass.
The answer to RQ2 is **yes: OSCORE and an EDHOC responder fit together on a Class 0 device**.

---

## 1. The basic idea

Smart devices send data over the Internet, and that data should be encrypted and authenticated. The IETF's RFC 7228 groups tiny devices into classes. It says "Class 0" devices (well under 10 KiB of RAM) most likely cannot talk to the Internet securely by themselves, and will need a bigger device (a gateway) to do it for them.

The Arduino Uno has **2 KB** of RAM, well inside Class 0. Published implementations of the IETF's lightweight IoT security protocols (OSCORE and EDHOC) have been measured almost only on 32-bit ARM chips with far more memory.

**We build, from scratch, a complete secure stack on the Uno and measure how far it goes:**

```
 PC                                        Arduino Uno
 ┌───────────────────────┐   USB cable    ┌────────────────────────────────┐
 │ CoAP client (aiocoap) │                │ Resources: /temp /vcc /led     │
 │ with OSCORE / EDHOC   │                │ CoAP server            (M3)    │
 │                       │◄── SLIP ──────►│ OSCORE                 (M5-M6) │
 │ Bridge (Python)       │                │ EDHOC + P-256          (M8)    │
 │ Wireshark             │                │ IPv4 / ICMP / UDP      (M2-M3) │
 └───────────────────────┘                │ SLIP over UART         (M1)    │
                                          │ Crypto: AES-CCM, SHA-256, HKDF │
                                          │ Random: watchdog jitter (M7)   │
                                          └────────────────────────────────┘
```

### Research questions
- **RQ1:** Can a standards-compliant OSCORE endpoint (pre-shared keys) run on a 2 KB-RAM, 8-bit Class 0 device? What does it cost in RAM, flash and time?
- **RQ2:** Can EDHOC key exchange (method 3, static Diffie-Hellman) also fit, making the device fully standalone? If not, exactly which part breaks the budget, and by how much?
- **RQ3:** How do the costs compare with published 32-bit Cortex-M results (Hristozov et al., CODASPY 2021)?

### Success levels
| Level | Milestones | What you can claim |
|---|---|---|
| Good | M0–M3 | Bare-metal IP/UDP/CoAP stack in 2 KB, reachable from a PC |
| Strong | M0–M6 | Standards-compliant OSCORE on a Class 0 device, interoperating with aiocoap |
| Research-level | M0–M9 | OSCORE plus EDHOC (or a precise analysis of why EDHOC does not fit), with a write-up |

---

## 2. Ground rules (apply to every milestone)

1. **No `malloc`, no Arduino core libraries.** Bare `avr-gcc` C with a Makefile. All memory is static or on the stack, so the worst case is known.
2. **Test on the PC first.** Every protocol/crypto module is plain C that also compiles with the PC's `gcc` and runs unit tests there. Only then is it flashed to the Uno.
3. **Every module has a "done" check** (test vectors, a tool that talks to it, or a measurement). A milestone is finished only when its check passes.
4. **Measure as you go.** After each milestone, record flash use (`avr-size`) and peak RAM (stack painting) in `measurements/results.csv`.
5. **Protect the hardware:** EEPROM writes go through one function with a write counter and a hard limit, so a bug cannot wear it out.
6. **Commit after every passing milestone**, so there's always a working version to return to.

---

## 3. Repository layout

```
uno_secure_iot/
├── BLUEPRINT.md               this file
├── README.md                  short overview + how to build/run (added in M0)
├── docs/
│   ├── Learning_Guide.pdf     concepts, from scratch
│   └── build_guide.py         regenerates the PDF
├── firmware/                  runs on the Uno
│   ├── Makefile               avr-gcc build, avrdude upload, size report
│   ├── include/               headers (config.h holds all buffer sizes)
│   └── src/
│       ├── main.c             main loop: receive packet -> dispatch -> reply
│       ├── uart.c             serial driver (interrupt-driven receive)
│       ├── slip.c             SLIP framing
│       ├── ipv4.c icmp.c udp.c
│       ├── coap.c             CoAP parse/build + resource table
│       ├── resources.c        /temp /vcc /led (internal sensors)
│       ├── aes.c ccm.c        AES-128 + CCM mode (AEAD)
│       ├── sha256.c hmac.c hkdf.c
│       ├── cbor.c             tiny CBOR encoder/decoder
│       ├── oscore.c           security context, protect/unprotect
│       ├── seqstore.c         sequence number persistence in EEPROM
│       ├── trng.c             watchdog-jitter random numbers
│       ├── p256.c edhoc.c     Phase 2 (planned as x25519.c; see section 0)
│       └── stackpaint.c       peak-RAM measurement
├── host/                      runs on the PC (Python)
│   ├── slip_proxy.py          Windows: UDP on localhost <-> SLIP on serial
│   ├── tun_bridge.py          WSL2/Linux: real network interface <-> SLIP
│   ├── client_plain.py        CoAP GET without security
│   ├── client_oscore.py       CoAP GET with OSCORE (aiocoap)
│   ├── client_edhoc.py        EDHOC + OSCORE (aiocoap)
│   └── fuzz/                  malformed packet generators (scapy)
├── tests/                     PC-side unit tests of the firmware C code
│   ├── Makefile               builds with gcc, runs all tests
│   ├── vectors/               official test vectors (AES, CCM, SHA, HKDF, OSCORE, EDHOC)
│   └── test_*.c
└── measurements/
    ├── results.csv            one row per milestone: flash, RAM, timings
    └── scripts/               timing + memory collection
```

---

## 4. Toolchain

| Tool | Purpose | Notes |
|---|---|---|
| avr-gcc, avr-libc, avr-size | Compile firmware | Confirm in M0 whether to use MSYS2 packages or the copy bundled with the Arduino IDE |
| avrdude | Upload to the Uno over USB | Uses the existing bootloader, so the Uno can't be bricked by an upload |
| gcc (MSYS2 UCRT64) | Compile + run unit tests on the PC | Already installed |
| Python 3.11 + pyserial | Bridge scripts | |
| aiocoap (with OSCORE extras) | Reference CoAP/OSCORE/EDHOC client for interoperability | Not installed yet; install in M3 |
| scapy | Build valid and malformed packets for tests and fuzzing | M6 |
| Wireshark | See every packet; dissects CoAP and OSCORE | Optional but very useful |
| WSL2 + usbipd-win | Optional "real network" demo (ping, nmap) | Only for `tun_bridge.py`; Windows-only path works without it |

**Two ways to connect the PC to the Uno:**
- **Option A (start here, Windows only): `slip_proxy.py`.** Listens on `127.0.0.1:5683` (UDP). Wraps each datagram in real IPv4 and UDP headers, SLIP-encodes it and sends it to the Uno; does the reverse for replies. aiocoap just talks to localhost. The Uno still runs a genuine IP/UDP stack.
- **Option B (demo polish): `tun_bridge.py` in WSL2.** Creates a virtual network interface, so the Uno appears at `10.0.0.2` to the whole OS: `ping`, `nmap`, Wireshark and any CoAP tool work directly.

**Serial speed:** start at 115200 baud (the Uno's usual speed). Faster rates come later, after M2 works.

---

## 5. Milestones

Each milestone lists **what to build**, **what you'll learn** (guide chapter), and the **done check**.

### M0: Toolchain and bare-metal "hello" (about 2 days)
- Install the toolchain; Makefile with `make`, `make flash`, `make size`.
- Bare-metal program: blink LED on pin 13 using registers, and a UART echo using interrupts.
- Stack painting: fill unused RAM with `0xAA` at boot; a debug command reports the peak RAM used so far.
- **Learn:** Guide ch. 3–4 (the chip, bare-metal C).
- **Done:** LED blinks; typed characters echo back; `make size` prints flash/RAM; peak-RAM report works.

### M1: SLIP framing and the PC bridge (about 2 days)
- `slip.c`: encode/decode with the END/ESC rules, frame size limit, error counters.
- `slip_proxy.py` (Option A), initially just sending raw SLIP frames.
- **Learn:** ch. 5.
- **Done:** host unit tests for escaping edge cases pass; a test frame containing `0xC0` and `0xDB` round-trips through the Uno unchanged.

### M2: IPv4 and ping (about 4 days)
- `ipv4.c`: parse/validate header (version, length, checksum, destination address), drop fragments and options; build replies.
- `icmp.c`: answer echo requests.
- **Learn:** ch. 5.
- **Done:** an echo request built by scapy gets a correct reply (checksum verified on the PC). With Option B, `ping 10.0.0.2` works.
- **Measure:** ping round-trip time and the RAM used for packets.

### M3: UDP and a CoAP server (about 5 days)
- `udp.c`: ports, length, checksum (with pseudo-header).
- `coap.c`: header, token, options (delta encoding), payload marker; GET handling; confirmable messages get ACKs; unknown resources return 4.04.
- `resources.c`: `/temp` (internal temperature sensor), `/vcc` (supply voltage via internal reference), `/led` (GET state, PUT on/off).
- **Learn:** ch. 6.
- **Done:** `aiocoap-client coap://127.0.0.1/temp` returns a value; Wireshark decodes the exchange as valid CoAP. **First "Good"-level result; commit it.**

### M4: Crypto building blocks (about 6 days)
- `aes.c` (AES-128 encrypt only; CCM needs only the forward direction), with on-the-fly key expansion to save RAM.
- `ccm.c`: AES-CCM with an 8-byte tag and 13-byte nonce (this is the OSCORE default, AES-CCM-16-64-128).
- `sha256.c`, `hmac.c`, `hkdf.c`.
- **Learn:** ch. 7.
- **Done:** all official test vectors pass, first on the PC and then on the Uno (run over serial). Timing per operation is recorded.

### M5: CBOR and OSCORE (about 8 days)
- `cbor.c`: only what OSCORE needs (unsigned ints, byte strings, text strings, arrays).
- `oscore.c`:
  - security context and key derivation (HKDF) at boot
  - building the nonce and the additional authenticated data (AAD)
  - unprotect request → handle the inner CoAP request → protect response
  - OSCORE option parsing and building
- **Learn:** ch. 8–9.
- **Done:** (1) RFC 8613 Appendix C test vectors pass on the PC; (2) `client_oscore.py` using aiocoap gets an encrypted `/temp` reading from the Uno; (3) a tampered message is rejected.

### M6: Hardening (about 5 days)
- **Replay window:** a 32-entry sliding window; replayed requests are rejected.
- **`seqstore.c`:** the sequence number survives a reboot without being reused, by reserving in steps of K and saving to EEPROM (RFC 8613 Appendix B.1.1), with a write-counter guard.
- **Fuzzing:** scapy sends malformed SLIP, IP, UDP, CoAP and OSCORE data; the watchdog timer resets the board if it ever hangs, and the fuzzer counts resets.
- **Learn:** ch. 11.
- **Done:** replay attack demo is rejected; power-cycling never reuses a nonce; 100,000+ fuzzed packets cause zero hangs or resets. **"Strong" level reached; commit and write it up.**

### M7: Random number generator (about 3 days)
- `trng.c`: collect timing jitter between the watchdog's separate oscillator and the main clock; condition the bits with SHA-256.
- Collect a large sample on the PC and run statistical tests (NIST SP 800-22 suite or `ent` for a first look).
- **Learn:** ch. 7 (randomness), ch. 11.
- **Done:** the raw bit rate is measured and documented; the conditioned output passes the tests.

### M8: P-256 and EDHOC (about 3 weeks; this is the research part)
- `p256.c`: Montgomery ladder over P-256, constant-time; checked against the RFC 9529 values. (Originally planned as X25519 / suite 0; see section 0.)
- `edhoc.c` as the **responder**, method 3 (static DH both sides), cipher suite 2, credentials referenced by short key ID:
  - process message_1 → produce message_2 → verify message_3
  - transcript hashes computed incrementally; derive the OSCORE master secret and salt from EDHOC
- **Learn:** ch. 10.
- **Done:** RFC 9529 traces pass on the PC; a full handshake with aiocoap followed by an OSCORE request works on the Uno. **If it doesn't fit:** an exact table of where the memory went (per function, per buffer), which answers RQ2 either way.

### M9: Measurements and write-up (about 2 weeks)
- Final measurements (section 7), comparison with Cortex-M numbers, figures.
- README with demo GIF; short paper (arXiv preprint, then a workshop submission if the results are good).

---

## 6. Memory plan (to be replaced with measurements)

RAM total is 2048 bytes. Buffers are shared where their lifetimes don't overlap: one packet buffer is used for receive, decryption in place, and the reply.

| Item | Estimate (bytes) |
|---|---|
| Packet buffer (one, reused in place) | 160–200 |
| UART receive ring buffer | 32–64 |
| OSCORE security context (keys, common IV, IDs, sequence number) | ~70 |
| Replay window state | ~8 |
| AES-CCM working state | ~80 |
| Nonce + AAD | ~60 |
| Stack (peak) | 400–600 |
| **Phase 1 total** | **~0.8–1.1 KB** |
| EDHOC: curve working values (several 32-byte numbers) | ~250–350 |
| EDHOC: incremental hash state, keys, transcript | ~200–300 |
| **Phase 2 extra** | **~0.5–0.7 KB, the critical unknown** |

**Flash (32 KB, minus 0.5 KB bootloader):** estimated 20–28 KB for everything. Build with `-Os -flto`, put constant tables in flash (`PROGMEM`), and keep code paths shared.

---

## 7. How results will be measured

| Metric | Method |
|---|---|
| Flash per module | `avr-size` / `avr-nm --size-sort` on the final ELF |
| Static RAM | `avr-size` (.data + .bss) |
| Peak stack | stack painting after running the full test workload |
| Time per operation | Timer1 cycle counts around each function (62.5 ns resolution at 16 MHz) |
| Request round-trip time | host-side timing over 1,000 requests: median and 95th percentile |
| EDHOC handshake time | per message and total, with a scalar-multiplication breakdown |
| Correctness | RFC test vectors + interoperation with aiocoap |
| Robustness | fuzzed packets sent, hangs/resets observed |
| Randomness quality | NIST SP 800-22 / `ent` results |

---

## 8. Risks and fallbacks

| Risk | Likelihood | Fallback |
|---|---|---|
| EDHOC doesn't fit in RAM | Medium–High | Report the exact shortfall (still answers RQ2). Try: smaller buffers, reusing the packet buffer for EDHOC messages, pre-computed static keys |
| Flash overflow | Medium | `-flto`, drop optional CoAP features, share the hash/AEAD code between OSCORE and EDHOC |
| Serial link errors | Low | Frame length limits, IP/UDP checksums catch corruption; lower the baud rate |
| Curve arithmetic too slow | Happened (P-256: ~20 s per multiplication) | It is one-time per handshake; the Uno sends an empty ACK first so clients wait. Documented; assembly field multiplication is the next step |
| aiocoap version differences | Low | Pin the version in `host/requirements.txt` |
| Someone has already done this | Low–Medium | Google Scholar check before writing the paper; if found, reframe as a comparison or improvement |

---

## 9. Timeline (part-time)

| Weeks | Milestones |
|---|---|
| 1 | M0, M1 |
| 2 | M2 |
| 3 | M3 → **Good** |
| 4 | M4 |
| 5–6 | M5, M6 → **Strong** |
| 7 | M7 |
| 8–10 | M8 |
| 11–12 | M9 → **Research-level** |

---

## 10. Key references

- RFC 7228: Terminology for Constrained-Node Networks (device classes)
- RFC 1055: SLIP · RFC 791: IPv4 · RFC 792: ICMP · RFC 768: UDP
- RFC 7252: CoAP
- RFC 8949: CBOR · RFC 9052/9053: COSE
- RFC 8613: OSCORE (Appendix B.1.1: sequence number persistence; Appendix C: test vectors)
- RFC 9528: EDHOC · RFC 9529: EDHOC traces (test vectors)
- RFC 9529: EDHOC traces (P-256) · RFC 5869: HKDF · RFC 2104: HMAC · FIPS 197: AES · FIPS 180-4: SHA-256 · RFC 3610: CCM
- Hristozov et al., "The Cost of OSCORE and EDHOC for Constrained Devices," ACM CODASPY 2021 (arXiv 2103.13832)
- ATmega328P datasheet (Microchip)
