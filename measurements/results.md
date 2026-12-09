# Measured results (firmware v1.0, 2026-12-10)

All numbers come from the firmware in `firmware/` built with the Arduino
IDE's avr-gcc 7.3.0 at `-Os -flto`. Commands to reproduce are at the end.

## Memory (ATmega328P: 32 768 B flash, 2048 B SRAM)

| | bytes | of device |
|---|---:|---:|
| Flash (program + constants) | 23 492 | 71.7 % |
| Static RAM (.data + .bss) | 750 | 36.6 % |
| Peak stack (stack painting, after EDHOC + OSCORE + 1000 fuzz packets) | 1 229 | 59.8 % |
| **Static + peak stack** | **1 979** | **96.6 %**, 69 B to spare |

Flash per module (object files before link-time garbage collection, so
the sum is a little above the final 23 492):

| module | flash | RAM (.bss) | what it is |
|---|---:|---:|---|
| coap.c | 4 328 | 263 | CoAP server, resources, OSCORE/EDHOC glue, 2 OSCORE contexts |
| p256.c | 3 898 | 0 | P-256 field + point arithmetic, ladder, decompression |
| sha256.c | 3 736 | 0 | SHA-256, HMAC, HKDF |
| edhoc.c | 3 411 | 101 | EDHOC responder (method 3, suite 2) + session state |
| oscore.c | 2 217 | 0 | OSCORE protect/unprotect, replay window, Echo |
| aes.c | 1 784 | 0 | AES-128 + CCM |
| plat_avr.c | 1 710 | 176 | UART, timer, watchdog, ADC, EEPROM, RNG |
| net.c | 1 062 | 4 | IPv4, ICMP echo, UDP |
| cbor.c | 930 | 0 | CBOR subset |
| keys.c | 313 | 0 | provisioned keys and credentials (in flash) |
| slip.c | 164 | 4 | SLIP receive |
| main.c | 62 | 168 | main loop + the single 168-byte packet buffer |

## Time on a real 16 MHz Uno

Counted, not guessed: QEMU's TCG plugins (`libhotblocks`, `libstoptrigger`)
count how often every basic block runs; each AVR instruction is given its
datasheet cycle count (branches/skips averaged at 1.5). Accuracy about ±5 %.

| operation | AVR instructions | cycles | time @ 16 MHz |
|---|---:|---:|---:|
| P-256 scalar multiplication (one) | 222 M | 314 M | 19.6 s |
| EDHOC message_1 -> message_2 (3 scalar mults + point decompression) | 660 M | 930 M | 58.1 s |
| EDHOC message_3 (1 scalar mult + MAC_3 + key derivation) | 226 M | 317 M | 19.8 s |
| **Whole EDHOC handshake on the device** | | **1.25 G** | **~78 s** |
| AES-128, one block | | 42 533 | 2.7 ms |
| AES-CCM encrypt + decrypt, 32 B message, 20 B AAD | | 706 793 | 44 ms |

The handshake happens once; afterwards each OSCORE request costs about
45 ms of cryptography. In QEMU (which runs faster than the real chip) the
whole EDHOC handshake took 3.5 s and OSCORE requests 0.01-0.05 s.

## Watchdog margin (real chip)

The firmware arms the watchdog with a 64 ms period. QEMU does not emulate it,
so `python host/watchdog_check.py` runs the whole system test on a probe build
that records the longest time between two watchdog feeds:

| | longest gap on a 16 MHz Uno |
|---|---:|
| before feeding inside SHA-256 / AES blocks | ~635 ms (would reset the board during EDHOC) |
| now | **~15 ms** (4.2x margin) |

## Verification

| suite | result |
|---|---|
| Unit tests vs. official vectors (`python tests/run_tests.py`): FIPS 197, RFC 3610 #1-#6, SHA-256, RFC 4231, RFC 5869, RFC 8613 C.1/C.4/C.7/C.8, RFC 9529 Section 3 (P-256 and complete EDHOC session) | 53/53 pass |
| Whole-stack tests (IPv4/ICMP/UDP/CoAP/SLIP/OSCORE/EDHOC packets into `net_input`) | 44/44 pass |
| Same tests built with clang ASan + UBSan (`python tests/run_tests.py --sanitize`) | 53/53, 44/44 pass |
| Sanitizer fuzzing of the whole receive path (`tests/fuzz_stack.c`, 3 seeds x 100 000 iterations; ~134 000 packets per seed, ~22 700 authentic OSCORE requests with random inner messages, ~75 completed EDHOC handshakes) | no reports, device answers afterwards |
| End-to-end in QEMU with aiocoap 0.4.17 + lakers 0.6.2 (`python host/test_system.py`) | 18/18 pass |

End-to-end checks: ping; plain CoAP; access control (4.01 on protected
resources without OSCORE); OSCORE with pre-shared keys incl. Echo recovery
after boot; replay, tampered ciphertext and tampered Partial IV refused by
an independent hand-written OSCORE client; EDHOC + OSCORE combined request
(RFC 9668) with exactly one handshake; 1000 malformed packets survived.

## Reproduce

    python firmware/build.py                  # flash / RAM
    python tests/run_tests.py                 # unit tests
    python tests/run_tests.py --sanitize      # same under ASan + UBSan, plus fuzzing
    python host/test_system.py                # end-to-end in QEMU
    python host/measure_cycles.py             # cycle counts for the real chip
    python host/watchdog_check.py             # longest gap between watchdog feeds
    GET /stats                                # stack peak and last handshake time, on the device

`measure_cycles.py` builds small variants of `main.c` that call one
operation between two marker functions and counts the cycles in between.
