# uno-secure-iot

**OSCORE and EDHOC on a 2 KB microcontroller.** An Arduino Uno (ATmega328P:
2 KB RAM, 32 KB flash, 8-bit, 16 MHz) running a complete, standards-based
secure IoT stack, written from scratch in C with no libraries:

```
  aiocoap on the PC  <-- USB serial -->  Arduino Uno
                                         CoAP server        RFC 7252  (+ Echo, RFC 9175)
                                         OSCORE             RFC 8613  end-to-end encryption
                                         EDHOC responder    RFC 9528  key exchange, method 3, suite 2
                                         EDHOC+OSCORE       RFC 9668  combined request
                                         IPv4 / ICMP / UDP  RFC 791 / 792 / 768
                                         SLIP               RFC 1055
                                         AES-CCM, SHA-256, HMAC, HKDF, P-256 (all hand-written)
```

The Uno is an RFC 7228 **Class 0** device: "too constrained to communicate
directly with the Internet in a secure manner". This project shows it can.

| | |
|---|---|
| Flash | 23 492 B (71.7 %) |
| RAM | 750 B static + 1229 B peak stack = **1979 of 2048 B** |
| EDHOC handshake on the Uno | ~78 s at 16 MHz (once; 4 P-256 multiplications) |
| OSCORE request | ~45 ms of crypto |
| Unit tests vs. RFC vectors | 53/53 + 44/44 whole-stack |
| ASan + UBSan fuzzing (whole receive path) | 400 000+ packets, no reports |
| Longest gap between watchdog feeds | ~15 ms of a 64 ms window |
| End to end vs. aiocoap (QEMU) | 18/18 |

Full numbers and method: [`measurements/results.md`](measurements/results.md).
Paper: [`docs/Uno_Secure_IoT_Paper.pdf`](docs/Uno_Secure_IoT_Paper.pdf).
Concepts from scratch: [`docs/Learning_Guide.pdf`](docs/Learning_Guide.pdf).
Every command, including first steps with a real board: [`docs/Run_and_Test_Guide.pdf`](docs/Run_and_Test_Guide.pdf).

## Quick start (no board needed)

```powershell
python -m venv $env:USERPROFILE\venvs\uno-iot
& $env:USERPROFILE\venvs\uno-iot\Scripts\python -m pip install -r requirements.txt
& $env:USERPROFILE\venvs\uno-iot\Scripts\python host\provision.py   # this device's own keys (once)
python firmware\build.py                                   # needs the Arduino IDE's avr-gcc
python tests\run_tests.py                                   # needs MSYS2 gcc
python tests\run_tests.py --sanitize                        # ASan/UBSan + fuzzing, needs MSYS2 clang
& $env:USERPROFILE\venvs\uno-iot\Scripts\python host\test_system.py   # needs MSYS2 qemu
```

## With a real Uno

```powershell
python firmware\build.py flash COM5
& $env:USERPROFILE\venvs\uno-iot\Scripts\python host\gateway.py --link COM5
# second window:
& $env:USERPROFILE\venvs\uno-iot\Scripts\python host\client.py --oscore get /temp
& $env:USERPROFILE\venvs\uno-iot\Scripts\python host\client.py --edhoc get /vcc --repeat 3
```

## Layout

```
firmware/   the C firmware (build.py builds and flashes it)
  src/      main, plat_avr, slip, net, coap, oscore, edhoc, cbor, p256, aes, sha256, keys
  include/  config.h holds every buffer size
host/       PC tools: gateway, client, ping, fuzz, test_system, provision, measure_cycles, qemu_run
tests/      PC unit tests: the firmware's protocol code compiled for the PC + RFC test vectors
docs/       paper, learning guide
measurements/results.md
```

## Keys

`host/provision.py` generates the device's P-256 key, both EDHOC credentials
and the pre-shared OSCORE context, into `firmware/src/keys.c`,
`firmware/include/keys.h` and `host/credentials/`. These files are private to
each installation and are not in the repository: run the script once after
cloning (`--force` replaces an existing set; rebuild and re-flash afterwards).
The unit tests do not need them: they use the public RFC 9529 test keys in
`tests/trace_keys/`.

## Known limitation

EDHOC message_1 is unauthenticated and costs about 58 s of P-256 work on the
chip, so a flood of them keeps the device busy. Rate limiting belongs in the
gateway or network; see the paper's limitations section.

## License

MIT, see [`LICENSE`](LICENSE).
