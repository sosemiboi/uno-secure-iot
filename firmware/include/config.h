/* Build-time configuration. Every buffer size in the firmware lives here,
 * so the RAM budget can be read (and changed) in one place. */
#ifndef CONFIG_H
#define CONFIG_H

#define FW_VERSION      "1.0"

/* One packet buffer is shared by every layer (SLIP, IPv4, UDP, CoAP,
 * OSCORE, EDHOC). Largest real packet: EDHOC message_1 from aiocoap,
 * about 110 bytes. */
#define PKT_MAX         168

/* Response payloads are produced here before the response is built. The
 * largest ones are /stats (at most 88 characters, with every counter at
 * its maximum) and EDHOC message_2 (45 bytes). Writers are bounded by
 * this size in any case. */
#ifndef SCRATCH_MAX
#define SCRATCH_MAX     96
#endif

/* UART receive ring buffer, must be a power of two. Big enough for a
 * whole EDHOC message_1 frame from aiocoap (~95 bytes), so a frame that
 * arrives in one burst (as it does in QEMU) is never cut. */
#define RX_RING         128
#if RX_RING < 2 || RX_RING > 256 || (RX_RING & (RX_RING - 1))
#error "RX_RING must be a power of two between 2 and 256 (indices are masked)"
#endif

/* Longest OSCORE Sender/Recipient ID we accept. */
#define OSC_ID_MAX      2

/* Our IPv4 address (the PC side of the link is 10.0.0.1). */
#define MY_IP0 10
#define MY_IP1 0
#define MY_IP2 0
#define MY_IP3 2

#define COAP_PORT       5683

/* OSCORE sender sequence numbers are reserved in EEPROM in steps of K
 * (RFC 8613 Appendix B.1.1). */
#define SEQ_K           32

/* Hard limit on EEPROM writes per boot, so a bug can never wear it out. */
#define NV_MAX_WRITES   64

#endif
