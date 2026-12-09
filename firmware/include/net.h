/* IPv4 / ICMP / UDP (net.c), CoAP (coap.c) and SLIP (slip.c). */
#ifndef NET_H
#define NET_H

#include <stdint.h>
#include "config.h"

/* ---- net.c ---- */
/* Process one received IPv4 packet in p (length len, buffer capacity
 * PKT_MAX). Returns the length of the reply written to p, or 0. */
uint16_t net_input(uint8_t *p, uint16_t len);
/* Send a small UDP datagram to the peer of the packet being processed,
 * right now (used for the CoAP empty ACK before slow EDHOC work). */
void net_send_early(const uint8_t *udp_payload, uint8_t len);
uint16_t inet_checksum(const uint8_t *p, uint16_t len, uint32_t sum);

/* ---- coap.c ---- */
void coap_init(void);
/* msg/len: the UDP payload, in place inside the packet buffer; cap: room
 * available. Returns the response length (0 = no response). */
uint16_t coap_input(uint8_t *msg, uint16_t len, uint16_t cap);

/* ---- slip.c ---- */
/* Feed one received byte. Returns the frame length when a complete
 * frame has arrived in buf, else 0. */
uint16_t slip_rx(uint8_t b, uint8_t *buf, uint16_t cap);

/* ---- counters, shown by the /stats resource ---- */
typedef struct {
    uint16_t rx, tx, bad, coap, osc_ok, osc_fail, edhoc_ok, edhoc_fail;
    uint32_t last_edhoc_ms;
} stats_t;
extern stats_t g_stats;

#endif
