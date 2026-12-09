/* IPv4 (RFC 791), ICMP echo (RFC 792) and UDP (RFC 768).
 * Every packet is handled in place in the one packet buffer: the reply
 * overwrites the request. Anything unexpected is dropped silently. */
#include <string.h>
#include "net.h"
#include "plat.h"

stats_t g_stats;

static const uint8_t my_ip[4] = {MY_IP0, MY_IP1, MY_IP2, MY_IP3};
static uint16_t ip_id;
static uint8_t *cur;                 /* packet being processed (for net_send_early) */

static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

uint16_t inet_checksum(const uint8_t *p, uint16_t len, uint32_t sum)
{
    while (len > 1) { sum += get16(p); p += 2; len -= 2; }
    if (len) sum += (uint16_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint32_t pseudo_sum(const uint8_t *ip, uint16_t udp_len)
{
    uint32_t s = 0;
    uint8_t i;
    for (i = 12; i < 20; i += 2) s += get16(ip + i);   /* source + destination */
    return s + 17 + udp_len;
}

/* Turn the received header into a reply header: swap addresses, fill
 * length, identification, TTL and checksum. */
static void ip_reply(uint8_t *ip, uint16_t total)
{
    uint8_t t[4];
    memcpy(t, ip + 12, 4);
    memcpy(ip + 12, my_ip, 4);
    memcpy(ip + 16, t, 4);
    ip[0] = 0x45; ip[1] = 0;
    put16(ip + 2, total);
    put16(ip + 4, ++ip_id);
    ip[6] = 0x40; ip[7] = 0;                             /* don't fragment */
    ip[8] = 64;
    ip[10] = ip[11] = 0;
    put16(ip + 10, inet_checksum(ip, 20, 0));
}

static void udp_reply(uint8_t *ip, uint16_t payload_len)
{
    uint8_t *u = ip + 20;
    uint16_t t = get16(u), ulen = (uint16_t)(8 + payload_len);
    put16(u, get16(u + 2));                              /* swap ports */
    put16(u + 2, t);
    put16(u + 4, ulen);
    u[6] = u[7] = 0;
    ip_reply(ip, (uint16_t)(20 + ulen));
    t = inet_checksum(u, ulen, pseudo_sum(ip, ulen));
    put16(u + 6, t ? t : 0xFFFF);
}

uint16_t net_input(uint8_t *p, uint16_t len)
{
    uint16_t total, ulen, n;

    g_stats.rx++;
    if (len < 20 || p[0] != 0x45) goto drop;             /* IPv4, no options */
    total = get16(p + 2);
    if (total < 20 || total > len) goto drop;
    if (inet_checksum(p, 20, 0)) goto drop;
    if ((get16(p + 6) & 0x3FFF) != 0) goto drop;         /* fragments */
    if (memcmp(p + 16, my_ip, 4)) goto drop;             /* not for us */
    len = total;
    cur = p;

    if (p[9] == 1) {                                     /* ICMP */
        uint8_t *ic = p + 20;
        n = (uint16_t)(len - 20);
        if (n < 8 || ic[0] != 8 || ic[1] != 0) goto drop; /* echo request only */
        if (inet_checksum(ic, n, 0)) goto drop;
        ic[0] = 0;                                       /* echo reply */
        ic[2] = ic[3] = 0;
        put16(ic + 2, inet_checksum(ic, n, 0));
        ip_reply(p, len);
        g_stats.tx++;
        return len;
    }
    if (p[9] != 17 || len < 28) goto drop;               /* UDP */
    ulen = get16(p + 24);
    if (ulen < 8 || ulen > len - 20) goto drop;
    if (get16(p + 26) && inet_checksum(p + 20, ulen, pseudo_sum(p, ulen))) goto drop;
    if (get16(p + 22) != COAP_PORT) goto drop;

    n = coap_input(p + 28, (uint16_t)(ulen - 8), PKT_MAX - 28);
    if (!n) return 0;
    udp_reply(p, n);
    g_stats.tx++;
    return (uint16_t)(28 + n);
drop:
    g_stats.bad++;
    return 0;
}

void net_send_early(const uint8_t *payload, uint8_t len)
{
    uint8_t f[28 + 8];
    if (!cur || len > 8) return;
    memcpy(f, cur, 28);                                  /* same addresses and ports */
    memcpy(f + 28, payload, len);
    udp_reply(f, len);
    plat_send_frame(f, (uint16_t)(28 + len));
    g_stats.tx++;
}
