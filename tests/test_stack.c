/* Whole-stack tests: real IPv4/UDP/CoAP packets go into net_input()
 * exactly as they would arrive from the SLIP link, and the replies are
 * checked. The test plays the PC client, including its OSCORE side, so
 * the firmware's protection is exercised from the outside. */
#include <string.h>
#include "plat_host.h"
#include "net.h"
#include "plat.h"
#include "crypto.h"
#include "oscore.h"
#include "keys.h"
#include "vectors/trace.h"

static uint8_t pkt[PKT_MAX];
static uint16_t mid = 0x1000;

/* ---------------------------------------------------------- packet helpers */
static uint16_t udp_packet(const uint8_t *coap, uint16_t clen)
{
    uint16_t ulen = (uint16_t)(8 + clen), tot = (uint16_t)(20 + ulen), c;
    uint8_t ph[12] = {10, 0, 0, 1, 10, 0, 0, 2, 0, 17, (uint8_t)(ulen >> 8), (uint8_t)ulen};
    uint32_t s = 0;
    int i;
    memset(pkt, 0, 28);
    pkt[0] = 0x45; pkt[2] = (uint8_t)(tot >> 8); pkt[3] = (uint8_t)tot;
    pkt[8] = 64; pkt[9] = 17;
    memcpy(pkt + 12, ph, 8);
    c = inet_checksum(pkt, 20, 0); pkt[10] = (uint8_t)(c >> 8); pkt[11] = (uint8_t)c;
    pkt[20] = 0x9c; pkt[21] = 0x40;                       /* source port 40000 */
    pkt[22] = 0x16; pkt[23] = 0x33;                       /* 5683 */
    pkt[24] = (uint8_t)(ulen >> 8); pkt[25] = (uint8_t)ulen;
    memcpy(pkt + 28, coap, clen);
    for (i = 0; i < 12; i += 2) s += (uint32_t)((ph[i] << 8) | ph[i + 1]);
    c = inet_checksum(pkt + 20, ulen, s); pkt[26] = (uint8_t)(c >> 8); pkt[27] = (uint8_t)c;
    return tot;
}

typedef struct { uint8_t type, code; uint16_t mid; uint8_t *osc; uint8_t osc_len; uint8_t *pl; uint16_t pl_len; } resp_t;

static int parse(const uint8_t *m, uint16_t len, resp_t *r)
{
    const uint8_t *p, *end = m + len;
    uint16_t num = 0;
    memset(r, 0, sizeof *r);
    if (len < 4) return -1;
    r->type = (m[0] >> 4) & 3; r->code = m[1]; r->mid = (uint16_t)((m[2] << 8) | m[3]);
    p = m + 4 + (m[0] & 15);
    while (p < end && *p != 0xFF) {
        uint16_t d = *p >> 4, l = *p & 15;
        p++;
        if (d == 13) d = (uint16_t)(13 + *p++);
        if (l == 13) l = (uint16_t)(13 + *p++);
        num = (uint16_t)(num + d);
        if (num == 9) { r->osc = (uint8_t *)p; r->osc_len = (uint8_t)l; }
        p += l;
    }
    if (p < end) { r->pl = (uint8_t *)p + 1; r->pl_len = (uint16_t)(end - p - 1); }
    return 0;
}

/* send a CoAP message, return the CoAP part of the reply (0 len = none) */
static uint16_t exchange(const uint8_t *coap, uint16_t clen, resp_t *r)
{
    uint16_t n = net_input(pkt, udp_packet(coap, clen));
    if (n < 28) { memset(r, 0, sizeof *r); return 0; }
    parse(pkt + 28, (uint16_t)(n - 28), r);
    return (uint16_t)(n - 28);
}

static uint16_t plain_get(uint8_t *m, const char *path)
{
    uint16_t n = 0;
    uint8_t first = 1;
    m[n++] = 0x41; m[n++] = 0x01; m[n++] = (uint8_t)(mid >> 8); m[n++] = (uint8_t)mid; mid++;
    m[n++] = 0x77;                                         /* token */
    while (*path) {                                        /* one Uri-Path option per segment */
        const char *e = strchr(path, '/');
        uint16_t l = (uint16_t)(e ? e - path : (long)strlen(path));
        m[n++] = (uint8_t)((first ? 0xB0 : 0x00) | l);
        memcpy(m + n, path, l); n = (uint16_t)(n + l);
        path += l + (e ? 1 : 0);
        first = 0;
    }
    return n;
}

/* ---------------------------------------------------------- OSCORE client */
static osc_ctx cli;                                     /* the PC side */

static void nonce(uint8_t n[13], const uint8_t *id, uint8_t idl, const uint8_t *piv, uint8_t pl)
{
    uint8_t i;
    memset(n, 0, 13);
    n[0] = idl;
    memcpy(n + 1 + 7 - idl, id, idl);
    memcpy(n + 8 + 5 - pl, piv, pl);
    for (i = 0; i < 13; i++) n[i] ^= cli.civ[i];
}

static uint8_t aad(uint8_t *a, const uint8_t *kid, uint8_t kl, const uint8_t *piv, uint8_t pl)
{
    uint8_t n = 0, arr = (uint8_t)(7 + kl + pl);   /* 85 01 81 0a, bstr kid, bstr piv, 40 */
    a[n++] = 0x83; a[n++] = 0x68; memcpy(a + n, "Encrypt0", 8); n += 8; a[n++] = 0x40;
    a[n++] = (uint8_t)(0x40 | arr);
    a[n++] = 0x85; a[n++] = 0x01; a[n++] = 0x81; a[n++] = 0x0a;
    a[n++] = (uint8_t)(0x40 | kl); memcpy(a + n, kid, kl); n += kl;
    a[n++] = (uint8_t)(0x40 | pl); memcpy(a + n, piv, pl); n += pl;
    a[n++] = 0x40;
    return n;
}

/* Build an OSCORE request carrying inner = code|options. prefix (may be
 * empty) goes before the ciphertext (EDHOC message_3, RFC 9668). */
static uint16_t osc_request(uint8_t *m, uint8_t seq, const uint8_t *inner, uint8_t ilen,
                            const uint8_t *prefix, uint8_t plen)
{
    uint8_t ct[64], nn[13], a[40], al, piv = seq, n = 0;
    memcpy(ct, inner, ilen);
    nonce(nn, cli.sid, cli.sid_len, &piv, 1);
    al = aad(a, cli.sid, cli.sid_len, &piv, 1);
    ccm_encrypt(cli.skey, nn, a, al, ct, ilen, ct + ilen);
    m[n++] = 0x41; m[n++] = 0x02; m[n++] = (uint8_t)(mid >> 8); m[n++] = (uint8_t)mid; mid++;
    m[n++] = 0x55;                                         /* token */
    m[n++] = (uint8_t)(0x90 | (2 + cli.sid_len));            /* option 9 OSCORE */
    m[n++] = 0x09; m[n++] = piv; memcpy(m + n, cli.sid, cli.sid_len); n += cli.sid_len;
    if (plen) m[n++] = 0xC0;                               /* option 21 EDHOC (delta 12, empty) */
    m[n++] = 0xFF;
    if (plen) { memcpy(m + n, prefix, plen); n += plen; }
    memcpy(m + n, ct, ilen + 8);
    return (uint16_t)(n + ilen + 8);
}

/* Decrypt a protected response to request seq; returns inner length or -1. */
static int osc_response(resp_t *r, uint8_t seq, uint8_t *inner)
{
    uint8_t nn[13], a[40], al, piv = seq;
    uint16_t n;
    if (!r->osc || r->pl_len < 9) return -1;
    al = aad(a, cli.sid, cli.sid_len, &piv, 1);
    if (r->osc_len) nonce(nn, cli.rid, cli.rid_len, r->osc + 1, r->osc[0] & 7);   /* server's own PIV */
    else nonce(nn, cli.sid, cli.sid_len, &piv, 1);
    n = (uint16_t)(r->pl_len - 8);
    memcpy(inner, r->pl, n);
    if (ccm_decrypt(cli.rkey, nn, a, al, inner, n, r->pl + n)) return -1;
    return n;
}

/* ---------------------------------------------------------- tests */
static void t_basic(void)
{
    uint8_t m[64] = {0};
    uint16_t n;
    resp_t r;

    SECTION("IPv4 / ICMP / UDP / CoAP basics");
    /* ICMP echo */
    {
        static const uint8_t ping[] = {0x45,0,0,32, 0,1,0,0, 64,1,0,0, 10,0,0,1, 10,0,0,2,
                                       8,0,0,0, 0x12,0x34,0,1, 'p','i','n','g',0,0,0,0};
        uint16_t c;
        memcpy(pkt, ping, sizeof ping);
        c = inet_checksum(pkt, 20, 0); pkt[10] = (uint8_t)(c >> 8); pkt[11] = (uint8_t)c;
        c = inet_checksum(pkt + 20, 12, 0); pkt[22] = (uint8_t)(c >> 8); pkt[23] = (uint8_t)c;
        n = net_input(pkt, 32);
        CHECK("ping: echo reply returned", n == 32 && pkt[20] == 0 && !memcmp(pkt + 28, "ping", 4));
        CHECK("ping: reply checksums valid", inet_checksum(pkt, 20, 0) == 0 && inet_checksum(pkt + 20, 12, 0) == 0);
        CHECK("ping: addresses swapped", pkt[15] == 2 && pkt[19] == 1);
    }
    n = exchange(m, plain_get(m, "info"), &r);
    CHECK("GET /info -> ACK 2.05", r.type == 2 && r.code == 0x45);
    CHECK("GET /info payload", r.pl && !memcmp(r.pl, "uno-secure-iot", 14));
    CHECK("UDP reply checksum valid", n && inet_checksum(pkt + 20, (uint16_t)(8 + n),
          0x0a00UL + 0x0002 + 0x0a00 + 0x0001 + 17 + 8 + n) == 0);
    exchange(m, plain_get(m, "temp"), &r);
    CHECK("GET /temp without OSCORE -> 4.01", r.code == 0x81 && !r.pl);
    exchange(m, plain_get(m, "led"), &r);
    CHECK("GET /led without OSCORE -> 4.01", r.code == 0x81);
    exchange(m, plain_get(m, "nothing"), &r);
    CHECK("GET /nothing -> 4.04", r.code == 0x84);
    exchange(m, plain_get(m, ".well-known/core"), &r);
    CHECK("/.well-known/core lists resources", r.code == 0x45 && r.pl && !memcmp(r.pl, "</temp>", 7));

    m[0] = 0x40; m[1] = 0; m[2] = 0x22; m[3] = 0x22;
    exchange(m, 4, &r);
    CHECK("CoAP ping (empty CON) -> RST", r.type == 3 && r.code == 0);

    {   /* If-Match (option 1) is critical and not supported */
        uint8_t q[16] = {0x41, 0x01, 0x30, 0x00, 0x77, 0x11, 0xAA, 0xA4, 'i', 'n', 'f', 'o'};
        exchange(q, 12, &r);
        CHECK("unknown critical option (If-Match) -> 4.02", r.code == 0x82);
    }
    {
        uint8_t q[8] = {0x41, 0x01, 0x30, 0x01, 0x77, 0xFF};
        exchange(q, 6, &r);
        CHECK("payload marker with empty payload -> 4.00", r.code == 0x80);
    }

    {   /* option numbers must not wrap past 65535 */
        uint8_t q[16] = {0x41, 0x01, 0x30, 0x02, 0x77, 0xE0, 0xFE, 0xF3, 0xE0, 0x00, 0x20};
        exchange(q, 11, &r);
        CHECK("option number above 65535 -> 4.00", r.code == 0x80);
    }
    {   /* a Uri-Path segment may not contain '/' (".well-known/core" as one segment) */
        uint8_t q[32] = {0x41, 0x01, 0x30, 0x03, 0x77, 0xBD, 0x03};
        memcpy(q + 7, ".well-known/core", 16);
        exchange(q, 23, &r);
        CHECK("'/' inside one Uri-Path segment -> 4.04", r.code == 0x84);
    }
    {   /* Echo is 1..40 bytes (RFC 9175) */
        uint8_t q[80] = {0x41, 0x01, 0x30, 0x04, 0x77, 0xB4, 'i', 'n', 'f', 'o', 0xDD, 252 - 11 - 13, 41 - 13};
        memset(q + 13, 0x55, 41);
        exchange(q, 54, &r);
        CHECK("Echo option of 41 bytes -> 4.00", r.code == 0x80);
    }
    {   /* /stats with every counter at its maximum must fit and be exact */
        static const char want[] = "rx=65535 bad=65535 osc=65535/65535 edhoc=65535/65535 ms=4294967295 stack=0 static=0";
        stats_t keep = g_stats;
        memset(&g_stats, 0xFF, sizeof g_stats);
        g_stats.rx = 65534;                                  /* net_input counts this packet */
        exchange(m, plain_get(m, "stats"), &r);
        g_stats = keep;
        CHECK("/stats with all counters at maximum: complete, within bounds",
              r.code == 0x45 && r.pl_len == sizeof want - 1 && !memcmp(r.pl, want, sizeof want - 1));
    }

    n = plain_get(m, "info");
    udp_packet(m, n);
    pkt[10] ^= 0xFF;
    CHECK("bad IPv4 header checksum -> dropped", net_input(pkt, (uint16_t)(28 + n)) == 0);
    udp_packet(m, n);
    pkt[30] ^= 0x01;
    CHECK("bad UDP checksum -> dropped", net_input(pkt, (uint16_t)(28 + n)) == 0);
    udp_packet(m, n);
    pkt[19] = 9;
    CHECK("packet for another IP -> dropped", net_input(pkt, (uint16_t)(28 + n)) == 0);
    udp_packet(m, n);
    pkt[6] = 0x20;
    CHECK("IPv4 fragment -> dropped", net_input(pkt, (uint16_t)(28 + n)) == 0);

    /* duplicate CON: same MID twice -> second gets only an empty ACK */
    n = plain_get(m, "info");
    exchange(m, n, &r);
    host_frames = 0;
    {
        uint16_t k = net_input(pkt, udp_packet(m, n));
        CHECK("duplicate CON MID -> empty ACK, request not re-run", k == 0 && host_frames == 1 &&
              host_frame[28] == 0x60 && host_frame[29] == 0);
    }
}

static void t_slip(void)
{
    static const uint8_t in[] = {0xC0, 1, 0xDB, 0xDC, 2, 0xDB, 0xDD, 3, 0xC0, 0xC0, 9, 0xDB, 0x00, 0xC0, 7, 0xC0};
    uint8_t buf[16];
    uint16_t got[4], k = 0, i, n;
    SECTION("SLIP framing");
    for (i = 0; i < sizeof in; i++) if ((n = slip_rx(in[i], buf, sizeof buf)) && k < 4) {
        got[k++] = n;
        if (k == 1) CHECK("escapes decoded (C0, DB inside data)", n == 5 && buf[0] == 1 && buf[1] == 0xC0 && buf[3] == 0xDB && buf[4] == 3);
    }
    CHECK("bad escape drops that frame only", k == 2 && got[1] == 1 && buf[0] == 7);
    k = 0;
    for (i = 0; i < 40; i++) slip_rx(0x11, buf, sizeof buf);
    CHECK("oversized frame is dropped", slip_rx(0xC0, buf, sizeof buf) == 0);
}

static void t_oscore_psk(void)
{
    static const uint8_t get_info[] = {0x01, 0xB4, 'i', 'n', 'f', 'o'};
    static const uint8_t get_temp[] = {0x01, 0xB4, 't', 'e', 'm', 'p'};
    static const uint8_t put_led[] = {0x03, 0xB3, 'l', 'e', 'd', 0xFF, '1'};
    uint8_t m[128] = {0}, in[64], echo[8], req[32];
    uint16_t n, saved_len;
    uint8_t saved[128];
    resp_t r;
    int k;

    SECTION("OSCORE through the whole stack (pre-shared context, Echo after boot)");
    memset(&cli, 0, sizeof cli);
    osc_derive(&cli, OSC_PSK_SECRET, 16, OSC_PSK_SALT, OSC_PSK_SALT_LEN, OSC_PSK_RID, OSC_PSK_RID_LEN,
               OSC_PSK_SID, OSC_PSK_SID_LEN);

    exchange(m, osc_request(m, 1, get_temp, sizeof get_temp, 0, 0), &r);
    k = osc_response(&r, 1, in);
    CHECK("first request after boot -> protected 4.01 (outer 2.04)", r.code == 0x44 && k > 0 && in[0] == 0x81);
    CHECK("  ...answered with the server's own Partial IV", r.osc_len == 2 && r.osc[0] == 0x01);
    CHECK("  ...carrying an 8-byte Echo option", k >= 11 && in[1] == 0xD8 && in[2] == 252 - 13);
    CHECK("  ...own sequence number reserved in EEPROM first", host_seq_stored == SEQ_K && host_seq_writes == 1);
    memcpy(echo, in + 3, 8);

    memcpy(req, get_temp, sizeof get_temp);
    req[sizeof get_temp] = 0xD8; req[sizeof get_temp + 1] = 252 - 11 - 13;  /* Echo after Uri-Path */
    memcpy(req + sizeof get_temp + 2, echo, 8);
    n = osc_request(m, 2, req, sizeof get_temp + 10, 0, 0);
    memcpy(saved, m, n); saved_len = n;
    exchange(m, n, &r);
    k = osc_response(&r, 2, in);
    CHECK("request with Echo -> 2.05 /temp", k > 0 && in[0] == 0x45 && !memcmp(in + k - 4, "23.1", 4));
    CHECK("  ...response uses the request's nonce (no PIV)", r.osc_len == 0);

    saved[3] ^= 0x40;                                       /* new MID, same OSCORE payload */
    exchange(saved, saved_len, &r);
    CHECK("replayed request -> 4.01 unprotected", r.code == 0x81 && !r.osc);

    n = osc_request(m, 3, put_led, sizeof put_led, 0, 0);
    exchange(m, n, &r);
    k = osc_response(&r, 3, in);
    CHECK("PUT /led \"1\" -> 2.04", k > 0 && in[0] == 0x44 && plat_led_get() == 1);

    n = osc_request(m, 4, get_info, sizeof get_info, 0, 0);
    m[n - 3] ^= 0x01;
    exchange(m, n, &r);
    CHECK("tampered ciphertext -> 4.00 unprotected", r.code == 0x80 && !r.osc);
    n = osc_request(m, 5, get_info, sizeof get_info, 0, 0);
    exchange(m, n, &r);
    k = osc_response(&r, 5, in);
    CHECK("next request still works (window not damaged)", k > 0 && in[0] == 0x45);
    cli.sid[0] = 0x42; cli.sid_len = 1;                     /* a client nobody knows */
    exchange(m, osc_request(m, 6, get_info, sizeof get_info, 0, 0), &r);
    CHECK("unknown kid -> 4.01 (context not found)", r.code == 0x81 && !r.osc);
}

static void t_edhoc_combined(void)
{
    static const uint8_t get_vcc[] = {0x01, 0xB3, 'v', 'c', 'c'};
    uint8_t m[200] = {0}, in[64];
    uint16_t n = 0;
    resp_t r;
    int k;

    SECTION("EDHOC over CoAP + combined EDHOC/OSCORE request (RFC 9529 trace keys)");
    m[n++] = 0x41; m[n++] = 0x02; m[n++] = 0x77; m[n++] = 0x01; m[n++] = 0x66;
    m[n++] = 0xBB; memcpy(m + n, ".well-known", 11); n += 11;
    m[n++] = 0x05; memcpy(m + n, "edhoc", 5); n += 5;
    m[n++] = 0xFF; m[n++] = 0xF5;
    memcpy(m + n, T_MESSAGE_1, sizeof T_MESSAGE_1); n += sizeof T_MESSAGE_1;
    host_inject = T_Y; host_inject_len = 32;
    host_frames = 0;
    exchange(m, n, &r);
    CHECK("empty ACK sent before the slow P-256 work", host_frames == 1 && host_frame[28] == 0x60);
    CHECK("message_2 arrives as a separate CON 2.04", r.type == 0 && r.code == 0x44);
    CHECK("message_2 == RFC 9529 trace", r.pl_len == sizeof T_MESSAGE_2 && !memcmp(r.pl, T_MESSAGE_2, r.pl_len));

    memset(&cli, 0, sizeof cli);
    osc_derive(&cli, T_OSC_SECRET, 16, T_OSC_SALT, 8, (const uint8_t *)"\x27", 1, (const uint8_t *)"\x37", 1);
    n = osc_request(m, 0, get_vcc, sizeof get_vcc, T_MESSAGE_3, sizeof T_MESSAGE_3);
    exchange(m, n, &r);
    k = osc_response(&r, 0, in);
    CHECK("message_3 + OSCORE request in one round trip -> 2.05 /vcc", k > 0 && in[0] == 0x45 && !memcmp(in + k - 4, "5012", 4));

    n = osc_request(m, 1, get_vcc, sizeof get_vcc, 0, 0);
    exchange(m, n, &r);
    k = osc_response(&r, 1, in);
    CHECK("EDHOC-derived context keeps working", k > 0 && in[0] == 0x45);
    n = osc_request(m, 2, get_vcc, sizeof get_vcc, T_MESSAGE_3, sizeof T_MESSAGE_3);
    exchange(m, n, &r);
    CHECK("replayed message_3 -> 4.00", r.code == 0x80);
    CHECK("/stats ms = message_1 + message_3 time of the completed handshake", g_stats.last_edhoc_ms == 200);

    n = 0;                                          /* a rejected message_1 afterwards */
    m[n++] = 0x41; m[n++] = 0x02; m[n++] = 0x77; m[n++] = 0x02; m[n++] = 0x66;
    m[n++] = 0xBB; memcpy(m + n, ".well-known", 11); n += 11;
    m[n++] = 0x05; memcpy(m + n, "edhoc", 5); n += 5;
    m[n++] = 0xFF; m[n++] = 0xF5; m[n++] = 0x03; m[n++] = 0x02;
    exchange(m, n, &r);
    CHECK("a rejected message_1 does not overwrite the handshake time", r.code == 0x80 && g_stats.last_edhoc_ms == 200);
}

int main(void)
{
    coap_init();
    t_slip();
    t_basic();
    t_oscore_psk();
    t_edhoc_combined();
    return SUMMARY();
}
