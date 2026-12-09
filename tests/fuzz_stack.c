/* Randomised robustness test of the whole receive path, meant to be built
 * with AddressSanitizer + UndefinedBehaviorSanitizer (python tests/run_tests.py
 * --sanitize). Any out-of-bounds access, use of uninitialised memory or
 * undefined arithmetic stops the program with a report.
 *
 * It reuses the whole-stack test (its packet builders and OSCORE client)
 * and attacks six surfaces:
 *   1. raw bytes through the SLIP decoder into net_input
 *   2. mutated IPv4/UDP/ICMP headers
 *   3. mutated CoAP messages inside valid IPv4/UDP
 *   4. OSCORE requests that decrypt correctly but carry random inner
 *      messages (what an authenticated but malicious peer could send)
 *   5. mutated EDHOC message_1 (full P-256 path)
 *   6. mutated EDHOC message_3 / combined requests after a real message_1
 * After every packet the reply must fit the packet buffer, and at the end
 * the device must still answer a normal request. */
#define main test_stack_main
#include "test_stack.c"
#undef main

#include <stdlib.h>

static uint32_t rs = 12345;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; return rs; }
static uint8_t rb(void) { return (uint8_t)rnd(); }

/* mutate buf[0..n) in place, may change the length (<= cap) */
static uint16_t mutate(uint8_t *b, uint16_t n, uint16_t cap)
{
    uint8_t k = (uint8_t)(1 + rnd() % 4), i;
    for (i = 0; i < k; i++) {
        uint16_t at = n ? (uint16_t)(rnd() % n) : 0;
        switch (rnd() % 8) {
        case 0: if (n) b[at] ^= (uint8_t)(1 << (rnd() % 8)); break;          /* bit flip */
        case 1: if (n) b[at] = rb(); break;                                     /* random byte */
        case 2: if (n) b[at] = (uint8_t[]){0, 0xFF, 0x7F, 0x80, 0x0D, 0x0E, 0x0F, 0x18, 0x19, 0xC0, 0xDB}[rnd() % 11]; break;
        case 3: if (n) n = (uint16_t)(rnd() % n); break;                        /* truncate */
        case 4: while (n < cap && rnd() % 4) b[n++] = rb(); break;              /* extend */
        case 5: if (n > 1) { uint16_t a = (uint16_t)(rnd() % n), l = (uint16_t)(rnd() % (n - a));
                             if (n + l <= cap) { memmove(b + a + l, b + a, n - a); n = (uint16_t)(n + l); } } break; /* duplicate */
        case 6: if (n > 1) { uint16_t a = (uint16_t)(rnd() % n), l = (uint16_t)(1 + rnd() % (n - a));
                             memmove(b + a, b + a + l, n - a - l); n = (uint16_t)(n - l); } break;              /* delete */
        default: if (n) b[at] = (uint8_t)(b[at] + (rnd() % 3) - 1); break;      /* +-1 */
        }
    }
    return n;
}

static unsigned long sent, replies;

static void feed_coap(const uint8_t *coap, uint16_t clen)
{
    uint16_t r;
    if (clen > PKT_MAX - 28) clen = PKT_MAX - 28;
    r = net_input(pkt, udp_packet(coap, clen));
    sent++;
    if (r) replies++;
    if (r > PKT_MAX) { printf("reply longer than the packet buffer: %u\n", r); exit(1); }
}

/* OSCORE request with a 3-byte Partial IV (so the replay window always moves on) */
static uint32_t oseq = 1000;
static uint16_t osc_req3(uint8_t *m, const uint8_t *inner, uint8_t ilen)
{
    uint8_t ct[96], nn[13], a[40], al, piv[3], n = 0;
    uint32_t s = oseq++;
    piv[0] = (uint8_t)(s >> 16); piv[1] = (uint8_t)(s >> 8); piv[2] = (uint8_t)s;
    memcpy(ct, inner, ilen);
    nonce(nn, cli.sid, cli.sid_len, piv, 3);
    al = aad(a, cli.sid, cli.sid_len, piv, 3);
    ccm_encrypt(cli.skey, nn, a, al, ct, ilen, ct + ilen);
    m[n++] = 0x41; m[n++] = 0x02; m[n++] = (uint8_t)(mid >> 8); m[n++] = (uint8_t)mid; mid++;
    m[n++] = 0x55;
    m[n++] = (uint8_t)(0x90 | (4 + cli.sid_len));
    m[n++] = 0x0B; memcpy(m + n, piv, 3); n += 3; memcpy(m + n, cli.sid, cli.sid_len); n += cli.sid_len;
    m[n++] = 0xFF;
    memcpy(m + n, ct, ilen + 8);
    return (uint16_t)(n + ilen + 8);
}

static uint16_t edhoc_m1(uint8_t *m, const uint8_t *body, uint16_t blen)
{
    uint16_t n = 0;
    m[n++] = 0x41; m[n++] = 0x02; m[n++] = (uint8_t)(mid >> 8); m[n++] = (uint8_t)mid; mid++;
    m[n++] = 0x66;
    m[n++] = 0xBB; memcpy(m + n, ".well-known", 11); n += 11;
    m[n++] = 0x05; memcpy(m + n, "edhoc", 5); n += 5;
    m[n++] = 0xFF; m[n++] = 0xF5;
    memcpy(m + n, body, blen);
    return (uint16_t)(n + blen);
}

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 20000, i;
    uint8_t m[PKT_MAX], b[PKT_MAX];
    uint16_t n;
    resp_t r;
    static const char *paths[] = {"info", "stats", "temp", "led", "vcc", ".well-known/core", ".well-known/edhoc", "x"};
    static const uint8_t inner_seed[] = {0x01, 0xB4, 'i', 'n', 'f', 'o', 0xD8, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF, 'x'};

    if (argc > 2) rs = (uint32_t)atol(argv[2]);
    test_stack_main();                                   /* sets up contexts, runs the normal checks */
    printf("\n[fuzzing %ld iterations, seed %lu]\n", iters, (unsigned long)rs);

    /* an established OSCORE context for surface 4 (pre-shared, Echo done in test_stack) */
    memset(&cli, 0, sizeof cli);
    osc_derive(&cli, OSC_PSK_SECRET, 16, OSC_PSK_SALT, OSC_PSK_SALT_LEN, OSC_PSK_RID, OSC_PSK_RID_LEN,
               OSC_PSK_SID, OSC_PSK_SID_LEN);

    for (i = 0; i < iters; i++) {
        switch (rnd() % 10) {
        case 0: {                                        /* 1. raw bytes through SLIP */
            uint16_t k = (uint16_t)(rnd() % 400), j;
            for (j = 0; j < k; j++) {
                uint8_t c = (rnd() % 16) == 0 ? 0xC0 : (rnd() % 16) == 0 ? 0xDB : rb();
                uint16_t f = slip_rx(c, pkt, PKT_MAX);
                if (f) { net_input(pkt, f); sent++; }
            }
            slip_rx(0xC0, pkt, PKT_MAX);
            break;
        }
        case 1: {                                        /* 2. mutated IPv4 / UDP / ICMP */
            n = plain_get(m, paths[rnd() % 8]);
            n = udp_packet(m, n);
            if (rnd() % 2) { pkt[9] = 1; pkt[20] = 8; pkt[21] = 0; }   /* turn into ICMP */
            n = mutate(pkt, n, PKT_MAX);
            net_input(pkt, n); sent++;
            break;
        }
        case 2: case 3: case 4: {                        /* 3. mutated CoAP in valid UDP */
            n = plain_get(m, paths[rnd() % 8]);
            if (rnd() % 3 == 0) { m[n++] = 0xFF; m[n++] = '1'; m[1] = 3; }
            n = mutate(m, n, PKT_MAX - 28);
            feed_coap(m, n);
            break;
        }
        case 5: case 6: case 7: {                        /* 4. authentic OSCORE, random inner message */
            uint8_t in[72];
            uint8_t il = (uint8_t)(1 + rnd() % 60);
            if (rnd() % 2) { memcpy(in, inner_seed, sizeof inner_seed); il = (uint8_t)mutate(in, sizeof inner_seed, 60); if (!il) il = 1; }
            else { uint8_t j; for (j = 0; j < il; j++) in[j] = rb(); }
            n = osc_req3(m, in, il);
            if (rnd() % 4 == 0) n = mutate(m, n, PKT_MAX - 28);   /* sometimes break the outer part too */
            feed_coap(m, n);
            break;
        }
        case 8: {                                        /* 5. mutated EDHOC message_1 */
            if (rnd() % 8) break;                        /* P-256 is slow: do these less often */
            memcpy(b, T_MESSAGE_1, sizeof T_MESSAGE_1);
            n = mutate(b, sizeof T_MESSAGE_1, 100);
            feed_coap(m, edhoc_m1(m, b, n));
            break;
        }
        default: {                                       /* 6. real message_1, then mutated message_3 */
            osc_ctx keep = cli;
            if (rnd() % 8) break;
            host_inject = T_Y; host_inject_len = 32;
            feed_coap(m, edhoc_m1(m, T_MESSAGE_1, sizeof T_MESSAGE_1));
            memcpy(b, T_MESSAGE_3, sizeof T_MESSAGE_3);
            n = mutate(b, sizeof T_MESSAGE_3, 60);
            memset(&cli, 0, sizeof cli);
            osc_derive(&cli, T_OSC_SECRET, 16, T_OSC_SALT, 8, (const uint8_t *)"\x27", 1, (const uint8_t *)"\x37", 1);
            feed_coap(m, osc_request(m, 0, (const uint8_t *)"\x01\xB4info", 6, b, (uint8_t)n));
            cli = keep;
            break;
        }
        }
    }

    /* still alive and correct? */
    n = plain_get(m, "info");
    exchange(m, n, &r);
    printf("\n%lu packets, %lu replies; afterwards GET /info -> %s\n", sent, replies,
           r.code == 0x45 && r.pl && !memcmp(r.pl, "uno-secure-iot", 14) ? "2.05 ok" : "BROKEN");
    printf("reached: OSCORE decrypted %u / rejected %u, EDHOC ok %u / failed %u, malformed dropped %u\n",
           g_stats.osc_ok, g_stats.osc_fail, g_stats.edhoc_ok, g_stats.edhoc_fail, g_stats.bad);
    if (!(r.code == 0x45 && r.pl)) return 1;
    printf("FUZZ PASSED (no sanitizer reports)\n");
    return SUMMARY();
}
