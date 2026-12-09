/* SHA-256 (FIPS 180-4), HMAC (RFC 2104) and HKDF (RFC 5869).
 * The message schedule is kept as a rolling 16-word window (64 bytes of
 * stack) instead of the usual 64 words (256 bytes). */
#include <string.h>
#include "crypto.h"
#include "pgm.h"
#include "plat.h"

static const uint32_t K[64] FLASH = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void transform(sha256_ctx *c)
{
    uint32_t w[16], a, b, d, e, f, g, h, cc, t1, t2;
    uint8_t i;

    /* EDHOC runs dozens of these back to back (hashes, HMAC, HKDF) between
     * the P-256 steps: feed the 64 ms watchdog once per block (~1 ms). */
    plat_alive();

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];

    for (i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            const uint8_t *p = c->buf + 4 * i;
            wi = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        } else {
            uint32_t w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            uint32_t s0 = ROR(w15, 7) ^ ROR(w15, 18) ^ (w15 >> 3);
            uint32_t s1 = ROR(w2, 17) ^ ROR(w2, 19) ^ (w2 >> 10);
            wi = w[i & 15] + s0 + w[(i - 7) & 15] + s1;
        }
        w[i & 15] = wi;
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + RD32(&K[i]) + wi;
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void sha256_init(sha256_ctx *c)
{
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85; c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c; c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->total = 0;
    c->fill = 0;
}

void sha256_byte(sha256_ctx *c, uint8_t b)
{
    c->buf[c->fill++] = b;
    c->total++;
    if (c->fill == 64) {
        transform(c);
        c->fill = 0;
    }
}

void sha256_update(sha256_ctx *c, const uint8_t *p, uint16_t n)
{
    while (n--) sha256_byte(c, *p++);
}

void sha256_update_P(sha256_ctx *c, const uint8_t *flash, uint16_t n)
{
    while (n--) sha256_byte(c, RD8(flash++));
}

void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint32_t bits = c->total << 3;       /* messages are far below 512 MB */
    uint8_t i;

    sha256_byte(c, 0x80);
    while (c->fill != 56) sha256_byte(c, 0);
    for (i = 0; i < 4; i++) sha256_byte(c, 0);         /* high 32 bits of length */
    for (i = 0; i < 4; i++) sha256_byte(c, (uint8_t)(bits >> (24 - 8 * i)));
    for (i = 0; i < 32; i++) out[i] = (uint8_t)(c->h[i >> 2] >> (24 - 8 * (i & 3)));
}

void sha256(const uint8_t *p, uint16_t n, uint8_t out[32])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, p, n);
    sha256_final(&c, out);
}

/* ------------------------------------------------------------------ HMAC */
static void pad_key(sha256_ctx *s, const uint8_t *key, uint8_t klen, uint8_t pad)
{
    uint8_t i;
    for (i = 0; i < 64; i++) sha256_byte(s, (uint8_t)((i < klen ? key[i] : 0) ^ pad));
}

void hmac_init(hmac_ctx *h, const uint8_t *key, uint8_t klen)
{
    if (klen > 32) klen = 32;            /* all our keys/salts are <= 32 bytes */
    if (klen) memcpy(h->key, key, klen);
    h->klen = klen;
    sha256_init(&h->s);
    pad_key(&h->s, h->key, klen, 0x36);
}

void hmac_update(hmac_ctx *h, const uint8_t *p, uint16_t n) { sha256_update(&h->s, p, n); }
void hmac_update_P(hmac_ctx *h, const uint8_t *f, uint16_t n) { sha256_update_P(&h->s, f, n); }
void hmac_byte(hmac_ctx *h, uint8_t b) { sha256_byte(&h->s, b); }

void hmac_final(hmac_ctx *h, uint8_t out[32])
{
    uint8_t inner[32];
    sha256_final(&h->s, inner);
    sha256_init(&h->s);
    pad_key(&h->s, h->key, h->klen, 0x5c);
    sha256_update(&h->s, inner, 32);
    sha256_final(&h->s, out);
    wipe(inner, 32);
    wipe(h, sizeof(*h));
}

/* ------------------------------------------------------------------ HKDF */
void hkdf_extract(const uint8_t *salt, uint8_t salt_len,
                  const uint8_t *ikm, uint8_t ikm_len, uint8_t prk[32])
{
    hmac_ctx h;
    /* An empty salt means HashLen zero bytes, which HMAC treats exactly
     * like an empty key, so no special case is needed. */
    hmac_init(&h, salt, salt_len);
    hmac_update(&h, ikm, ikm_len);
    hmac_final(&h, prk);
}

void hkdf_expand_begin(hmac_ctx *h, const uint8_t prk[32])
{
    hmac_init(h, prk, 32);
}

void hkdf_expand_end(hmac_ctx *h, uint8_t *out, uint8_t len)
{
    uint8_t t[32];
    hmac_byte(h, 0x01);                  /* T(1) = HMAC(PRK, info || 0x01) */
    hmac_final(h, t);
    memcpy(out, t, len > 32 ? 32 : len);
    wipe(t, 32);
}

/* ------------------------------------------------------------------ misc */
uint8_t ct_diff(const uint8_t *a, const uint8_t *b, uint8_t n)
{
    uint8_t d = 0;
    while (n--) d |= *a++ ^ *b++;
    return d;
}

void wipe(void *p, uint16_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}
