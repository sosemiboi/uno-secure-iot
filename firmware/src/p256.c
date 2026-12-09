/* NIST P-256 arithmetic for an 8-bit microcontroller.
 *
 * Field elements are 16 little-endian 16-bit limbs, kept in Montgomery
 * form (a*R mod p, R = 2^256) so that every multiplication can use the
 * CIOS Montgomery method with 16x16->32-bit products, which avr-gcc does
 * well. For P-256, p = -1 mod 2^16, so the Montgomery constant
 * -p^-1 mod 2^16 is simply 1.
 *
 * Scalar multiplication is a Montgomery ladder (one point addition and
 * one doubling per bit, swapped by a mask, never by a branch) built on
 * the complete projective addition formula for a = -3 from Renes,
 * Costello and Batina, "Complete addition formulas for prime order
 * elliptic curves" (EUROCRYPT 2016), Algorithm 4. Complete means it is
 * correct for every input, including doubling and the point at
 * infinity, so the ladder needs no special cases and leaks nothing
 * through timing. */
#include <string.h>
#include "p256.h"
#include "crypto.h"
#include "pgm.h"
#include "plat.h"

#define NL 16
typedef uint16_t fe[NL];

static const uint16_t P_[NL] FLASH = {0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0000,0x0000,
                                      0x0000,0x0000,0x0000,0x0000,0x0001,0x0000,0xFFFF,0xFFFF};
static const uint16_t R2_[NL] FLASH = {0x0003,0x0000,0x0000,0x0000,0xFFFF,0xFFFF,0xFFFB,0xFFFF,
                                       0xFFFE,0xFFFF,0xFFFF,0xFFFF,0xFFFD,0xFFFF,0x0004,0x0000};
static const uint16_t ONE_[NL] FLASH = {0x0001,0x0000,0x0000,0x0000,0x0000,0x0000,0xFFFF,0xFFFF,
                                        0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFE,0xFFFF,0x0000,0x0000};
static const uint16_t BM_[NL] FLASH = {0xBDDF,0x29C4,0xDF62,0xD89C,0x3090,0x7884,0x05CD,0xACF0,
                                       0x2ED6,0xF721,0x20AB,0xE5A2,0x4834,0x0487,0x061D,0xDC30};
static const uint16_t GXM_[NL] FLASH = {0x143C,0x18A9,0x30D4,0x79E7,0xB601,0x5FED,0x95FC,0x75BA,
                                        0x2510,0x7762,0x732B,0x79FB,0x55C6,0xA537,0x5F76,0x1890};
static const uint16_t GYM_[NL] FLASH = {0x560A,0xCE95,0x5357,0xDDF2,0xE45C,0xBA19,0xB8E4,0x8B4A,
                                        0xF325,0xDD21,0x8688,0xD2E8,0x5D85,0x2588,0xFF18,0x8571};
static const uint16_t N_[NL] FLASH = {0x2551,0xFC63,0xCAC2,0xF3B9,0x9E84,0xA717,0xFAAD,0xBCE6,
                                      0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0000,0x0000,0xFFFF,0xFFFF};
/* Exponents (big-endian bytes): p-2 for inversion, (p+1)/4 for sqrt. */
static const uint8_t EXP_INV[32] FLASH = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd};
static const uint8_t EXP_SQRT[32] FLASH = {
    0x3f,0xff,0xff,0xff,0xc0,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00};

static void fe_load(fe r, const uint16_t *flash) { uint8_t i; for (i = 0; i < NL; i++) r[i] = RD16(&flash[i]); }

/* r = a - p if a >= p (or if there was a carry out), without branching. */
static void fe_reduce_once(fe r, const uint16_t *a, uint16_t carry)
{
    fe t;
    uint32_t borrow = 0;
    uint8_t i;
    uint16_t mask;
    for (i = 0; i < NL; i++) {
        uint32_t d = (uint32_t)a[i] - RD16(&P_[i]) - borrow;
        t[i] = (uint16_t)d;
        borrow = (d >> 16) & 1;
    }
    /* keep t if (carry || !borrow) */
    mask = (uint16_t)-(uint16_t)((carry | (borrow ^ 1)) & 1);
    for (i = 0; i < NL; i++) r[i] = (t[i] & mask) | (a[i] & (uint16_t)~mask);
}

static void fe_add(fe r, const fe a, const fe b)
{
    uint16_t s[NL];
    uint32_t c = 0;
    uint8_t i;
    for (i = 0; i < NL; i++) {
        c += (uint32_t)a[i] + b[i];
        s[i] = (uint16_t)c;
        c >>= 16;
    }
    fe_reduce_once(r, s, (uint16_t)c);
}

static void fe_sub(fe r, const fe a, const fe b)
{
    uint16_t s[NL];
    uint32_t borrow = 0, c = 0;
    uint16_t mask;
    uint8_t i;
    for (i = 0; i < NL; i++) {
        uint32_t d = (uint32_t)a[i] - b[i] - borrow;
        s[i] = (uint16_t)d;
        borrow = (d >> 16) & 1;
    }
    mask = (uint16_t)-(uint16_t)borrow;          /* add p back if we went negative */
    for (i = 0; i < NL; i++) {
        c += (uint32_t)s[i] + (RD16(&P_[i]) & mask);
        r[i] = (uint16_t)c;
        c >>= 16;
    }
}

/* Montgomery multiplication r = a*b*R^-1 mod p (CIOS). r may alias a/b. */
static void fe_mul(fe r, const fe a, const fe b)
{
    plat_alive();          /* ~3 ms per call on the Uno: keeps the 64 ms watchdog fed */
    uint16_t t[NL + 2];
    uint8_t i, j;
    memset(t, 0, sizeof t);
    for (i = 0; i < NL; i++) {
        uint32_t c = 0;
        uint16_t bi = b[i], m;
        for (j = 0; j < NL; j++) {
            c += (uint32_t)a[j] * bi + t[j];
            t[j] = (uint16_t)c;
            c >>= 16;
        }
        c += t[NL];
        t[NL] = (uint16_t)c;
        t[NL + 1] = (uint16_t)(c >> 16);

        m = t[0];                                   /* m = t0 * (-p^-1) = t0 */
        c = (uint32_t)m * RD16(&P_[0]) + t[0];
        c >>= 16;
        for (j = 1; j < NL; j++) {
            c += (uint32_t)m * RD16(&P_[j]) + t[j];
            t[j - 1] = (uint16_t)c;
            c >>= 16;
        }
        c += t[NL];
        t[NL - 1] = (uint16_t)c;
        t[NL] = (uint16_t)(t[NL + 1] + (c >> 16));
    }
    fe_reduce_once(r, t, t[NL]);
}

static void fe_from_bytes(fe r, const uint8_t b[32])      /* to Montgomery form */
{
    fe t, r2;
    uint8_t i;
    for (i = 0; i < NL; i++) t[i] = (uint16_t)((b[31 - 2 * i - 1] << 8) | b[31 - 2 * i]);
    fe_load(r2, R2_);
    fe_mul(r, t, r2);
}

static void fe_to_bytes(uint8_t b[32], const fe a)        /* out of Montgomery form */
{
    fe one = {1}, t;
    uint8_t i;
    fe_mul(t, a, one);
    for (i = 0; i < NL; i++) {
        b[31 - 2 * i] = (uint8_t)t[i];
        b[31 - 2 * i - 1] = (uint8_t)(t[i] >> 8);
    }
}

/* r = a^e (e from flash, 32 big-endian bytes). Public exponents only. */
static void fe_pow(fe r, const fe a, const uint8_t *exp)
{
    fe acc;
    uint8_t i, bit;
    fe_load(acc, ONE_);
    for (i = 0; i < 32; i++) {
        uint8_t e = RD8(&exp[i]);
        for (bit = 0; bit < 8; bit++) {
            fe_mul(acc, acc, acc);
            if (e & 0x80) fe_mul(acc, acc, a);
            e <<= 1;
        }
        plat_alive();
    }
    memcpy(r, acc, sizeof acc);
}

static uint8_t fe_is_zero(const fe a)
{
    uint16_t z = 0;
    uint8_t i;
    for (i = 0; i < NL; i++) z |= a[i];
    return z == 0;
}

/* -------------------------------------------------------------- points */
typedef struct { fe x, y, z; } pt;

/* Complete addition, RCB Algorithm 4 (a = -3). r may alias p or q. */
static void pt_add(pt *r, const pt *p, const pt *q)
{
    fe t0, t1, t2, t3, t4, X3, Y3, Z3, b;
    fe_load(b, BM_);
    fe_mul(t0, p->x, q->x);   fe_mul(t1, p->y, q->y);   fe_mul(t2, p->z, q->z);
    fe_add(t3, p->x, p->y);   fe_add(t4, q->x, q->y);   fe_mul(t3, t3, t4);
    fe_add(t4, t0, t1);       fe_sub(t3, t3, t4);       fe_add(t4, p->y, p->z);
    fe_add(X3, q->y, q->z);   fe_mul(t4, t4, X3);       fe_add(X3, t1, t2);
    fe_sub(t4, t4, X3);       fe_add(X3, p->x, p->z);   fe_add(Y3, q->x, q->z);
    fe_mul(X3, X3, Y3);       fe_add(Y3, t0, t2);       fe_sub(Y3, X3, Y3);
    fe_mul(Z3, b, t2);        fe_sub(X3, Y3, Z3);       fe_add(Z3, X3, X3);
    fe_add(X3, X3, Z3);       fe_sub(Z3, t1, X3);       fe_add(X3, t1, X3);
    fe_mul(Y3, b, Y3);        fe_add(t1, t2, t2);       fe_add(t2, t1, t2);
    fe_sub(Y3, Y3, t2);       fe_sub(Y3, Y3, t0);       fe_add(t1, Y3, Y3);
    fe_add(Y3, t1, Y3);       fe_add(t1, t0, t0);       fe_add(t0, t1, t0);
    fe_sub(t0, t0, t2);       fe_mul(t1, t4, Y3);       fe_mul(t2, t0, Y3);
    fe_mul(Y3, X3, Z3);       fe_add(Y3, Y3, t2);       fe_mul(X3, t3, X3);
    fe_sub(X3, X3, t1);       fe_mul(Z3, t4, Z3);       fe_mul(t1, t3, t0);
    fe_add(Z3, Z3, t1);
    memcpy(r->x, X3, sizeof(fe));
    memcpy(r->y, Y3, sizeof(fe));
    memcpy(r->z, Z3, sizeof(fe));
}

static void pt_cswap(pt *a, pt *b, uint8_t bit)
{
    uint16_t mask = (uint16_t)-(uint16_t)bit, t;
    uint16_t *x = (uint16_t *)a, *y = (uint16_t *)b;
    uint8_t i;
    for (i = 0; i < 3 * NL; i++) {
        t = mask & (x[i] ^ y[i]);
        x[i] ^= t;
        y[i] ^= t;
    }
}

uint8_t p256_scalar_ok(const uint8_t k[32])
{
    /* compare big-endian k with n, and check k != 0 */
    uint8_t i, nz = 0, lt = 0, gt = 0;
    for (i = 0; i < 32; i++) {
        uint16_t limb = RD16(&N_[(31 - i) >> 1]);
        uint8_t nb = (uint8_t)(((31 - i) & 1) ? limb >> 8 : limb);
        nz |= k[i];
        if (!lt && !gt) {
            if (k[i] < nb) lt = 1;
            else if (k[i] > nb) gt = 1;
        }
    }
    return (uint8_t)(nz && lt);
}

int8_t p256_mul(uint8_t out_x[32], const uint8_t k[32],
                const uint8_t *px, const uint8_t *py, uint8_t from_flash)
{
    pt r0, r1;
    int16_t i;
    uint8_t buf[32];

    if (!p256_scalar_ok(k)) return -1;

    /* R0 = infinity (0:1:0), R1 = P (x:y:1), all in Montgomery form */
    memset(&r0, 0, sizeof r0);
    fe_load(r0.y, ONE_);
    if (!px) {
        fe_load(r1.x, GXM_);
        fe_load(r1.y, GYM_);
    } else {
        if (from_flash) { MEMCPY_F(buf, px, 32); fe_from_bytes(r1.x, buf);
                          MEMCPY_F(buf, py, 32); fe_from_bytes(r1.y, buf); }
        else            { fe_from_bytes(r1.x, px); fe_from_bytes(r1.y, py); }
    }
    fe_load(r1.z, ONE_);

    for (i = 255; i >= 0; i--) {
        uint8_t bit = (uint8_t)((k[31 - (i >> 3)] >> (i & 7)) & 1);
        pt_cswap(&r0, &r1, bit);
        pt_add(&r1, &r0, &r1);
        pt_add(&r0, &r0, &r0);
        pt_cswap(&r0, &r1, bit);
        plat_alive();
    }

    if (fe_is_zero(r0.z)) { wipe(&r0, sizeof r0); wipe(&r1, sizeof r1); return -1; }
    fe_pow(r1.z, r0.z, EXP_INV);            /* x = X / Z */
    fe_mul(r1.x, r0.x, r1.z);
    fe_to_bytes(out_x, r1.x);
    wipe(&r0, sizeof r0);
    wipe(&r1, sizeof r1);
    wipe(buf, 32);
    return 0;
}

int8_t p256_decompress(uint8_t y[32], const uint8_t x[32])
{
    fe X, rhs, t, Y;
    uint8_t i;

    /* reject x >= p */
    {
        uint8_t lt = 0, gt = 0;
        for (i = 0; i < 32 && !lt && !gt; i++) {
            uint16_t limb = RD16(&P_[(31 - i) >> 1]);
            uint8_t pb = (uint8_t)(((31 - i) & 1) ? limb >> 8 : limb);
            if (x[i] < pb) lt = 1;
            else if (x[i] > pb) gt = 1;
        }
        if (!lt) return -1;
    }
    fe_from_bytes(X, x);
    fe_mul(rhs, X, X);                      /* x^2 */
    fe_mul(rhs, rhs, X);                    /* x^3 */
    fe_add(t, X, X);
    fe_add(t, t, X);                        /* 3x */
    fe_sub(rhs, rhs, t);                    /* x^3 - 3x */
    fe_load(t, BM_);
    fe_add(rhs, rhs, t);                    /* x^3 - 3x + b */
    fe_pow(Y, rhs, EXP_SQRT);               /* p = 3 mod 4: sqrt = a^((p+1)/4) */
    fe_mul(t, Y, Y);                        /* check it really is a square root */
    fe_sub(t, t, rhs);
    if (!fe_is_zero(t)) return -1;
    fe_to_bytes(y, Y);
    return 0;
}
