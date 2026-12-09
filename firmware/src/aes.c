/* AES-128 encryption (FIPS 197) and AES-CCM (RFC 3610).
 *
 * RAM-saving choices:
 *  - the S-box (256 bytes) lives in flash;
 *  - round keys are computed on the fly from the previous one, so only
 *    16 bytes of key schedule exist at any time instead of 176;
 *  - only encryption is needed: CCM uses AES in counter and CBC-MAC
 *    modes, which never run the cipher backwards.
 * Timing: the AVR has no data cache and LPM (flash read) takes the same
 * time for every address, so the S-box lookups do not leak the key
 * through timing. xtime() is written without a secret-dependent branch. */
#include <string.h>
#include "crypto.h"
#include "pgm.h"
#include "plat.h"

static const uint8_t SBOX[256] FLASH = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static uint8_t sb(uint8_t x) { return RD8(&SBOX[x]); }
static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ (0x1b & (uint8_t)-(x >> 7))); }

void aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16], t[16], k[16], rc = 1, i, r;

    plat_alive();                      /* one block ~2.6 ms: keeps the watchdog fed in long CCM runs */
    memcpy(k, key, 16);
    for (i = 0; i < 16; i++) s[i] = in[i] ^ k[i];

    for (r = 1; r <= 10; r++) {
        /* SubBytes + ShiftRows. State is column-major: s[4*col + row].
         * Row `row` is rotated left by `row`: new[c][r] = old[c+r][r]. */
        for (i = 0; i < 16; i++) t[i] = sb(s[(uint8_t)(i + 4 * (i & 3)) & 15]);

        if (r != 10) {                     /* MixColumns */
            for (i = 0; i < 16; i += 4) {
                uint8_t a0 = t[i], a1 = t[i + 1], a2 = t[i + 2], a3 = t[i + 3];
                uint8_t all = a0 ^ a1 ^ a2 ^ a3;
                t[i]     = a0 ^ all ^ xtime(a0 ^ a1);
                t[i + 1] = a1 ^ all ^ xtime(a1 ^ a2);
                t[i + 2] = a2 ^ all ^ xtime(a2 ^ a3);
                t[i + 3] = a3 ^ all ^ xtime(a3 ^ a0);
            }
        }

        /* Next round key, computed from the previous one. */
        k[0] ^= sb(k[13]) ^ rc;
        k[1] ^= sb(k[14]);
        k[2] ^= sb(k[15]);
        k[3] ^= sb(k[12]);
        for (i = 4; i < 16; i++) k[i] ^= k[i - 4];
        rc = xtime(rc);

        for (i = 0; i < 16; i++) s[i] = t[i] ^ k[i];   /* AddRoundKey */
    }
    memcpy(out, s, 16);
    wipe(k, 16);
    wipe(t, 16);
}

/* ------------------------------------------------------------------ CCM
 * RFC 3610 with M = 8 (tag bytes) and L = 2 (length bytes), which leaves
 * a 15 - L = 13 byte nonce: exactly COSE algorithm 10, AES-CCM-16-64-128.
 *
 * CBC-MAC state X is fed byte by byte; whenever 16 bytes have been
 * XORed in, X is encrypted. */
typedef struct {
    const uint8_t *key;
    uint8_t x[16];
    uint8_t pos;
} cbcmac;

static void mac_byte(cbcmac *m, uint8_t b)
{
    m->x[m->pos++] ^= b;
    if (m->pos == 16) {
        aes128_encrypt(m->key, m->x, m->x);
        m->pos = 0;
    }
}

static void mac_pad(cbcmac *m)          /* zero-pad to a block boundary */
{
    if (m->pos) {
        aes128_encrypt(m->key, m->x, m->x);
        m->pos = 0;
    }
}

static void mac_start(cbcmac *m, const uint8_t *key, const uint8_t nonce[13],
                      const uint8_t *aad, uint16_t aad_len, uint16_t len)
{
    uint16_t i;
    m->key = key;
    /* B0 = flags | nonce | length.  flags = Adata<<6 | ((M-2)/2)<<3 | (L-1) */
    m->x[0] = (uint8_t)((aad_len ? 0x40 : 0) | (3 << 3) | 1);
    memcpy(m->x + 1, nonce, 13);
    m->x[14] = (uint8_t)(len >> 8);
    m->x[15] = (uint8_t)len;
    aes128_encrypt(key, m->x, m->x);
    m->pos = 0;
    if (aad_len) {                       /* our AAD is always < 0xFF00 bytes */
        mac_byte(m, (uint8_t)(aad_len >> 8));
        mac_byte(m, (uint8_t)aad_len);
        for (i = 0; i < aad_len; i++) mac_byte(m, aad[i]);
        mac_pad(m);
    }
}

/* Counter block A_i = flags(L-1) | nonce | i, encrypted: keystream S_i. */
static void ctr_block(const uint8_t *key, const uint8_t nonce[13], uint16_t i, uint8_t s[16])
{
    s[0] = 1;
    memcpy(s + 1, nonce, 13);
    s[14] = (uint8_t)(i >> 8);
    s[15] = (uint8_t)i;
    aes128_encrypt(key, s, s);
}

void ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                 const uint8_t *aad, uint16_t aad_len,
                 uint8_t *msg, uint16_t len, uint8_t tag[8])
{
    cbcmac m;
    uint8_t s[16];
    uint16_t i;

    mac_start(&m, key, nonce, aad, aad_len, len);
    for (i = 0; i < len; i++) {
        if ((i & 15) == 0) ctr_block(key, nonce, (uint16_t)(i / 16 + 1), s);
        mac_byte(&m, msg[i]);            /* MAC over the plaintext */
        msg[i] ^= s[i & 15];
    }
    mac_pad(&m);
    ctr_block(key, nonce, 0, s);         /* S_0 encrypts the tag */
    for (i = 0; i < 8; i++) tag[i] = m.x[i] ^ s[i];
    wipe(s, 16);
    wipe(m.x, 16);
}

int8_t ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                   const uint8_t *aad, uint16_t aad_len,
                   uint8_t *msg, uint16_t len, const uint8_t tag[8])
{
    cbcmac m;
    uint8_t s[16], t[8];
    uint16_t i;

    mac_start(&m, key, nonce, aad, aad_len, len);
    for (i = 0; i < len; i++) {
        if ((i & 15) == 0) ctr_block(key, nonce, (uint16_t)(i / 16 + 1), s);
        msg[i] ^= s[i & 15];
        mac_byte(&m, msg[i]);
    }
    mac_pad(&m);
    ctr_block(key, nonce, 0, s);
    for (i = 0; i < 8; i++) t[i] = m.x[i] ^ s[i];
    wipe(s, 16);
    wipe(m.x, 16);
    if (ct_diff(t, tag, 8)) {            /* never release unverified plaintext */
        wipe(msg, len);
        return -1;
    }
    return 0;
}
