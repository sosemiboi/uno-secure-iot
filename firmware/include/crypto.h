/* Cryptographic building blocks: AES-128, AES-CCM (OSCORE/EDHOC AEAD
 * AES-CCM-16-64-128), SHA-256, HMAC-SHA-256 and HKDF (RFC 5869). */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>

/* ---- AES-128 (FIPS 197), encryption only, key expanded on the fly ---- */
void aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/* ---- AES-CCM with an 8-byte tag and 13-byte nonce (RFC 3610, L=2) ----
 * Both work in place on msg. decrypt returns 0 if the tag is valid, -1
 * otherwise (and then wipes msg). */
void   ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                   const uint8_t *aad, uint16_t aad_len,
                   uint8_t *msg, uint16_t len, uint8_t tag[8]);
int8_t ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                   const uint8_t *aad, uint16_t aad_len,
                   uint8_t *msg, uint16_t len, const uint8_t tag[8]);

/* ---- SHA-256 (FIPS 180-4) ---- */
typedef struct {
    uint32_t h[8];
    uint8_t  buf[64];
    uint32_t total;     /* bytes hashed so far */
    uint8_t  fill;      /* bytes waiting in buf */
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const uint8_t *p, uint16_t n);
void sha256_update_P(sha256_ctx *c, const uint8_t *flash, uint16_t n);
void sha256_byte(sha256_ctx *c, uint8_t b);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
void sha256(const uint8_t *p, uint16_t n, uint8_t out[32]);

/* ---- HMAC-SHA-256 (RFC 2104), keys up to 32 bytes ---- */
typedef struct {
    sha256_ctx s;
    uint8_t    key[32];
    uint8_t    klen;
} hmac_ctx;

void hmac_init(hmac_ctx *h, const uint8_t *key, uint8_t klen);
void hmac_update(hmac_ctx *h, const uint8_t *p, uint16_t n);
void hmac_update_P(hmac_ctx *h, const uint8_t *flash, uint16_t n);
void hmac_byte(hmac_ctx *h, uint8_t b);
void hmac_final(hmac_ctx *h, uint8_t out[32]);

/* ---- HKDF-SHA-256 (RFC 5869) ----
 * Every output we need is at most 32 bytes, i.e. one HMAC block, so
 * Expand is split into begin (key the HMAC), the caller streaming the
 * info bytes with hmac_update/hmac_byte, and end (append 0x01, output). */
void hkdf_extract(const uint8_t *salt, uint8_t salt_len,
                  const uint8_t *ikm, uint8_t ikm_len, uint8_t prk[32]);
void hkdf_expand_begin(hmac_ctx *h, const uint8_t prk[32]);
void hkdf_expand_end(hmac_ctx *h, uint8_t *out, uint8_t len);

/* Constant-time comparison: 0 if equal. */
uint8_t ct_diff(const uint8_t *a, const uint8_t *b, uint8_t n);
/* Wipe memory in a way the compiler will not optimise away. */
void wipe(void *p, uint16_t n);

#endif
