/* NIST P-256 (secp256r1) Diffie-Hellman, the curve of EDHOC cipher suite 2.
 * All byte strings are 32-byte big-endian, as on the wire. */
#ifndef P256_H
#define P256_H

#include <stdint.h>

/* out_x = x-coordinate of k * P.  P is (px, py); if px is 0 the base
 * point G is used. If from_flash is set, px/py are read from flash.
 * Returns 0 on success, -1 if k is out of range or the result is the
 * point at infinity. Constant-time in k. */
int8_t p256_mul(uint8_t out_x[32], const uint8_t k[32],
                const uint8_t *px, const uint8_t *py, uint8_t from_flash);

/* Recover a y for an x-coordinate (EDHOC sends x only). Fails (-1) if
 * x is not the x-coordinate of a point on the curve. */
int8_t p256_decompress(uint8_t y[32], const uint8_t x[32]);

/* 1 if 1 <= k < n (a valid private key), else 0. */
uint8_t p256_scalar_ok(const uint8_t k[32]);

#endif
