/* The small part of CBOR (RFC 8949) that OSCORE and EDHOC need. */
#ifndef CBOR_H
#define CBOR_H

#include <stdint.h>

enum { CB_UINT = 0, CB_NINT = 1, CB_BSTR = 2, CB_TSTR = 3, CB_ARRAY = 4,
       CB_MAP = 5, CB_TAG = 6, CB_SIMPLE = 7 };

/* Write a head (major type + value); returns bytes written (1..3). */
uint8_t cbor_head(uint8_t *out, uint8_t major, uint16_t val);

typedef struct { const uint8_t *p, *end; } cbor_rd;

/* Read one head. Returns 0, or -1 if malformed or truncated. Values
 * needing more than 16 bits are rejected (we never use them). */
int8_t cbor_get_head(cbor_rd *r, uint8_t *major, uint16_t *val);
/* Read an integer in -24..23 (one-byte encoding) or any 16-bit int. */
int8_t cbor_get_int(cbor_rd *r, int16_t *v);
int8_t cbor_get_bstr(cbor_rd *r, const uint8_t **ptr, uint16_t *len);
/* Skip one complete data item (nested arrays/maps up to depth 4). */
int8_t cbor_skip(cbor_rd *r);
/* EDHOC identifier (RFC 9528 3.3.2): a one-byte CBOR int stands for the
 * byte string made of that byte; otherwise a bstr. Writes the raw byte
 * string to id (at most max bytes). */
int8_t cbor_get_id(cbor_rd *r, uint8_t *id, uint8_t *len, uint8_t max);
/* Encode a raw identifier the same way; returns bytes written. */
uint8_t cbor_put_id(uint8_t *out, const uint8_t *id, uint8_t len);

#endif
