/* EDHOC (RFC 9528), Responder, method 3 (static DH on both sides),
 * cipher suite 2 (AES-CCM-16-64-128, SHA-256, 8-byte MAC, P-256). */
#ifndef EDHOC_H
#define EDHOC_H

#include <stdint.h>
#include "oscore.h"

/* Process message_1 (without the CoAP 0xF5 prefix). On success writes
 * message_2 to out and returns 0. On failure writes an EDHOC error
 * message to out and returns 1. */
uint8_t edhoc_message_1(const uint8_t *m1, uint16_t len, uint8_t *out, uint8_t *out_len);

/* Process message_3 (one CBOR bstr, decrypted in place). On success
 * derives the OSCORE context into ctx and returns 0; else -1. */
int8_t edhoc_message_3(uint8_t *m3, uint16_t len, osc_ctx *ctx);

/* 1 if a session is waiting for message_3 with this C_R. */
uint8_t edhoc_pending(const uint8_t *c_r, uint8_t len);

#endif
