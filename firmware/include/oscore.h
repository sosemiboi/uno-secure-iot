/* OSCORE (RFC 8613), server side. */
#ifndef OSCORE_H
#define OSCORE_H

#include <stdint.h>
#include "config.h"

typedef struct {
    uint8_t  in_use;
    uint8_t  sid[OSC_ID_MAX], sid_len;      /* our Sender ID */
    uint8_t  rid[OSC_ID_MAX], rid_len;      /* our Recipient ID = the client's Sender ID */
    uint8_t  skey[16], rkey[16], civ[13];   /* derived Sender/Recipient Key, Common IV */
    uint32_t ssn;                           /* next own sequence number (Partial IV) */
    uint32_t ssn_reserved;                  /* persisted upper bound (if persist) */
    uint8_t  persist;                       /* 1 = sequence numbers survive reboots (EEPROM) */
    uint32_t rw_top, rw_mask;               /* replay window: highest seen + 32-bit bitmap */
    uint8_t  rw_valid;                      /* 0 after a reboot: needs Echo (B.1.2) */
    uint8_t  echo[8];                       /* outstanding Echo challenge */
    uint8_t  echo_set;
} osc_ctx;

/* Result of parsing an OSCORE option and of unprotecting a request. */
typedef struct {
    uint8_t  piv[5], piv_len;
    uint8_t  kid[OSC_ID_MAX], kid_len;
    uint8_t  has_kid;
    uint32_t seq;
    osc_ctx *ctx;
    uint8_t  own_piv;                       /* response must carry our own Partial IV */
} osc_req;

/* Find the context whose Recipient ID is kid (implemented by the
 * application: coap.c holds the contexts). NULL if there is none. */
osc_ctx *osc_lookup(const uint8_t *kid, uint8_t kid_len);

/* Derive keys and IV (RFC 8613 3.2). secret/salt are in RAM. */
void osc_derive(osc_ctx *c, const uint8_t *secret, uint8_t secret_len,
                const uint8_t *salt, uint8_t salt_len,
                const uint8_t *sid, uint8_t sid_len,
                const uint8_t *rid, uint8_t rid_len);

/* Parse an OSCORE option value of a request. 0 ok, -1 malformed. */
int8_t osc_parse_option(const uint8_t *v, uint8_t len, osc_req *r);

/* Verify and decrypt a request payload in place.
 * Returns 0 on success (*len becomes the plaintext length), or a CoAP
 * error code to send back unprotected (0x80 = 4.00, 0x81 = 4.01).
 * OSC_NEED_ECHO means: the request is authentic but the replay window is
 * not initialised; answer with a protected 4.01 carrying r->ctx->echo. */
#define OSC_NEED_ECHO 1
uint8_t osc_unprotect(osc_req *r, uint8_t *payload, uint16_t *len);

/* After the inner request is known to carry the right Echo value. */
void osc_accept_echo(osc_req *r);

/* Encrypt a response plaintext in place (len -> len + 8). Writes the
 * outer OSCORE option value to opt (up to 6 bytes), *opt_len its length.
 * Returns 0, or -1 if no fresh sequence number can be reserved. */
int8_t osc_protect_response(osc_req *r, uint8_t *pt, uint16_t *len,
                            uint8_t *opt, uint8_t *opt_len);

#endif
