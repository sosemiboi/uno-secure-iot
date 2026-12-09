/* OSCORE (RFC 8613), the server half: unprotect requests, protect
 * responses. Section references are to RFC 8613. */
#include <string.h>
#include "oscore.h"
#include "crypto.h"
#include "cbor.h"
#include "plat.h"

#define ALG_AES_CCM_16_64_128 10

/* ---- 3.2.1: info = [id, id_context (null), alg_aead, type, L] ---- */
static void derive_one(uint8_t *out, uint8_t L, const uint8_t prk[32],
                       const uint8_t *id, uint8_t id_len, uint8_t is_key)
{
    hmac_ctx h;
    uint8_t b[4], bl;
    hkdf_expand_begin(&h, prk);
    hmac_byte(&h, 0x85);                        /* array(5) */
    bl = cbor_head(b, CB_BSTR, id_len);
    hmac_update(&h, b, bl);
    hmac_update(&h, id, id_len);
    hmac_byte(&h, 0xF6);                        /* null: no ID Context */
    hmac_byte(&h, ALG_AES_CCM_16_64_128);
    if (is_key) { hmac_byte(&h, 0x63); hmac_byte(&h, 'K'); hmac_byte(&h, 'e'); hmac_byte(&h, 'y'); }
    else        { hmac_byte(&h, 0x62); hmac_byte(&h, 'I'); hmac_byte(&h, 'V'); }
    hmac_byte(&h, L);                           /* 16 or 13: both < 24 */
    hkdf_expand_end(&h, out, L);
}

void osc_derive(osc_ctx *c, const uint8_t *secret, uint8_t secret_len,
                const uint8_t *salt, uint8_t salt_len,
                const uint8_t *sid, uint8_t sid_len,
                const uint8_t *rid, uint8_t rid_len)
{
    uint8_t prk[32];
    memset(c, 0, sizeof *c);
    if (sid_len) memcpy(c->sid, sid, sid_len);   /* empty IDs may come as NULL */
    c->sid_len = sid_len;
    if (rid_len) memcpy(c->rid, rid, rid_len);
    c->rid_len = rid_len;
    hkdf_extract(salt, salt_len, secret, secret_len, prk);
    derive_one(c->skey, 16, prk, sid, sid_len, 1);
    derive_one(c->rkey, 16, prk, rid, rid_len, 1);
    derive_one(c->civ, 13, prk, 0, 0, 0);
    wipe(prk, 32);
    c->in_use = 1;
}

/* ---- 5.2: nonce = (len(ID_PIV) | ID_PIV padded to 7 | PIV padded to 5) XOR Common IV */
static void make_nonce(uint8_t n[13], const uint8_t civ[13],
                       const uint8_t *id, uint8_t id_len,
                       const uint8_t *piv, uint8_t piv_len)
{
    uint8_t i;
    memset(n, 0, 13);
    n[0] = id_len;
    memcpy(n + 8 - id_len, id, id_len);
    memcpy(n + 13 - piv_len, piv, piv_len);
    for (i = 0; i < 13; i++) n[i] ^= civ[i];
}

/* ---- 5.4: AAD = Enc_structure ["Encrypt0", h'', bstr(aad_array)],
 *      aad_array = [1, [alg], request_kid, request_piv, h''] ---- */
static uint8_t make_aad(uint8_t *a, const osc_req *r)
{
    uint8_t arr[24], n = 0, i = 0;
    arr[n++] = 0x85;
    arr[n++] = 0x01;
    arr[n++] = 0x81;
    arr[n++] = ALG_AES_CCM_16_64_128;
    n += cbor_head(arr + n, CB_BSTR, r->kid_len);
    memcpy(arr + n, r->kid, r->kid_len); n += r->kid_len;
    n += cbor_head(arr + n, CB_BSTR, r->piv_len);
    memcpy(arr + n, r->piv, r->piv_len); n += r->piv_len;
    arr[n++] = 0x40;                            /* no Class I options */

    a[i++] = 0x83;
    a[i++] = 0x68;
    memcpy(a + i, "Encrypt0", 8); i += 8;
    a[i++] = 0x40;
    i += cbor_head(a + i, CB_BSTR, n);
    memcpy(a + i, arr, n);
    return (uint8_t)(i + n);
}

/* ---- 6.1: OSCORE option value: flags | PIV | [s | kid context] | kid ---- */
int8_t osc_parse_option(const uint8_t *v, uint8_t len, osc_req *r)
{
    uint8_t flags, n, i = 1;
    memset(r, 0, sizeof *r);
    if (len == 0) return -1;                    /* a request must have PIV and kid */
    flags = v[0];
    if (flags & 0xE0) return -1;                /* reserved bits */
    if (flags & 0x10) return -1;                /* kid context: not supported */
    n = flags & 7;
    if (n == 0 || n > 5 || (uint8_t)(i + n) > len) return -1;
    memcpy(r->piv, v + i, n);
    r->piv_len = n;
    i += n;
    if (!(flags & 0x08)) return -1;
    if ((uint8_t)(len - i) > OSC_ID_MAX) return -1;
    r->kid_len = (uint8_t)(len - i);
    memcpy(r->kid, v + i, r->kid_len);
    r->has_kid = 1;
    /* Partial IV as a number; reject values that need more than 32 bits */
    if (n == 5 && r->piv[0]) return -1;
    for (i = 0; i < n; i++) r->seq = (r->seq << 8) | r->piv[i];
    return 0;
}

/* ---- 7.4: replay protection ---- */
static int8_t rw_check(const osc_ctx *c, uint32_t s)
{
    uint32_t d;
    if (s > c->rw_top) return 0;
    d = c->rw_top - s;
    if (d >= 32) return -1;
    return (c->rw_mask >> d) & 1 ? -1 : 0;
}

static void rw_update(osc_ctx *c, uint32_t s)
{
    if (s > c->rw_top) {
        uint32_t sh = s - c->rw_top;
        c->rw_mask = sh >= 32 ? 0 : c->rw_mask << sh;
        c->rw_top = s;
        c->rw_mask |= 1;
    } else {
        c->rw_mask |= (uint32_t)1 << (c->rw_top - s);
    }
}

uint8_t osc_unprotect(osc_req *r, uint8_t *payload, uint16_t *len)
{
    uint8_t nonce[13], aad[40], alen;
    osc_ctx *c;

    c = osc_lookup(r->kid, r->kid_len);
    if (!c) return 0x81;                         /* 4.01 Security context not found */
    r->ctx = c;
    if (*len < 9) return 0x80;                   /* 4.00: no room for a tag */

    if (c->rw_valid && rw_check(c, r->seq)) return 0x81;   /* 4.01 Replay detected */

    make_nonce(nonce, c->civ, r->kid, r->kid_len, r->piv, r->piv_len);
    alen = make_aad(aad, r);
    *len -= 8;
    if (ccm_decrypt(c->rkey, nonce, aad, alen, payload, *len, payload + *len))
        return 0x80;                             /* 4.00 Decryption failed */

    if (!c->rw_valid) {
        /* B.1.2: authentic, but we cannot know it is fresh. Challenge the
         * client with Echo, and answer with our own Partial IV so that a
         * replayed request never makes us reuse its nonce. */
        r->own_piv = 1;
        if (!c->echo_set) { plat_random(c->echo, 8); c->echo_set = 1; }
        return OSC_NEED_ECHO;
    }
    rw_update(c, r->seq);                        /* only after successful decryption */
    return 0;
}

void osc_accept_echo(osc_req *r)
{
    osc_ctx *c = r->ctx;
    c->rw_top = r->seq;
    c->rw_mask = 1;
    c->rw_valid = 1;
    c->echo_set = 0;
    r->own_piv = 0;
}

/* Reserve a fresh own sequence number, persisting in steps of SEQ_K. */
static int8_t next_seq(osc_ctx *c, uint32_t *s)
{
    if (c->persist && c->ssn >= c->ssn_reserved) {
        if (plat_seq_store(c->ssn_reserved + SEQ_K)) return -1;
        c->ssn_reserved += SEQ_K;
    }
    *s = c->ssn++;
    return 0;
}

int8_t osc_protect_response(osc_req *r, uint8_t *pt, uint16_t *len,
                            uint8_t *opt, uint8_t *opt_len)
{
    osc_ctx *c = r->ctx;
    uint8_t nonce[13], aad[40], alen;

    alen = make_aad(aad, r);                     /* response AAD uses the request's kid/PIV */
    if (r->own_piv) {
        uint32_t s;
        uint8_t piv[5] = {0}, n = 0, i;
        if (next_seq(c, &s)) return -1;
        /* minimal big-endian encoding; 0 is the single byte 0x00 */
        for (i = 0; i < 4; i++) {
            uint8_t b = (uint8_t)(s >> (24 - 8 * i));
            if (b || n || i == 3) piv[n++] = b;
        }
        make_nonce(nonce, c->civ, c->sid, c->sid_len, piv, n);
        opt[0] = n;                              /* flags: n bytes PIV, no kid */
        memcpy(opt + 1, piv, n);
        *opt_len = (uint8_t)(1 + n);
    } else {
        make_nonce(nonce, c->civ, r->kid, r->kid_len, r->piv, r->piv_len);
        *opt_len = 0;
    }
    ccm_encrypt(c->skey, nonce, aad, alen, pt, *len, pt + *len);
    *len += 8;
    return 0;
}
