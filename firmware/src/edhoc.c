/* EDHOC Responder (RFC 9528), method 3, cipher suite 2.
 * Section numbers refer to RFC 9528.
 *
 * Memory plan: four 32-byte work buffers whose roles change step by step
 * (written out in the comments), plus a 100-byte session state that
 * survives between message_1 and message_3. The P-256 multiplications
 * run on top of this, so the work buffers are kept to a minimum. */
#include <string.h>
#include "edhoc.h"
#include "keys.h"
#include "crypto.h"
#include "cbor.h"
#include "p256.h"
#include "pgm.h"
#include "plat.h"

#define SUITE 2
#define MAC_LEN 8

static struct {
    uint8_t waiting;              /* 1 = message_2 sent, expecting message_3 */
    uint8_t c_i[2], c_i_len;
    uint8_t c_r;
    uint8_t y[32];                /* our ephemeral private key */
    uint8_t prk_3e2m[32];
    uint8_t th_3[32];
} es;

/* ---- 4.1.2: EDHOC_KDF(PRK, label, context, L) = HKDF-Expand(PRK,
 *      info = (label:int, context:bstr, length:uint), L) ---- */
static void kdf_begin(hmac_ctx *h, const uint8_t *prk, uint8_t label, uint16_t ctx_len)
{
    uint8_t b[3], bl;
    hkdf_expand_begin(h, prk);
    hmac_byte(h, label);                          /* labels 0..10 are one byte */
    bl = cbor_head(b, CB_BSTR, ctx_len);
    hmac_update(h, b, bl);
}

static void kdf_end(hmac_ctx *h, uint8_t *out, uint8_t L)
{
    if (L >= 24) hmac_byte(h, 0x18);
    hmac_byte(h, L);
    hkdf_expand_end(h, out, L);
}

/* KDF whose context is a transcript hash (32 bytes) or empty. */
static void kdf(uint8_t *out, const uint8_t *prk, uint8_t label, const uint8_t *th, uint8_t L)
{
    hmac_ctx h;
    if (th) {
        kdf_begin(&h, prk, label, 32);            /* context = TH as one bstr: 58 20 TH */
        hmac_update(&h, th, 32);
    } else {
        kdf_begin(&h, prk, label, 0);
    }
    kdf_end(&h, out, L);
}

/* MAC_2 / MAC_3 (5.3.2, 5.4.2):
 * context = << [C_R,] ID_CRED_x, TH, CRED_x >> where ID_CRED_x is the full
 * map { 4 : kid } (no compact encoding inside the context). */
static void kdf_mac(uint8_t *out, const uint8_t *prk, uint8_t label, int16_t c_r,
                    uint8_t kid, const uint8_t *th, const uint8_t *cred, uint16_t cred_len)
{
    hmac_ctx h;
    const uint8_t idc[4] = {0xA1, 0x04, 0x41, kid};
    kdf_begin(&h, prk, label, (uint16_t)((c_r >= 0 ? 1 : 0) + 4 + 34 + cred_len));
    if (c_r >= 0) hmac_byte(&h, (uint8_t)c_r);
    hmac_update(&h, idc, 4);
    hmac_byte(&h, 0x58); hmac_byte(&h, 0x20);
    hmac_update(&h, th, 32);
    hmac_update_P(&h, cred, cred_len);
    kdf_end(&h, out, MAC_LEN);
}

/* Section 6: error message = (ERR_CODE, ERR_INFO). */
static uint8_t error_msg(uint8_t *out, uint8_t *out_len, uint8_t code)
{
    if (code == 2) {                              /* wrong selected cipher suite */
        out[0] = 0x02;                            /* ERR_CODE 2 */
        out[1] = SUITE;                           /* SUITES_R = 2 */
        *out_len = 2;
    } else {                                      /* unspecified error */
        static const char msg[] FLASH = "bad message";
        out[0] = 0x01;
        out[1] = (uint8_t)(0x60 | (sizeof msg - 1));
        MEMCPY_F(out + 2, msg, sizeof msg - 1);
        *out_len = (uint8_t)(2 + sizeof msg - 1);
    }
    es.waiting = 0;
    wipe(es.y, 32);                               /* no half-finished session keeps secrets */
    wipe(es.prk_3e2m, 32);
    wipe(es.th_3, 32);
    return 1;
}

uint8_t edhoc_message_1(const uint8_t *m1, uint16_t len, uint8_t *out, uint8_t *out_len)
{
    cbor_rd r;
    int16_t v, sel = -1;
    uint8_t mj, i, pt_len, kid_enc[3], kid_len;
    uint16_t n;
    const uint8_t *gx;
    uint8_t A[32], B[32], C[32], D[32];
    sha256_ctx s;

    es.waiting = 0;
    r.p = m1; r.end = m1 + len;

    /* ---- 5.2.3: decode and check message_1 ---- */
    if (cbor_get_int(&r, &v) || v != 3) return error_msg(out, out_len, 1);
    if (r.p < r.end && (*r.p >> 5) == CB_ARRAY) {
        if (cbor_get_head(&r, &mj, &n) || n < 2 || n > 8) return error_msg(out, out_len, 1);
        for (i = 0; i < n; i++) {
            if (cbor_get_int(&r, &v)) return error_msg(out, out_len, 1);
            /* we only support suite 2: if I prefers 2 over its selection,
             * its selection is wrong (6.3) */
            if (v == SUITE && i != n - 1) return error_msg(out, out_len, 2);
            sel = v;
        }
    } else if (cbor_get_int(&r, &sel)) {
        return error_msg(out, out_len, 1);
    }
    if (sel != SUITE) return error_msg(out, out_len, 2);
    if (cbor_get_bstr(&r, &gx, &n) || n != 32) return error_msg(out, out_len, 1);
    if (cbor_get_id(&r, es.c_i, &es.c_i_len, 2)) return error_msg(out, out_len, 1);
    while (r.p < r.end) {                         /* EAD_1: ignore non-critical items */
        if (cbor_get_int(&r, &v) || v < 0) return error_msg(out, out_len, 1);
        if (r.p < r.end && (*r.p >> 5) == CB_BSTR) {
            const uint8_t *q;
            if (cbor_get_bstr(&r, &q, &n)) return error_msg(out, out_len, 1);
        }
    }
    es.c_r = (es.c_i_len == 1 && es.c_i[0] == 0x27) ? 0x28 : 0x27;

    /* ---- 5.3.2: compose message_2 ----
     * out = 0x58 len | G_Y (32) | CIPHERTEXT_2 */
    sha256(m1, len, A);                                       /* A = H(message_1) */
    do { plat_random(es.y, 32); } while (!p256_scalar_ok(es.y));
    if (p256_mul(out + 2, es.y, 0, 0, 0)) return error_msg(out, out_len, 1);   /* G_Y */

    sha256_init(&s);                                          /* TH_2 = H(G_Y, H(m1)) */
    sha256_byte(&s, 0x58); sha256_byte(&s, 0x20); sha256_update(&s, out + 2, 32);
    sha256_byte(&s, 0x58); sha256_byte(&s, 0x20); sha256_update(&s, A, 32);
    sha256_final(&s, C);                                      /* C = TH_2 */

    if (p256_decompress(A, gx)) return error_msg(out, out_len, 1);     /* A = y(G_X) */
    if (p256_mul(D, es.y, gx, A, 0)) return error_msg(out, out_len, 1); /* D = G_XY */
    MEMCPY_F(es.prk_3e2m, EDHOC_SK_R, 32);                   /* static key, briefly in RAM */
    i = (uint8_t)p256_mul(B, es.prk_3e2m, gx, A, 0);          /* B = G_RX */
    wipe(es.prk_3e2m, 32);
    if (i) return error_msg(out, out_len, 1);

    hkdf_extract(C, 32, D, 32, A);                            /* A = PRK_2e */
    kdf(D, A, 1, C, 32);                                      /* D = SALT_3e2m */
    hkdf_extract(D, 32, B, 32, es.prk_3e2m);                  /* PRK_3e2m */
    kdf_mac(B, es.prk_3e2m, 2, es.c_r, EDHOC_KID_R, C,
            EDHOC_CRED_R, EDHOC_CRED_R_LEN);                  /* B[0..7] = MAC_2 */

    /* PLAINTEXT_2 = ( C_R, ID_CRED_R (compact kid), MAC_2 ) at out + 34 */
    kid_enc[0] = EDHOC_KID_R;
    kid_len = cbor_put_id(kid_enc, kid_enc, 1);
    pt_len = 0;
    out[34 + pt_len++] = es.c_r;
    memcpy(out + 34 + pt_len, kid_enc, kid_len); pt_len += kid_len;
    out[34 + pt_len++] = 0x40 | MAC_LEN;
    memcpy(out + 34 + pt_len, B, MAC_LEN); pt_len += MAC_LEN;

    sha256_init(&s);                                          /* TH_3 = H(TH_2, PLAINTEXT_2, CRED_R) */
    sha256_byte(&s, 0x58); sha256_byte(&s, 0x20); sha256_update(&s, C, 32);
    sha256_update(&s, out + 34, pt_len);
    sha256_update_P(&s, EDHOC_CRED_R, EDHOC_CRED_R_LEN);
    sha256_final(&s, es.th_3);

    kdf(D, A, 0, C, pt_len);                                  /* KEYSTREAM_2 */
    for (i = 0; i < pt_len; i++) out[34 + i] ^= D[i];         /* CIPHERTEXT_2 */
    out[0] = 0x58;
    out[1] = (uint8_t)(32 + pt_len);
    *out_len = (uint8_t)(34 + pt_len);

    wipe(A, 32); wipe(B, 32); wipe(C, 32); wipe(D, 32);
    es.waiting = 1;
    return 0;
}

uint8_t edhoc_pending(const uint8_t *c_r, uint8_t len)
{
    return es.waiting && len == 1 && c_r[0] == es.c_r;
}

int8_t edhoc_message_3(uint8_t *m3, uint16_t len, osc_ctx *ctx)
{
    cbor_rd r;
    const uint8_t *ct;
    uint16_t n, ct_len;
    uint8_t A[32], B[32], C[32], D[32], aad[45], id[2], id_len, ok = 0;
    const uint8_t *mac3;
    int16_t v;
    sha256_ctx s;

    if (!es.waiting) return -1;
    es.waiting = 0;
    r.p = m3; r.end = m3 + len;
    if (cbor_get_bstr(&r, &ct, &ct_len) || ct_len < 9 || ct_len > 40) goto out;

    /* ---- 5.4.3: decrypt COSE_Encrypt0 with K_3, IV_3, A_3 ---- */
    kdf(A, es.prk_3e2m, 3, es.th_3, 16);                       /* A[0..15]  = K_3  */
    kdf(A + 16, es.prk_3e2m, 4, es.th_3, 13);                  /* A[16..28] = IV_3 */
    aad[0] = 0x83; aad[1] = 0x68;
    memcpy(aad + 2, "Encrypt0", 8);
    aad[10] = 0x40; aad[11] = 0x58; aad[12] = 0x20;
    memcpy(aad + 13, es.th_3, 32);
    ct_len -= 8;
    if (ccm_decrypt(A, A + 16, aad, 45, (uint8_t *)ct, ct_len, ct + ct_len)) goto out;

    /* PLAINTEXT_3 = ( ID_CRED_I, MAC_3, ? EAD_3 ) */
    r.p = ct; r.end = ct + ct_len;
    if (r.p < r.end && *r.p == 0xA1) {                         /* full map { 4 : kid } */
        if (ct_len < 4 || r.p[1] != 0x04) goto out;
        r.p += 2;
        if (cbor_get_bstr(&r, &mac3, &n) || n != 1) goto out;
        id[0] = mac3[0]; id_len = 1;
    } else if (cbor_get_id(&r, id, &id_len, 2)) {
        goto out;
    }
    if (id_len != 1 || id[0] != EDHOC_KID_I) goto out;         /* unknown credential */
    if (cbor_get_bstr(&r, &mac3, &n) || n != MAC_LEN) goto out;
    while (r.p < r.end) {                                      /* EAD_3 */
        if (cbor_get_int(&r, &v) || v < 0) goto out;
        if (r.p < r.end && (*r.p >> 5) == CB_BSTR) { const uint8_t *q; if (cbor_get_bstr(&r, &q, &n)) goto out; }
    }

    sha256_init(&s);                                           /* TH_4 = H(TH_3, PLAINTEXT_3, CRED_I) */
    sha256_byte(&s, 0x58); sha256_byte(&s, 0x20); sha256_update(&s, es.th_3, 32);
    sha256_update(&s, ct, ct_len);
    sha256_update_P(&s, EDHOC_CRED_I, EDHOC_CRED_I_LEN);
    sha256_final(&s, B);                                       /* B = TH_4 */

    kdf(C, es.prk_3e2m, 5, es.th_3, 32);                       /* C = SALT_4e3m */
    if (p256_mul(D, es.y, EDHOC_GI_X, EDHOC_GI_Y, 1)) goto out; /* D = G_IY */
    hkdf_extract(C, 32, D, 32, A);                             /* A = PRK_4e3m */
    kdf_mac(C, A, 6, -1, EDHOC_KID_I, es.th_3, EDHOC_CRED_I, EDHOC_CRED_I_LEN);
    if (ct_diff(C, mac3, MAC_LEN)) goto out;                   /* MAC_3 wrong: not the Initiator */

    kdf(D, A, 7, B, 32);                                       /* D = PRK_out */
    kdf(A, D, 10, 0, 32);                                      /* A = PRK_exporter */
    kdf(C, A, 0, 0, 16);                                       /* C = OSCORE Master Secret */
    kdf(D, A, 1, 0, 8);                                        /* D = OSCORE Master Salt */
    /* Appendix A.1: Initiator's OSCORE Sender ID = C_R, Responder's = C_I */
    osc_derive(ctx, C, 16, D, 8, es.c_i, es.c_i_len, &es.c_r, 1);
    ctx->rw_valid = 1;
    ok = 1;
out:
    wipe(A, 32); wipe(B, 32); wipe(C, 32); wipe(D, 32);
    wipe(es.y, 32); wipe(es.prk_3e2m, 32); wipe(es.th_3, 32);
    return ok ? 0 : -1;
}
