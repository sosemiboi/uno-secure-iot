/* RFC 9529 Section 3 credentials + RFC 8613 C.1 server context (tests only). */
#ifndef KEYS_H
#define KEYS_H
#include <stdint.h>
#include "pgm.h"
#define EDHOC_KID_R 0x32
#define EDHOC_KID_I 0x2b
#define EDHOC_CRED_R_LEN 95
#define EDHOC_CRED_I_LEN 107
#define OSC_PSK_SALT_LEN 8
#define OSC_PSK_SID_LEN 1
#define OSC_PSK_RID_LEN 0
extern const uint8_t EDHOC_SK_R[32], EDHOC_GI_X[32], EDHOC_GI_Y[32];
extern const uint8_t EDHOC_CRED_R[EDHOC_CRED_R_LEN], EDHOC_CRED_I[EDHOC_CRED_I_LEN];
extern const uint8_t OSC_PSK_SECRET[16], OSC_PSK_SALT[8], OSC_PSK_SID[1], OSC_PSK_RID[1];
#endif
