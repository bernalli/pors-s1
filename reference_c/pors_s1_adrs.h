/* SPDX-License-Identifier: MIT */
#ifndef PORS_S1_ADRS_H
#define PORS_S1_ADRS_H

#include <stdint.h>

#define PORS_S1_P_LEN 20
#define PORS_S1_ADRS_LEN 22

enum pors_s1_domain {
    PORS_S1_H_MSG = 0x00,
    PORS_S1_PORS_LEAF = 0x01,
    PORS_S1_PORS_NODE = 0x02,
    PORS_S1_WOTS_DIGEST = 0x03,
    PORS_S1_WOTS_HASH = 0x04,
    PORS_S1_WOTS_PK = 0x05,
    PORS_S1_XMSS_NODE = 0x06,
    PORS_S1_TOP = 0x07,
    PORS_S1_CALL = 0x0c,
    PORS_S1_REKEY = 0x0d,
    PORS_S1_CALL_REKEY = 0x0e,
    PORS_S1_PRF_R = 0x10,
    PORS_S1_SK_PORS = 0x11,
    PORS_S1_SK_WOTS = 0x12,
    PORS_S1_SK_PORS_BATCH = 0x14
};

typedef struct {
    uint8_t type, lane, param_id, layer;
    uint32_t key_tag, instance, tree, node_idx;
    uint8_t height, step;
} pors_s1_adrs;

void pors_s1_encode_adrs(uint8_t out[PORS_S1_ADRS_LEN], const pors_s1_adrs *address);
void pors_s1_derive_p(uint8_t out[PORS_S1_P_LEN], const uint8_t factory[20],
                      const uint8_t birth_salt[32]);

#endif
