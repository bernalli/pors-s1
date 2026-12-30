/* SPDX-License-Identifier: MIT */
#ifndef PORS_S1_INTERNAL_H
#define PORS_S1_INTERNAL_H

#include "pors_s1.h"

#define PORS_S1_PORS_BATCH_COUNT 6u

/* A signer owns one cache for a single key and XMSS instance. */
typedef struct {
    const pors_s1_public_key *key;
    const uint8_t *seed;
    uint32_t instance;
    uint32_t batch; /* Initialize to UINT32_MAX. */
    uint8_t values[PORS_S1_PORS_BATCH_COUNT][PORS_S1_ROOT_LEN];
} pors_s1_secret_stream;

const uint8_t *pors_s1_pors_batch_leaf(pors_s1_secret_stream *stream, uint32_t index);

#endif
