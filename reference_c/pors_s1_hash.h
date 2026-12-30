/* SPDX-License-Identifier: MIT */
#ifndef PORS_S1_HASH_H
#define PORS_S1_HASH_H

#include <stddef.h>
#include <stdint.h>

#define PORS_S1_KECCAK_RATE 136

typedef struct {
    uint64_t lanes[25];
    uint8_t block[PORS_S1_KECCAK_RATE];
    size_t used;
} pors_s1_keccak_ctx;

/* Input may be NULL when len is zero. Final consumes the context. */
void pors_s1_keccak_init(pors_s1_keccak_ctx *ctx);
void pors_s1_keccak_update(pors_s1_keccak_ctx *ctx, const uint8_t *input, size_t len);
void pors_s1_keccak_final(pors_s1_keccak_ctx *ctx, uint8_t out[32]);
void pors_s1_shake256_final(pors_s1_keccak_ctx *ctx, uint8_t *out, size_t len);
void pors_s1_keccak256(const uint8_t *input, size_t len, uint8_t out[32]);
void pors_s1_sha256(const uint8_t *input, size_t len, uint8_t out[32]);

#endif
