/* SPDX-License-Identifier: MIT */
#include "pors_s1_hash.h"

#include <string.h>

static uint64_t rotl64(uint64_t x, unsigned int n)
{
    return (x << n) | (x >> (64 - n));
}

static void keccak_f(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
    };

    for (unsigned int round = 0; round < 24; ++round) {
        uint64_t parity[5], delta[5], b[25];

        /* Theta. Lanes are indexed as x + 5*y. */
        for (unsigned int x = 0; x < 5; ++x)
            parity[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (unsigned int x = 0; x < 5; ++x)
            delta[x] = parity[(x+4)%5] ^ rotl64(parity[(x+1)%5], 1);

        /* Rho and Pi. Each input (x,y) moves to (y, 2*x+3*y mod 5). */
        b[0] = a[0] ^ delta[0];
        b[10] = rotl64(a[1] ^ delta[1], 1);
        b[20] = rotl64(a[2] ^ delta[2], 62);
        b[5] = rotl64(a[3] ^ delta[3], 28);
        b[15] = rotl64(a[4] ^ delta[4], 27);
        b[16] = rotl64(a[5] ^ delta[0], 36);
        b[1] = rotl64(a[6] ^ delta[1], 44);
        b[11] = rotl64(a[7] ^ delta[2], 6);
        b[21] = rotl64(a[8] ^ delta[3], 55);
        b[6] = rotl64(a[9] ^ delta[4], 20);
        b[7] = rotl64(a[10] ^ delta[0], 3);
        b[17] = rotl64(a[11] ^ delta[1], 10);
        b[2] = rotl64(a[12] ^ delta[2], 43);
        b[12] = rotl64(a[13] ^ delta[3], 25);
        b[22] = rotl64(a[14] ^ delta[4], 39);
        b[23] = rotl64(a[15] ^ delta[0], 41);
        b[8] = rotl64(a[16] ^ delta[1], 45);
        b[18] = rotl64(a[17] ^ delta[2], 15);
        b[3] = rotl64(a[18] ^ delta[3], 21);
        b[13] = rotl64(a[19] ^ delta[4], 8);
        b[14] = rotl64(a[20] ^ delta[0], 18);
        b[24] = rotl64(a[21] ^ delta[1], 2);
        b[9] = rotl64(a[22] ^ delta[2], 61);
        b[19] = rotl64(a[23] ^ delta[3], 56);
        b[4] = rotl64(a[24] ^ delta[4], 14);

        /* Chi, then Iota. */
        for (unsigned int y = 0; y < 25; y += 5)
            for (unsigned int x = 0; x < 5; ++x)
                a[y+x] = b[y+x] ^ (~b[y+(x+1)%5] & b[y+(x+2)%5]);
        a[0] ^= rc[round];
    }
}

static void absorb(uint64_t lanes[25], const uint8_t block[PORS_S1_KECCAK_RATE])
{
    for (size_t i = 0; i < PORS_S1_KECCAK_RATE / 8; ++i) {
        uint64_t word = 0;
        for (unsigned int j = 0; j < 8; ++j)
            word |= (uint64_t)block[8*i+j] << (8*j);
        lanes[i] ^= word;
    }
    keccak_f(lanes);
}

void pors_s1_keccak_init(pors_s1_keccak_ctx *ctx)
{
    memset(ctx->lanes, 0, sizeof(ctx->lanes));
    ctx->used = 0;
}

void pors_s1_keccak_update(pors_s1_keccak_ctx *ctx, const uint8_t *input, size_t len)
{
    while (len != 0) {
        if (ctx->used == 0 && len >= PORS_S1_KECCAK_RATE) {
            absorb(ctx->lanes, input);
            input += PORS_S1_KECCAK_RATE;
            len -= PORS_S1_KECCAK_RATE;
        } else {
            size_t take = PORS_S1_KECCAK_RATE - ctx->used;
            if (take > len)
                take = len;
            memcpy(ctx->block + ctx->used, input, take);
            ctx->used += take;
            len -= take;
            input += take;
            if (ctx->used == PORS_S1_KECCAK_RATE) {
                absorb(ctx->lanes, ctx->block);
                ctx->used = 0;
            }
        }
    }
}

static void sponge_final(pors_s1_keccak_ctx *ctx, uint8_t suffix, uint8_t *out, size_t len)
{
    memset(ctx->block + ctx->used, 0, PORS_S1_KECCAK_RATE - ctx->used);
    ctx->block[ctx->used] = suffix;
    ctx->block[PORS_S1_KECCAK_RATE - 1] |= 0x80;
    absorb(ctx->lanes, ctx->block);
    while (len != 0) {
        size_t take = len < PORS_S1_KECCAK_RATE ? len : PORS_S1_KECCAK_RATE;
        for (size_t i = 0; i < take; ++i)
            out[i] = (uint8_t)(ctx->lanes[i/8] >> (8*(i%8)));
        len -= take;
        out += take;
        if (len != 0)
            keccak_f(ctx->lanes);
    }
}

void pors_s1_keccak_final(pors_s1_keccak_ctx *ctx, uint8_t out[32])
{
    sponge_final(ctx, 0x01, out, 32);
}

void pors_s1_shake256_final(pors_s1_keccak_ctx *ctx, uint8_t *out, size_t len)
{
    sponge_final(ctx, 0x1f, out, len);
}

void pors_s1_keccak256(const uint8_t *input, size_t len, uint8_t out[32])
{
    pors_s1_keccak_ctx ctx;
    pors_s1_keccak_init(&ctx);
    pors_s1_keccak_update(&ctx, input, len);
    pors_s1_keccak_final(&ctx, out);
}

static uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32 - n));
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };
    uint32_t w[64];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (size_t i = 0; i < 16; ++i) {
        const uint8_t *p = block + 4*i;
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t x = w[i-15], y = w[i-2];
        uint32_t s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
        uint32_t s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }

    for (size_t i = 0; i < 64; ++i) {
        uint32_t sum1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + sum1 + choose + k[i] + w[i];
        uint32_t sum0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = sum0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void pors_s1_sha256(const uint8_t *input, size_t len, uint8_t out[32])
{
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    uint8_t tail[128] = {0};
    uint64_t bits = (uint64_t)len << 3;
    size_t padded;

    while (len >= 64) {
        sha256_compress(state, input);
        len -= 64;
        input += 64;
    }
    if (len != 0)
        memcpy(tail, input, len);
    tail[len] = 0x80;
    padded = len < 56 ? 64 : 128;
    for (size_t i = 0; i < 8; ++i)
        tail[padded-1-i] = (uint8_t)(bits >> (8*i));
    sha256_compress(state, tail);
    if (padded == 128)
        sha256_compress(state, tail + 64);
    for (size_t i = 0; i < 32; ++i)
        out[i] = (uint8_t)(state[i/4] >> (24 - 8*(i%4)));
}
