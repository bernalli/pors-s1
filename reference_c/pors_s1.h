/* SPDX-License-Identifier: MIT */
#ifndef PORS_S1_H
#define PORS_S1_H

#include <stddef.h>
#include "pors_s1_adrs.h"

#define PORS_S1_ROOT_LEN 20
#define PORS_S1_SEED_LEN 32
#define PORS_S1_HEADER_LEN 23
#define PORS_S1_MAX_K 12
#define PORS_S1_MAX_SIGNATURE_LEN 3723

typedef enum {
    PORS_S1_OK = 0,
    PORS_S1_INVALID_ARGUMENT,
    PORS_S1_INVALID_PARAM,
    PORS_S1_INVALID_SLOT,
    PORS_S1_INVALID_PADDING,
    PORS_S1_INVALID_CONFIG,
    PORS_S1_INVALID_NONCE,
    PORS_S1_INVALID_LENGTH,
    PORS_S1_NONZERO_TAIL,
    PORS_S1_INVALID_INDICES,
    PORS_S1_TOO_MANY_AUTH,
    PORS_S1_WRONG_WOTS_SUM,
    PORS_S1_WRONG_ROOT,
    PORS_S1_INVALID_CACHE,
    PORS_S1_NO_MEMORY,
    PORS_S1_GRIND_EXHAUSTED,
    PORS_S1_TOO_MANY_TOP_DIGITS
} pors_s1_status;

typedef struct {
    unsigned int id, n, h, H, k, z, L, m_max, S, top_cap, short_chains;
} pors_s1_params;

typedef struct {
    uint8_t p[PORS_S1_P_LEN];
    uint8_t root[PORS_S1_ROOT_LEN]; /* Stored form, zero-padded on the right. */
    uint32_t generation;
    unsigned int param_id, slot;
} pors_s1_public_key;

typedef struct {
    uint8_t root[PORS_S1_ROOT_LEN];
    uint32_t key_tag;
} pors_s1_config_slot;

typedef struct {
    uint64_t chain_id, valid_until;
    uint32_t nonce;
    uint8_t to[20], value[16]; /* Value is already big-endian. */
    const uint8_t *data;
    size_t data_len;
} pors_s1_call;

typedef struct {
    uint32_t new_epoch;
    pors_s1_config_slot config[4];
} pors_s1_rekey;

typedef struct {
    enum pors_s1_domain domain;
    uint8_t account[20];
    union {
        pors_s1_call call;
        pors_s1_rekey rekey;
        struct {
            pors_s1_call call;
            pors_s1_rekey rekey;
            int is_carry; /* For CARRY, call.chain_id is the home chain ID. */
        } call_rekey;
    } action;
} pors_s1_message;

typedef struct {
    uint32_t leaf;
    uint32_t indices[PORS_S1_MAX_K];
    unsigned int m_auth;
} pors_s1_selection;

typedef struct pors_s1_keypair pors_s1_keypair;
typedef struct pors_s1_cache pors_s1_cache;

const pors_s1_params *pors_s1_get_params(unsigned int param_id);

/* Check the ranges, sum and cap of p->L packed WOTS digits. */
pors_s1_status pors_s1_check_digits(const pors_s1_params *p, const uint8_t *digits);

/* Leaves must be strictly ascending, with 1 <= H <= 32. */
pors_s1_status pors_s1_auth_count(const uint32_t *indices, size_t k, unsigned int H,
                                  unsigned int *m_auth);

/* Extract from the low bits of a big-endian digest, then sort and count. */
pors_s1_status pors_s1_select(const uint8_t digest[32], unsigned int H, unsigned int k,
                              unsigned int z, unsigned int h, unsigned int m_max,
                              pors_s1_selection *selection);

/* Key generation copies the caller's secret seed and returns an owned keypair.
 * On failure, a supplied out is set to NULL. An all-zero root is WRONG_ROOT.
 */
pors_s1_status pors_s1_keygen(pors_s1_keypair **out, unsigned int param_id,
                              unsigned int slot, uint32_t generation,
                              const uint8_t p[PORS_S1_P_LEN],
                              const uint8_t seed[PORS_S1_SEED_LEN]);
void pors_s1_keypair_free(pors_s1_keypair *key);
const pors_s1_public_key *pors_s1_get_public_key(const pors_s1_keypair *key);

pors_s1_status pors_s1_sign(const pors_s1_keypair *key, const pors_s1_message *message,
                            uint8_t *signature, size_t capacity, size_t *written);
pors_s1_status pors_s1_verify(const pors_s1_public_key *key, const pors_s1_message *message,
                              const uint8_t *signature, size_t signature_len);

/* The cache consists of 2^t consecutive n-byte nodes in subtree-index order.
 * Supported cache depths are 4 through 8. Import authenticates and copies the
 * nodes. The resulting immutable object is bound to the supplied public key.
 */
pors_s1_status pors_s1_export_cache(const pors_s1_keypair *key, unsigned int t,
                                    uint8_t *nodes, size_t nodes_len);
pors_s1_status pors_s1_import_cache(pors_s1_cache **out, const pors_s1_public_key *key,
                                    unsigned int t, const uint8_t *nodes, size_t nodes_len);
void pors_s1_cache_free(pors_s1_cache *cache);
pors_s1_status pors_s1_verify_cached(const pors_s1_cache *cache, const pors_s1_message *message,
                                     const uint8_t *signature, size_t signature_len);

/* Authenticate the complete signature and return its stripped prefix length.
 * The caller may use the prefix directly or copy it to a smaller buffer.
 */
pors_s1_status pors_s1_strip_signature(const pors_s1_public_key *key,
                                       const pors_s1_message *message, unsigned int t,
                                       const uint8_t *signature, size_t signature_len,
                                       size_t *stripped_len);

#endif
