/* SPDX-License-Identifier: MIT */
#include "pors_s1_internal.h"
#include "pors_s1_hash.h"

#include <stdlib.h>
#include <string.h>

#define PREFIX_LEN (PORS_S1_P_LEN + PORS_S1_ADRS_LEN)
#define MAX_N PORS_S1_ROOT_LEN
#define WOTS_LEN 27
#define WOTS_RADIX 64
#define WOTS_LAST (WOTS_RADIX - 1)
#define V2_SHORT_CHAINS 2
#define R_LEN 16
#define MAX_CACHE_T 8
#define MAX_MESSAGE_FIELDS 184

#if WOTS_LEN != 27 || WOTS_RADIX != 64
#error "The V2 WOTS digest mask requires 27 base-64 digits"
#endif

struct pors_s1_keypair {
    pors_s1_public_key public_key;
    uint8_t seed[PORS_S1_SEED_LEN];
    uint8_t xmss[]; /* Heap numbering with the root at index 1. */
};

struct pors_s1_cache {
    pors_s1_public_key public_key;
    unsigned int t;
    uint8_t nodes[];
};

static const pors_s1_params profiles[] = {
    /* id, n, h, H, k, z, L, m_max, S, top_cap, short_chains */
    {1, 20, 15, 16, 12, 14, 27, 131, 1210, 27, 0},
    {2, 20, 14, 16, 10, 14, 27, 107, 1210, 27, 0},
    {3, 16, 14, 16, 10, 14, 22, 107, 1000, 22, 0},
    {8, 20, 15, 18, 11,  2, WOTS_LEN, 121, 1215, 3, V2_SHORT_CHAINS}
};

const pors_s1_params *pors_s1_get_params(unsigned int param_id)
{
    for (size_t i = 0; i < sizeof(profiles)/sizeof(profiles[0]); ++i)
        if (profiles[i].id == param_id)
            return &profiles[i];
    return NULL;
}

static void put_be(uint8_t *out, uint64_t value, size_t width)
{
    while (width != 0) {
        out[--width] = (uint8_t)value;
        value >>= 8;
    }
}

void pors_s1_encode_adrs(uint8_t out[PORS_S1_ADRS_LEN], const pors_s1_adrs *address)
{
    out[0] = address->type;
    out[1] = address->lane;
    out[2] = address->param_id;
    out[3] = address->layer;
    put_be(out + 4, address->key_tag, 4);
    put_be(out + 8, address->instance, 4);
    put_be(out + 12, address->tree, 4);
    put_be(out + 16, address->node_idx, 4);
    out[20] = address->height;
    out[21] = address->step;
}

void pors_s1_derive_p(uint8_t out[PORS_S1_P_LEN], const uint8_t factory[20],
                      const uint8_t birth_salt[32])
{
    static const uint8_t label[12] = {
        0x43, 0x41, 0x4c, 0x53, 0x48, 0x52, 0x49, 0x4e, 0x43, 0x53, 0x3a, 0x50
    }; /* ASCII CALSHRINCS:P */
    uint8_t input[64], digest[32];

    memcpy(input, label, sizeof(label));
    memcpy(input + 12, factory, 20);
    memcpy(input + 32, birth_salt, 32);
    pors_s1_keccak256(input, sizeof(input), digest);
    memcpy(out, digest, PORS_S1_P_LEN);
}

static void wipe(void *ptr, size_t len)
{
    volatile uint8_t *bytes = ptr;
    while (len != 0) {
        *bytes++ = 0;
        --len;
    }
}

static pors_s1_status key_parameters(const pors_s1_public_key *key,
                                      const pors_s1_params **params)
{
    static const uint8_t zero[MAX_N] = {0};

    if (key == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    *params = pors_s1_get_params(key->param_id);
    if (*params == NULL)
        return PORS_S1_INVALID_PARAM;
    if (key->slot >= 4)
        return PORS_S1_INVALID_SLOT;
    if (key->generation > (UINT32_MAX >> 2))
        return PORS_S1_INVALID_ARGUMENT;
    if (memcmp(key->root + (*params)->n, zero, MAX_N - (*params)->n) != 0)
        return PORS_S1_INVALID_PADDING;
    return PORS_S1_OK;
}

static void prefix(uint8_t out[PREFIX_LEN], const pors_s1_public_key *key,
                   uint8_t type, uint32_t instance, uint32_t node, uint8_t height)
{
    pors_s1_adrs address = {0};
    address.type = type;
    address.param_id = (uint8_t)key->param_id;
    address.key_tag = (key->generation << 2) | key->slot;
    address.instance = instance;
    address.node_idx = node;
    address.height = height;
    memcpy(out, key->p, PORS_S1_P_LEN);
    pors_s1_encode_adrs(out + PORS_S1_P_LEN, &address);
}

static void secret(const pors_s1_public_key *key, unsigned int n,
                   const uint8_t seed[32], uint8_t type, uint32_t instance,
                   uint32_t index, uint8_t *out)
{
    pors_s1_keccak_ctx hash;
    uint8_t input[32 + PREFIX_LEN], digest[32];
    memcpy(input, seed, 32);
    prefix(input + 32, key, type, instance, index, 0);
    pors_s1_keccak_init(&hash);
    pors_s1_keccak_update(&hash, input, sizeof(input));
    pors_s1_keccak_final(&hash, digest);
    memcpy(out, digest, n);
    wipe(input, sizeof(input));
    wipe(digest, sizeof(digest));
    wipe(&hash, sizeof(hash));
}

const uint8_t *pors_s1_pors_batch_leaf(pors_s1_secret_stream *stream, uint32_t index)
{
    uint32_t batch = index / PORS_S1_PORS_BATCH_COUNT;

    if (batch != stream->batch) {
        pors_s1_keccak_ctx hash;
        uint8_t input[PORS_S1_SEED_LEN + PREFIX_LEN];
        memcpy(input, stream->seed, PORS_S1_SEED_LEN);
        prefix(input + PORS_S1_SEED_LEN, stream->key, PORS_S1_SK_PORS_BATCH,
               stream->instance, batch, 0);
        pors_s1_keccak_init(&hash);
        pors_s1_keccak_update(&hash, input, sizeof(input));
        pors_s1_shake256_final(&hash, (uint8_t *)&stream->values, sizeof(stream->values));
        stream->batch = batch;
        wipe(input, sizeof(input));
        wipe(&hash, sizeof(hash));
    }
    return stream->values[index % PORS_S1_PORS_BATCH_COUNT];
}

static void pors_secret(pors_s1_secret_stream *stream, unsigned int n, uint32_t index,
                        uint8_t *out)
{
    if (stream->key->param_id == 8) {
        memcpy(out, pors_s1_pors_batch_leaf(stream, index), n);
    } else {
        secret(stream->key, n, stream->seed, PORS_S1_SK_PORS, stream->instance, index, out);
    }
}

static void parent_hash(const pors_s1_public_key *key, unsigned int n,
                        uint8_t domain, uint32_t instance, unsigned int height,
                        uint32_t index, const uint8_t *left, const uint8_t *right,
                        uint8_t *out)
{
    uint8_t input[PREFIX_LEN + 2*MAX_N], digest[32];
    prefix(input, key, domain, instance, index, (uint8_t)height);
    memcpy(input + PREFIX_LEN, left, n);
    memcpy(input + PREFIX_LEN + n, right, n);
    pors_s1_keccak256(input, PREFIX_LEN + 2*n, digest);
    memcpy(out, digest, n);
}

static uint32_t bits_at(const uint8_t digest[32], unsigned int offset, unsigned int count)
{
    uint64_t window = 0;
    unsigned int skip = offset % 8;
    unsigned int bytes = (skip + count + 7) / 8;

    if (count == 0)
        return 0;
    for (unsigned int i = 0; i < bytes; ++i)
        window |= (uint64_t)digest[31 - offset/8 - i] << (8*i);
    return (uint32_t)((window >> skip) & ((UINT64_C(1) << count) - 1));
}

static unsigned int bit_length(uint32_t value)
{
    unsigned int len = 0;
    if (value >= (UINT32_C(1) << 16)) {
        value >>= 16;
        len += 16;
    }
    if (value >= (1u << 8)) {
        value >>= 8;
        len += 8;
    }
    if (value >= (1u << 4)) {
        value >>= 4;
        len += 4;
    }
    if (value >= (1u << 2)) {
        value >>= 2;
        len += 2;
    }
    return len + (value >> 1) + 1;
}

pors_s1_status pors_s1_auth_count(const uint32_t *indices, size_t k, unsigned int H,
                                  unsigned int *m_auth)
{
    unsigned int count = H + 2;

    if (indices == NULL || m_auth == NULL || k == 0 || k > PORS_S1_MAX_K ||
        H == 0 || H > 32)
        return PORS_S1_INVALID_ARGUMENT;
    if (H < 32 && (indices[k-1] >> H) != 0)
        return PORS_S1_INVALID_INDICES;

    /* Adjacent leaves first share a parent at bit_length(a XOR b). */
    for (size_t i = 1; i < k; ++i) {
        if (indices[i-1] >= indices[i])
            return PORS_S1_INVALID_INDICES;
        count += bit_length(indices[i-1] ^ indices[i]);
    }
    *m_auth = count - 2*(unsigned int)k;
    return PORS_S1_OK;
}

pors_s1_status pors_s1_select(const uint8_t digest[32], unsigned int H, unsigned int k,
                              unsigned int z, unsigned int h, unsigned int m_max,
                              pors_s1_selection *selection)
{
    pors_s1_selection picked = {0};
    pors_s1_status status;

    if (digest == NULL || selection == NULL || k == 0 || k > PORS_S1_MAX_K ||
        H == 0 || H > 32 || z > 32 || h == 0 || h > 32 || z + k*H + h > 256)
        return PORS_S1_INVALID_ARGUMENT;
    if (bits_at(digest, 0, z) != 0)
        return PORS_S1_NONZERO_TAIL;
    for (unsigned int i = 0; i < k; ++i) {
        uint32_t index = bits_at(digest, z + i*H, H);
        unsigned int j = i;
        while (j != 0 && picked.indices[j-1] > index) {
            picked.indices[j] = picked.indices[j-1];
            --j;
        }
        picked.indices[j] = index;
    }
    status = pors_s1_auth_count(picked.indices, k, H, &picked.m_auth);
    if (status != PORS_S1_OK)
        return status;
    if (picked.m_auth > m_max)
        return PORS_S1_TOO_MANY_AUTH;
    picked.leaf = bits_at(digest, z + k*H, h);
    *selection = picked;
    return PORS_S1_OK;
}

static const pors_s1_call *message_call(const pors_s1_message *message)
{
    if (message->domain == PORS_S1_CALL)
        return &message->action.call;
    if (message->domain == PORS_S1_CALL_REKEY)
        return &message->action.call_rekey.call;
    return NULL;
}

static pors_s1_status message_fields(const pors_s1_message *message, unsigned int n,
                                      uint8_t fields[MAX_MESSAGE_FIELDS], size_t *len)
{
    static const uint8_t zero[MAX_N] = {0};
    const pors_s1_call *call;
    int combined;
    size_t offset = 28;

    if (message == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    call = message_call(message);
    combined = message->domain == PORS_S1_CALL_REKEY;
    memcpy(fields + 8, message->account, 20);
    if (call != NULL) {
        if (call->data_len != 0 && call->data == NULL)
            return PORS_S1_INVALID_ARGUMENT;
        if (call->data_len > UINT16_MAX)
            return PORS_S1_INVALID_LENGTH;
        if (combined && call->chain_id == 0)
            return PORS_S1_INVALID_ARGUMENT;
        if (call->nonce == UINT32_MAX && !(combined && message->action.call_rekey.is_carry))
            return PORS_S1_INVALID_NONCE;
    }
    if (message->domain == PORS_S1_REKEY || combined) {
        const pors_s1_rekey *rekey = combined ? &message->action.call_rekey.rekey
                                              : &message->action.rekey;
        memset(fields, 0, 8);
        put_be(fields + 28, rekey->new_epoch, 4);
        for (size_t i = 0; i < 4; ++i) {
            const pors_s1_config_slot *slot = &rekey->config[i];
            uint8_t *out = fields + 32 + 24*i;
            if (memcmp(slot->root + n, zero, MAX_N - n) != 0)
                return PORS_S1_INVALID_PADDING;
            if (memcmp(slot->root, zero, MAX_N) == 0 ||
                slot->key_tag == 0 || (slot->key_tag & 3u) != (uint32_t)i)
                return PORS_S1_INVALID_CONFIG;
            for (size_t j = 0; j < i; ++j) {
                const pors_s1_config_slot *prev = &rekey->config[j];
                if (prev->key_tag == slot->key_tag ||
                    memcmp(prev->root, slot->root, MAX_N) == 0)
                    return PORS_S1_INVALID_CONFIG;
            }
            memcpy(out, slot->root, MAX_N);
            put_be(out + MAX_N, slot->key_tag, 4);
        }
        offset = 128;
    } else if (call != NULL) {
        put_be(fields, call->chain_id, 8);
    } else {
        return PORS_S1_INVALID_ARGUMENT;
    }
    if (combined) {
        put_be(fields + offset, call->chain_id, 8);
        offset += 8;
    }
    if (call != NULL) {
        put_be(fields + offset, call->nonce, 4);
        put_be(fields + offset + 4, call->valid_until, 8);
        memcpy(fields + offset + 12, call->to, 20);
        memcpy(fields + offset + 32, call->value, 16);
        offset += 48;
    }
    *len = offset;
    return PORS_S1_OK;
}

static void finish_message_hash(pors_s1_keccak_ctx *hash, const pors_s1_message *message,
                                const uint8_t *fields, size_t len, uint8_t out[32])
{
    const pors_s1_call *call = message_call(message);
    pors_s1_keccak_update(hash, fields, len);
    if (call != NULL)
        pors_s1_keccak_update(hash, call->data, call->data_len);
    pors_s1_keccak_final(hash, out);
}

static void hash_message(const pors_s1_public_key *key, unsigned int n,
                         const pors_s1_message *message, const uint8_t *fields,
                         size_t len, const uint8_t r[R_LEN], uint8_t out[32])
{
    pors_s1_keccak_ctx hash;
    uint8_t input[PREFIX_LEN + MAX_N + R_LEN];

    prefix(input, key, (uint8_t)message->domain, 0, 0, 0);
    memcpy(input + PREFIX_LEN, key->root, n);
    memcpy(input + PREFIX_LEN + n, r, R_LEN);
    pors_s1_keccak_init(&hash);
    pors_s1_keccak_update(&hash, input, PREFIX_LEN + n + R_LEN);
    finish_message_hash(&hash, message, fields, len, out);
}

static void randomizer(const pors_s1_keypair *key, unsigned int n,
                       const pors_s1_message *message, const uint8_t *fields,
                       size_t len, uint8_t out[R_LEN])
{
    pors_s1_keccak_ctx hash;
    uint8_t input[PORS_S1_SEED_LEN + PREFIX_LEN + 1 + MAX_N], digest[32];

    memcpy(input, key->seed, PORS_S1_SEED_LEN);
    prefix(input + PORS_S1_SEED_LEN, &key->public_key, PORS_S1_PRF_R, 0, 0, 0);
    input[PORS_S1_SEED_LEN + PREFIX_LEN] = (uint8_t)message->domain;
    memcpy(input + PORS_S1_SEED_LEN + PREFIX_LEN + 1, key->public_key.root, n);
    pors_s1_keccak_init(&hash);
    pors_s1_keccak_update(&hash, input, PORS_S1_SEED_LEN + PREFIX_LEN + 1 + n);
    finish_message_hash(&hash, message, fields, len, digest);
    memcpy(out, digest, R_LEN);
    wipe(input, sizeof(input));
    wipe(digest, sizeof(digest));
    wipe(&hash, sizeof(hash));
}

static void chain(const pors_s1_public_key *key, unsigned int n, uint32_t instance,
                  unsigned int index, unsigned int start, unsigned int end,
                  uint8_t *value)
{
    pors_s1_keccak_ctx hash;
    uint8_t input[PREFIX_LEN + MAX_N], digest[32];

    prefix(input, key, PORS_S1_WOTS_HASH, instance, index, 0);
    for (unsigned int step = start; step < end; ++step) {
        input[PREFIX_LEN - 1] = (uint8_t)step;
        memcpy(input + PREFIX_LEN, value, n);
        pors_s1_keccak_init(&hash);
        pors_s1_keccak_update(&hash, input, PREFIX_LEN + n);
        pors_s1_keccak_final(&hash, digest);
        memcpy(value, digest, n);
    }
    /* When signing, these hold a preimage of the published chain value. */
    wipe(input, sizeof(input));
    wipe(digest, sizeof(digest));
    wipe(&hash, sizeof(hash));
}

static unsigned int chain_start(const pors_s1_params *p, unsigned int index)
{
    return index >= p->L - p->short_chains ? WOTS_RADIX / 2 : 0;
}

static void wots_public(const pors_s1_public_key *key, const pors_s1_params *p,
                        uint32_t instance, const uint8_t *seed, const uint8_t *signature,
                        const uint8_t *digits, uint8_t *out)
{
    uint8_t input[PREFIX_LEN + WOTS_LEN*MAX_N], digest[32];
    prefix(input, key, PORS_S1_WOTS_PK, instance, 0, 0);
    for (unsigned int i = 0; i < p->L; ++i) {
        uint8_t *value = input + PREFIX_LEN + i*p->n;
        unsigned int start;
        if (seed != NULL) {
            secret(key, p->n, seed, PORS_S1_SK_WOTS, instance, i, value);
            start = chain_start(p, i);
        } else {
            memcpy(value, signature + i*p->n, p->n);
            start = digits[i];
        }
        chain(key, p->n, instance, i, start, WOTS_LAST, value);
    }
    pors_s1_keccak256(input, PREFIX_LEN + p->L*p->n, digest);
    memcpy(out, digest, p->n);
}

pors_s1_status pors_s1_check_digits(const pors_s1_params *p, const uint8_t *digits)
{
    unsigned int sum = 0, top = 0;

    if (p == NULL || digits == NULL || p->L == 0 || p->L > WOTS_LEN ||
        (p->short_chains != 0 && (p->short_chains != V2_SHORT_CHAINS || p->L != WOTS_LEN)))
        return PORS_S1_INVALID_ARGUMENT;
    for (unsigned int i = 0; i < p->L; ++i) {
        if (digits[i] < chain_start(p, i) || digits[i] > WOTS_LAST)
            return PORS_S1_INVALID_ARGUMENT;
        sum += digits[i];
        top += digits[i] == WOTS_LAST;
    }
    if (sum != p->S)
        return PORS_S1_WRONG_WOTS_SUM;
    return top > p->top_cap ? PORS_S1_TOO_MANY_TOP_DIGITS : PORS_S1_OK;
}

static pors_s1_status wots_digits(const uint8_t *input, size_t len, const pors_s1_params *p,
                                   uint8_t digits[WOTS_LEN])
{
    uint8_t digest[32];
    pors_s1_keccak256(input, len, digest);
    if (p->short_chains == V2_SHORT_CHAINS) {
        digest[18] |= 0x02;
        digest[19] |= 0x08;
    }
    for (unsigned int i = 0; i < p->L; ++i) {
        unsigned int bit = i*6;
        unsigned int word = ((unsigned int)digest[bit/8] << 8) | digest[bit/8+1];
        digits[i] = (uint8_t)((word >> (10 - bit%8)) & 63);
    }
    return pors_s1_check_digits(p, digits);
}

static void leaf_hash(const pors_s1_public_key *key, unsigned int n, uint32_t instance,
                      uint32_t index, const uint8_t *value, uint8_t *out)
{
    pors_s1_keccak_ctx hash;
    uint8_t input[PREFIX_LEN + MAX_N], digest[32];
    prefix(input, key, PORS_S1_PORS_LEAF, instance, index, 0);
    memcpy(input + PREFIX_LEN, value, n);
    pors_s1_keccak_init(&hash);
    pors_s1_keccak_update(&hash, input, PREFIX_LEN + n);
    pors_s1_keccak_final(&hash, digest);
    memcpy(out, digest, n);
    /* When signing, the input may be an unrevealed leaf secret. */
    wipe(input, sizeof(input));
    wipe(&hash, sizeof(hash));
}

static void pors_subtree(pors_s1_secret_stream *stream, unsigned int n,
                         unsigned int height, uint32_t index, uint8_t *out)
{
    if (height == 0) {
        uint8_t value[MAX_N];
        pors_secret(stream, n, index, value);
        leaf_hash(stream->key, n, stream->instance, index, value, out);
        wipe(value, sizeof(value));
    } else {
        uint8_t left[MAX_N], right[MAX_N];
        pors_subtree(stream, n, height-1, 2*index, left);
        pors_subtree(stream, n, height-1, 2*index+1, right);
        parent_hash(stream->key, n, PORS_S1_PORS_NODE, stream->instance, height, index,
                    left, right, out);
    }
}

/* Visit missing siblings in level/index order. A signer computes these
 * disjoint subtrees on demand. A verifier consumes the supplied proof.
 */
static pors_s1_status octopus(const pors_s1_public_key *key, const pors_s1_params *p,
                               const pors_s1_selection *selection,
                               const uint8_t *leaves, const uint8_t *proof,
                               pors_s1_secret_stream *stream, uint8_t *generated, uint8_t *root)
{
    struct {
        uint32_t index;
        uint8_t hash[MAX_N];
    } queue[PORS_S1_MAX_K];
    unsigned int count = p->k, used = 0, n = p->n;
    uint32_t instance = selection->leaf;

    for (unsigned int i = 0; i < count; ++i) {
        queue[i].index = selection->indices[i];
        leaf_hash(key, n, instance, queue[i].index, leaves + i*n, queue[i].hash);
    }
    for (unsigned int level = 0; level < p->H; ++level) {
        unsigned int next = 0;
        for (unsigned int i = 0; i < count; ++i) {
            uint32_t index = queue[i].index;
            const uint8_t *left = queue[i].hash, *right;
            if ((index & 1) == 0 && i+1 < count && queue[i+1].index == (index ^ 1)) {
                right = queue[++i].hash;
            } else {
                const uint8_t *sibling;
                if (used == selection->m_auth)
                    return PORS_S1_INVALID_LENGTH;
                if (stream != NULL) {
                    uint8_t *node = generated + used*n;
                    pors_subtree(stream, n, level, index ^ 1, node);
                    sibling = node;
                } else {
                    sibling = proof + used*n;
                }
                ++used;
                right = sibling;
                if ((index & 1) != 0) {
                    right = left;
                    left = sibling;
                }
            }
            queue[next].index = index >> 1;
            parent_hash(key, n, PORS_S1_PORS_NODE, instance, level+1, index >> 1,
                        left, right, queue[next].hash);
            ++next;
        }
        count = next;
    }
    if (used != selection->m_auth || count != 1 || queue[0].index != 0)
        return PORS_S1_INVALID_LENGTH;
    memcpy(root, queue[0].hash, n);
    return PORS_S1_OK;
}

pors_s1_status pors_s1_keygen(pors_s1_keypair **out, unsigned int param_id,
                              unsigned int slot, uint32_t generation,
                              const uint8_t p[PORS_S1_P_LEN],
                              const uint8_t seed[PORS_S1_SEED_LEN])
{
    pors_s1_keypair *key;
    pors_s1_public_key public_key = {{0}, {0}, generation, param_id, slot};
    const pors_s1_params *params;
    size_t count;
    unsigned int n;
    pors_s1_status status;

    if (out == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    *out = NULL;
    if (p == NULL || seed == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    status = key_parameters(&public_key, &params);
    if (status != PORS_S1_OK)
        return status;
    n = params->n;
    count = (size_t)1 << params->h;
    if (count > (SIZE_MAX - sizeof(*key)) / n / 2)
        return PORS_S1_NO_MEMORY;
    key = malloc(sizeof(*key) + 2*count*n);
    if (key == NULL)
        return PORS_S1_NO_MEMORY;
    memcpy(public_key.p, p, PORS_S1_P_LEN);
    key->public_key = public_key;
    memcpy(key->seed, seed, PORS_S1_SEED_LEN);
    for (size_t i = 0; i < count; ++i)
        wots_public(&key->public_key, params, (uint32_t)i, key->seed, NULL, NULL,
                    key->xmss + (count+i)*n);
    for (unsigned int height = 1; height <= params->h; ++height) {
        count /= 2;
        for (size_t i = 0; i < count; ++i) {
            uint8_t *node = key->xmss + (count+i)*n;
            const uint8_t *left = key->xmss + 2*(count+i)*n;
            parent_hash(&key->public_key, n, PORS_S1_XMSS_NODE, 0, height, (uint32_t)i,
                        left, left + n, node);
        }
    }
    if (memcmp(key->xmss + n, public_key.root, n) == 0) {
        pors_s1_keypair_free(key);
        return PORS_S1_WRONG_ROOT;
    }
    memcpy(key->public_key.root, key->xmss + n, n);
    *out = key;
    return PORS_S1_OK;
}

void pors_s1_keypair_free(pors_s1_keypair *key)
{
    if (key != NULL)
        wipe(key->seed, sizeof(key->seed));
    free(key);
}

const pors_s1_public_key *pors_s1_get_public_key(const pors_s1_keypair *key)
{
    return key == NULL ? NULL : &key->public_key;
}

static size_t signature_size(const pors_s1_params *p, unsigned int m, unsigned int t)
{
    return PORS_S1_HEADER_LEN + p->n*(p->k + m + p->L + p->h - t);
}

pors_s1_status pors_s1_sign(const pors_s1_keypair *key, const pors_s1_message *message,
                            uint8_t *signature, size_t capacity, size_t *written)
{
    uint8_t result[PORS_S1_MAX_SIGNATURE_LEN], fields[MAX_MESSAGE_FIELDS];
    uint8_t h_msg[PREFIX_LEN + 32 + 4] = {0}, digest[32], root[MAX_N];
    uint8_t wots_input[PREFIX_LEN + MAX_N + 3], digits[WOTS_LEN];
    uint8_t *leaves = result + PORS_S1_HEADER_LEN, *proof, *values;
    size_t field_len, len, xmss_index;
    const pors_s1_public_key *pk;
    const pors_s1_params *p;
    pors_s1_selection selection;
    pors_s1_status status;

    if (written == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    *written = 0;
    if (key == NULL || signature == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    pk = &key->public_key;
    p = pors_s1_get_params(pk->param_id);
    status = message_fields(message, p->n, fields, &field_len);
    if (status != PORS_S1_OK)
        return status;

    randomizer(key, p->n, message, fields, field_len, result);
    /* H_msg uses an all-zero address. The key context is bound in mu. */
    memcpy(h_msg, pk->p, PORS_S1_P_LEN);
    hash_message(pk, p->n, message, fields, field_len, result, h_msg + PREFIX_LEN);
    for (uint32_t ctr = 0;; ++ctr) {
        put_be(h_msg + PREFIX_LEN + 32, ctr, 4);
        pors_s1_keccak256(h_msg, sizeof(h_msg), digest);
        if (pors_s1_select(digest, p->H, p->k, p->z, p->h, p->m_max, &selection) == PORS_S1_OK)
            break;
        if (ctr == UINT32_MAX) {
            wipe(result, sizeof(result));
            return PORS_S1_GRIND_EXHAUSTED;
        }
    }
    len = signature_size(p, selection.m_auth, 0);
    if (capacity < len) {
        wipe(result, sizeof(result));
        return PORS_S1_INVALID_LENGTH;
    }
    memcpy(result + R_LEN, h_msg + PREFIX_LEN + 32, 4);

    proof = leaves + p->k*p->n;
    values = proof + selection.m_auth*p->n;
    pors_s1_secret_stream stream = {pk, key->seed, selection.leaf, UINT32_MAX, {{0}}};
    for (unsigned int i = 0; i < p->k; ++i)
        pors_secret(&stream, p->n, selection.indices[i], leaves + i*p->n);
    status = octopus(pk, p, &selection, leaves, NULL, &stream, proof, root);
    wipe(stream.values, sizeof(stream.values));
    if (status != PORS_S1_OK) {
        wipe(result, sizeof(result));
        return status;
    }

    prefix(wots_input, pk, PORS_S1_WOTS_DIGEST, selection.leaf, 0, 0);
    memcpy(wots_input + PREFIX_LEN, root, p->n);
    for (uint32_t ctr = 0;; ++ctr) {
        put_be(wots_input + PREFIX_LEN + p->n, ctr, 3);
        if (wots_digits(wots_input, PREFIX_LEN + p->n + 3, p, digits) == PORS_S1_OK)
            break;
        if (ctr == UINT32_C(0xffffff)) {
            wipe(result, sizeof(result));
            return PORS_S1_GRIND_EXHAUSTED;
        }
    }
    memcpy(result + R_LEN + 4, wots_input + PREFIX_LEN + p->n, 3);
    for (unsigned int i = 0; i < p->L; ++i) {
        uint8_t *value = values + i*p->n;
        secret(pk, p->n, key->seed, PORS_S1_SK_WOTS, selection.leaf, i, value);
        chain(pk, p->n, selection.leaf, i, chain_start(p, i), digits[i], value);
    }

    xmss_index = ((size_t)1 << p->h) + selection.leaf;
    for (unsigned int level = 0; level < p->h; ++level) {
        memcpy(values + (p->L+level)*p->n, key->xmss + (xmss_index ^ 1)*p->n, p->n);
        xmss_index >>= 1;
    }
    memcpy(signature, result, len);
    *written = len;
    wipe(result, sizeof(result));
    return PORS_S1_OK;
}

static pors_s1_status verify(const pors_s1_public_key *key, const pors_s1_message *message,
                             const pors_s1_cache *cache, const uint8_t *signature,
                             size_t len)
{
    const pors_s1_params *p;
    uint8_t fields[MAX_MESSAGE_FIELDS], h_msg[PREFIX_LEN + 32 + 4] = {0};
    uint8_t digest[32], root[MAX_N], digits[WOTS_LEN], wots_input[PREFIX_LEN + MAX_N + 3];
    size_t field_len;
    unsigned int t = cache == NULL ? 0 : cache->t;
    const uint8_t *leaves, *proof, *values, *path, *expected;
    uint32_t index;
    pors_s1_selection selection;
    pors_s1_status status = key_parameters(key, &p);

    if (status != PORS_S1_OK)
        return status;
    if (signature == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    if (len < PORS_S1_HEADER_LEN || len > signature_size(p, p->m_max, t))
        return PORS_S1_INVALID_LENGTH;
    status = message_fields(message, p->n, fields, &field_len);
    if (status != PORS_S1_OK)
        return status;
    memcpy(h_msg, key->p, PORS_S1_P_LEN);
    hash_message(key, p->n, message, fields, field_len, signature, h_msg + PREFIX_LEN);
    memcpy(h_msg + PREFIX_LEN + 32, signature + R_LEN, 4);
    pors_s1_keccak256(h_msg, sizeof(h_msg), digest);
    status = pors_s1_select(digest, p->H, p->k, p->z, p->h, p->m_max, &selection);
    if (status != PORS_S1_OK)
        return status;
    if (len != signature_size(p, selection.m_auth, t))
        return PORS_S1_INVALID_LENGTH;

    leaves = signature + PORS_S1_HEADER_LEN;
    proof = leaves + p->k*p->n;
    values = proof + selection.m_auth*p->n;
    path = values + p->L*p->n;
    status = octopus(key, p, &selection, leaves, proof, NULL, NULL, root);
    if (status != PORS_S1_OK)
        return status;

    index = selection.leaf;
    prefix(wots_input, key, PORS_S1_WOTS_DIGEST, index, 0, 0);
    memcpy(wots_input + PREFIX_LEN, root, p->n);
    memcpy(wots_input + PREFIX_LEN + p->n, signature + R_LEN + 4, 3);
    status = wots_digits(wots_input, PREFIX_LEN + p->n + 3, p, digits);
    if (status != PORS_S1_OK)
        return status;
    wots_public(key, p, index, NULL, values, digits, root);
    for (unsigned int height = 1; height <= p->h - t; ++height) {
        const uint8_t *left = root, *right = path;
        if ((index & 1) != 0) {
            left = path;
            right = root;
        }
        index >>= 1;
        parent_hash(key, p->n, PORS_S1_XMSS_NODE, 0, height, index, left, right, root);
        path += p->n;
    }
    expected = cache == NULL ? key->root : cache->nodes + (size_t)index*p->n;
    return memcmp(root, expected, p->n) == 0 ? PORS_S1_OK : PORS_S1_WRONG_ROOT;
}

pors_s1_status pors_s1_verify(const pors_s1_public_key *key, const pors_s1_message *message,
                              const uint8_t *signature, size_t signature_len)
{
    return verify(key, message, NULL, signature, signature_len);
}

static int cache_depth(unsigned int t)
{
    return t >= 4 && t <= MAX_CACHE_T;
}

pors_s1_status pors_s1_export_cache(const pors_s1_keypair *key, unsigned int t,
                                    uint8_t *nodes, size_t nodes_len)
{
    size_t bytes;
    const pors_s1_params *p;

    if (key == NULL || nodes == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    if (!cache_depth(t))
        return PORS_S1_INVALID_CACHE;
    p = pors_s1_get_params(key->public_key.param_id);
    bytes = ((size_t)1 << t)*p->n;
    if (nodes_len != bytes)
        return PORS_S1_INVALID_LENGTH;
    memcpy(nodes, key->xmss + bytes, bytes);
    return PORS_S1_OK;
}

pors_s1_status pors_s1_import_cache(pors_s1_cache **out, const pors_s1_public_key *key,
                                    unsigned int t, const uint8_t *nodes, size_t nodes_len)
{
    uint8_t work[(1u << MAX_CACHE_T)*MAX_N];
    pors_s1_cache *cache;
    const pors_s1_params *p;
    size_t count;
    pors_s1_status status;

    if (out == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    *out = NULL;
    status = key_parameters(key, &p);
    if (status != PORS_S1_OK)
        return status;
    if (nodes == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    if (!cache_depth(t))
        return PORS_S1_INVALID_CACHE;
    count = (size_t)1 << t;
    if (nodes_len != count*p->n)
        return PORS_S1_INVALID_LENGTH;

    cache = malloc(sizeof(*cache) + nodes_len);
    if (cache == NULL)
        return PORS_S1_NO_MEMORY;
    cache->public_key = *key;
    cache->t = t;
    memcpy(cache->nodes, nodes, nodes_len);
    memcpy(work, cache->nodes, nodes_len);
    for (unsigned int height = p->h - t + 1; height <= p->h; ++height) {
        count /= 2;
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *left = work + 2*i*p->n;
            parent_hash(&cache->public_key, p->n, PORS_S1_XMSS_NODE, 0, height,
                        (uint32_t)i, left, left + p->n, work + i*p->n);
        }
    }
    if (memcmp(work, cache->public_key.root, p->n) != 0) {
        free(cache);
        return PORS_S1_WRONG_ROOT;
    }
    *out = cache;
    return PORS_S1_OK;
}

void pors_s1_cache_free(pors_s1_cache *cache)
{
    free(cache);
}

pors_s1_status pors_s1_verify_cached(const pors_s1_cache *cache, const pors_s1_message *message,
                                     const uint8_t *signature, size_t signature_len)
{
    if (cache == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    return verify(&cache->public_key, message, cache, signature, signature_len);
}

pors_s1_status pors_s1_strip_signature(const pors_s1_public_key *key,
                                       const pors_s1_message *message, unsigned int t,
                                       const uint8_t *signature, size_t signature_len,
                                       size_t *stripped_len)
{
    const pors_s1_params *p;
    pors_s1_status status;
    if (stripped_len == NULL)
        return PORS_S1_INVALID_ARGUMENT;
    *stripped_len = 0;
    if (!cache_depth(t))
        return PORS_S1_INVALID_CACHE;
    status = pors_s1_verify(key, message, signature, signature_len);
    if (status != PORS_S1_OK)
        return status;
    p = pors_s1_get_params(key->param_id);
    *stripped_len = signature_len - t*p->n;
    return PORS_S1_OK;
}
