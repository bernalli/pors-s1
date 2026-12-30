/* SPDX-License-Identifier: MIT */
#include "pors_s1_internal.h"
#include "pors_s1_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_ENVELOPE 8192
#define MAX_SLOT_CACHE (256 * PORS_S1_ROOT_LEN)

static unsigned int checks, roots, signatures, stripped, caches, envelopes, negatives;

static void require(int ok, const char *expression, int line)
{
    if (!ok) {
        fprintf(stderr, "line %d: %s\n", line, expression);
        exit(EXIT_FAILURE);
    }
}

#define REQUIRE(expr) require((expr), #expr, __LINE__)
#define CHECK(expr) do { REQUIRE(expr); ++checks; } while (0)
#define REJECT(expr) do { CHECK(expr); ++negatives; } while (0)

static unsigned int nibble(char c)
{
    const char *digits = "0123456789abcdef";
    const char *value = strchr(digits, c);
    REQUIRE(c != '\0' && value != NULL);
    return (unsigned int)(value - digits);
}

static size_t unhex(uint8_t *out, size_t capacity, const char *hex, size_t len)
{
    REQUIRE(len % 2 == 0 && len / 2 <= capacity);
    for (size_t i = 0; i < len / 2; ++i)
        out[i] = (uint8_t)((nibble(hex[2*i]) << 4) | nibble(hex[2*i+1]));
    return len / 2;
}

static void test_hashes(void)
{
    static const struct {
        const char *message, *digest;
    } keccak[] = {
        {"",
         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
        {"616263",
         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
        {
         "b771d5cef5d1a41a93d15643d7181d2a2ef0a8e84d91812f20ed21f147bef732"
         "bf3a60ef4067c3734b85bc8cd471780f10dc9e8291b58339a677b960218f71e7"
         "93f2797aea349406512829065d37bb55ea796fa4f56fd8896b49b2cd19b43215"
         "ad967c712b24e5032d065232e02c127409d2ed4146b9d75d763d52db98d949d3"
         "b0fed6a8052fbb",
         "bd6f5492582a7c1b116304de28314df9fffe95b0da11af52fe9440a717a34859"},
        {
         "b32d95b0b9aad2a8816de6d06d1f86008505bd8c14124f6e9a163b5a2ade55f8"
         "35d0ec3880ef50700d3b25e42cc0af050ccd1be5e555b23087e04d7bf9813622"
         "780c7313a1954f8740b6ee2d3f71f768dd417f520482bd3a08d4f222b4ee9dbd"
         "015447b33507dd50f3ab4247c5de9a8abd62a8decea01e3b87c8b927f5b08beb"
         "37674c6f8e380c04",
         "e717a7769448abbe5fef8187954a88ac56ded1d22e63940ab80d029585a21921"},
        {
         "04410e31082a47584b406f051398a6abe74e4da59bb6f85e6b49e8a1f7f2ca00"
         "dfba5462c2cd2bfde8b64fb21d70c083f11318b56a52d03b81cac5eec29eb31b"
         "d0078b6156786da3d6d8c33098c5c47bb67ac64db14165af65b44544d806dde5"
         "f487d5373c7f9792c299e9686b7e5821e7c8e2458315b996b5677d926dac57b3"
         "f22da873c601016a0d",
         "a95d50b50b4545f0947441df74a1e9d74622eb3baa49c1bbfc3a0cce6619c1aa"},
    }, sha256[] = {
        {"",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"b4190e",
         "dff2e73091f6c05e528896c4c831b9448653dc2ff043528f6769437bc7b975c2"},
        {
         "3ebfb06db8c38d5ba037f1363e118550aad94606e26835a01af05078533cc25f"
         "2f39573c04b632f62f68c294ab31f2a3e2a1a0d8c2be51",
         "6595a2ef537a69ba8583dfbf7f5bec0ab1f93ce4c8ee1916eff44a93af5749c4"},
        {
         "2d52447d1244d2ebc28650e7b05654bad35b3a68eedc7f8515306b496d75f3e7"
         "3385dd1b002625024b81a02f2fd6dffb6e6d561cb7d0bd7a",
         "cfb88d6faf2de3a69d36195acec2e255e2af2b7d933997f348e09f6ce5758360"},
        {
         "5a86b737eaea8ee976a0a24da63e7ed7eefad18a101c1211e2b3650c5187c2a8"
         "a650547208251f6d4237e661c7bf4c77f335390394c37fa1a9f9be836ac28509",
         "42e61e174fbb3897d6dd6cef3dd2802fe67b331953b06114a65c772859dfc1aa"},
    };
    uint8_t input[137], expected[32], digest[32];

    for (size_t i = 0; i < sizeof(keccak)/sizeof(keccak[0]); ++i) {
        size_t len = unhex(input, sizeof(input), keccak[i].message, strlen(keccak[i].message));
        unhex(expected, sizeof(expected), keccak[i].digest, 64);
        pors_s1_keccak256(len ? input : NULL, len, digest);
        CHECK(memcmp(digest, expected, sizeof(digest)) == 0);
        pors_s1_keccak_ctx ctx;
        pors_s1_keccak_init(&ctx);
        for (size_t j = 0; j < len; ++j)
            pors_s1_keccak_update(&ctx, input + j, 1);
        pors_s1_keccak_final(&ctx, digest);
        CHECK(memcmp(digest, expected, sizeof(digest)) == 0);
    }
    for (size_t i = 0; i < sizeof(sha256)/sizeof(sha256[0]); ++i) {
        size_t len = unhex(input, sizeof(input), sha256[i].message, strlen(sha256[i].message));
        unhex(expected, sizeof(expected), sha256[i].digest, 64);
        pors_s1_sha256(len ? input : NULL, len, digest);
        CHECK(memcmp(digest, expected, sizeof(digest)) == 0);
    }
    puts("Hash KATs: 5 Keccak-256, 5 SHA-256, 5 streaming Keccak checks");
}

static void test_adrs(void)
{
    const pors_s1_adrs adrs = {
        0x12, 1, 2, 3, 0x04050607, 0x08090a0b, 0x0c0d0e0f, 0x10111213, 0x14, 0x15
    };
    uint8_t expected[22], enc[22];

    unhex(expected, sizeof(expected), "120102030405060708090a0b0c0d0e0f101112131415", 44);
    pors_s1_encode_adrs(enc, &adrs);
    CHECK(memcmp(enc, expected, sizeof(enc)) == 0);
}

static void put_bits(uint8_t digest[32], unsigned int from, unsigned int width, uint32_t value)
{
    for (unsigned int i = 0; i < width; ++i) {
        unsigned int bit = from + i;
        digest[31 - bit/8] |= (uint8_t)(((value >> i) & 1u) << (bit%8));
    }
}

static void test_octopus_count(void)
{
    uint32_t ix[4] = {0, 0, 0, 0};
    unsigned int got, cases = 0;
    uint8_t digest[32] = {0};
    pors_s1_selection selected;

    /* Count missing siblings with a dense binary tree as an independent oracle. */
    for (ix[0] = 0; ix[0] < 29; ++ix[0])
        for (ix[1] = ix[0]+1; ix[1] < 30; ++ix[1])
            for (ix[2] = ix[1]+1; ix[2] < 31; ++ix[2])
                for (ix[3] = ix[2]+1; ix[3] < 32; ++ix[3]) {
                    unsigned int present[64] = {0}, want = 0;
                    for (size_t i = 0; i < 4; ++i)
                        present[32 + ix[i]] = 1;
                    for (size_t i = 31; i > 0; --i) {
                        want += present[2*i] ^ present[2*i+1];
                        present[i] = present[2*i] | present[2*i+1];
                    }
                    REQUIRE(pors_s1_auth_count(ix, 4, 5, &got) == PORS_S1_OK && got == want);
                    ++cases;
                }
    CHECK(cases == 35960u);

    ix[0] = 9;
    ix[1] = 3;
    REJECT(pors_s1_auth_count(ix, 2, 5, &got) == PORS_S1_INVALID_INDICES);
    ix[1] = 9;
    REJECT(pors_s1_auth_count(ix, 2, 5, &got) == PORS_S1_INVALID_INDICES);
    ix[1] = 32;
    REJECT(pors_s1_auth_count(ix, 2, 5, &got) == PORS_S1_INVALID_INDICES);

    put_bits(digest, 17, 32, UINT32_MAX);
    put_bits(digest, 49, 32, UINT32_C(0x00020000));
    put_bits(digest, 81, 32, UINT32_C(0x80000001));
    CHECK(pors_s1_select(digest, 32, 2, 17, 32, 62, &selected) == PORS_S1_OK &&
          selected.indices[0] == UINT32_C(0x00020000) && selected.indices[1] == UINT32_MAX &&
          selected.leaf == UINT32_C(0x80000001) && selected.m_auth == 62);
    REJECT(pors_s1_select(digest, 32, 2, 17, 32, 61, &selected) == PORS_S1_TOO_MANY_AUTH);
    digest[31] |= 1;
    REJECT(pors_s1_select(digest, 32, 2, 17, 32, 62, &selected) == PORS_S1_NONZERO_TAIL);
}

static void test_wots_digits(void)
{
    const pors_s1_params *p = pors_s1_get_params(8);
    const pors_s1_params *p1 = pors_s1_get_params(1);
    const pors_s1_params *p2 = pors_s1_get_params(2);
    const pors_s1_params *p3 = pors_s1_get_params(3);
    pors_s1_params bad_params;
    uint8_t digits[27];

    REQUIRE(p != NULL && p1 != NULL && p2 != NULL && p3 != NULL && p->L == sizeof(digits));
    CHECK(p->S == 1215 && p->top_cap == 3 && p->short_chains == 2);
    CHECK(p1->short_chains == 0 && p2->short_chains == 0 && p3->short_chains == 0);
    /* 3*63 + 18*43 + 6*42 = 1215 */
    for (size_t i = 0; i < sizeof(digits); ++i)
        digits[i] = i < 3 ? 63 : (i < 21 ? 43 : 42);
    CHECK(pors_s1_check_digits(p, digits) == PORS_S1_OK);
    /* 4*63 + 20*42 + 3*41 = 1215 */
    for (size_t i = 0; i < sizeof(digits); ++i)
        digits[i] = i < 4 ? 63 : (i < 24 ? 42 : 41);
    REJECT(pors_s1_check_digits(p, digits) == PORS_S1_TOO_MANY_TOP_DIGITS);
    /* Out-of-range base-64 digits must be rejected even when sum == S and top == 0.
     * 4*64 + 16*42 + 7*41 = 1215
     */
    for (size_t i = 0; i < sizeof(digits); ++i)
        digits[i] = i < 4 ? 64 : (i < 20 ? 42 : 41);
    REJECT(pors_s1_check_digits(p, digits) == PORS_S1_INVALID_ARGUMENT);
    memset(digits, 45, sizeof(digits)); /* 27*45 = 1215 */
    CHECK(pors_s1_check_digits(p, digits) == PORS_S1_OK);
    for (size_t i = 25; i <= 26; ++i) {
        digits[i] = 31;
        digits[0] = 59; /* Preserve the sum and cap with an unmasked short digit. */
        REJECT(pors_s1_check_digits(p, digits) == PORS_S1_INVALID_ARGUMENT);
        digits[0] = 54; /* 1210 for V1, where both trailing digits use the full range. */
        CHECK(pors_s1_check_digits(p1, digits) == PORS_S1_OK);
        CHECK(pors_s1_check_digits(p2, digits) == PORS_S1_OK);
        digits[i] = 45;
    }
    /* Invalid parameter lengths and NULL arguments must be rejected. */
    bad_params = *p;
    bad_params.L = 0;
    REJECT(pors_s1_check_digits(&bad_params, digits) == PORS_S1_INVALID_ARGUMENT);
    bad_params.L = 28;
    REJECT(pors_s1_check_digits(&bad_params, digits) == PORS_S1_INVALID_ARGUMENT);
    bad_params.L = 22;
    REJECT(pors_s1_check_digits(&bad_params, digits) == PORS_S1_INVALID_ARGUMENT);
    bad_params = *p;
    bad_params.short_chains = 1;
    REJECT(pors_s1_check_digits(&bad_params, digits) == PORS_S1_INVALID_ARGUMENT);
    REJECT(pors_s1_check_digits(NULL, digits) == PORS_S1_INVALID_ARGUMENT);
    REJECT(pors_s1_check_digits(p, NULL) == PORS_S1_INVALID_ARGUMENT);
    /* v1 profiles retain top_cap == L: 4*63 + 15*42 + 8*41 = 1210. */
    for (size_t i = 0; i < sizeof(digits); ++i)
        digits[i] = i < 4 ? 63 : (i < 19 ? 42 : 41);
    CHECK(pors_s1_check_digits(p1, digits) == PORS_S1_OK);
    CHECK(pors_s1_check_digits(p2, digits) == PORS_S1_OK);
    /* ID 3 (L=22, S=1000): 4*63 + 10*42 + 8*41 = 1000. */
    for (size_t i = 0; i < 22; ++i)
        digits[i] = i < 4 ? 63 : (i < 14 ? 42 : 41);
    CHECK(pors_s1_check_digits(p3, digits) == PORS_S1_OK);
}

static void test_pors_batches(void)
{
    /* Rust octopus::tests::pors_secret_batch_matches_shake256. */
    const char expected_hex[] =
        "91d05e81589126a23d41c93a164950582929cd9bf"
        "9e8890ead19f595c292b54969049d2b6b4be82f5"
        "5f21aee5dc01be5fe672810b1bbfaabfd226f04c"
        "58f62bb2833859a04fcb12311c2197e91f133c80"
        "e84de33a428680f66eed369288b1916396b40f5a"
        "8b4be3c8c789daadd306e8b6e56b254e7b571b7";
    const uint32_t indices[] = {14, 15, 16, 17, 18, 17, 262139, 262140, 262141, 262142, 262143};
    uint8_t seed[32], expected[120], input[74] = {0};
    pors_s1_public_key key = {{0}, {0}, 1, 8, 0};
    pors_s1_secret_stream stream = {&key, seed, 3, UINT32_MAX, {{0}}};

    memset(seed, 0x51, sizeof(seed));
    memset(key.p, 0x11, sizeof(key.p));
    REQUIRE(unhex(expected, sizeof(expected), expected_hex, sizeof(expected_hex) - 1) == 120);
    for (uint32_t slot = 0; slot < 6; ++slot)
        CHECK(memcmp(pors_s1_pors_batch_leaf(&stream, 42*6 + slot), expected + 20*slot, 20) == 0);

    /* Construct the SHAKE input directly and compare each boundary slice.
     * The last batch starts at 43690*6 and supplies just four tree leaves.
     */
    memcpy(input, seed, sizeof(seed));
    memcpy(input + 32, key.p, sizeof(key.p));
    input[52] = 0x14;
    input[54] = 8;
    input[59] = 4;
    input[63] = 3;
    for (size_t i = 0; i < sizeof(indices)/sizeof(indices[0]); ++i) {
        pors_s1_keccak_ctx hash;
        uint32_t leaf = indices[i], batch = leaf / 6;

        input[69] = (uint8_t)(batch >> 16);
        input[70] = (uint8_t)(batch >> 8);
        input[71] = (uint8_t)batch;
        pors_s1_keccak_init(&hash);
        pors_s1_keccak_update(&hash, input, sizeof(input));
        pors_s1_shake256_final(&hash, expected, sizeof(expected));
        CHECK(memcmp(pors_s1_pors_batch_leaf(&stream, leaf), expected + 20*(leaf % 6), 20) == 0);
    }
}

/* Read only the JSON constructs used by the checked-in test fixtures. */
static const char *skip_space(const char *p)
{
    return p + strspn(p, " \n\t\r");
}

static const char *string_end(const char *p)
{
    REQUIRE(*p == '"');
    p += 1 + strcspn(p + 1, "\"\\");
    REQUIRE(*p == '"');
    return p;
}

static const char *skip_value(const char *p)
{
    size_t depth = 0;
    do {
        REQUIRE(*p != '\0');
        switch (*p) {
        case '"':
            p = string_end(p);
            break;
        case '{':
        case '[':
            ++depth;
            break;
        case '}':
        case ']':
            REQUIRE(depth != 0);
            --depth;
            break;
        default:
            if (depth == 0)
                return p + strcspn(p, " \n\t\r,]}");
        }
        ++p;
    } while (depth != 0);
    return p;
}

static const char *member(const char *object, const char *name)
{
    const char *p;
    REQUIRE(*object == '{');
    p = skip_space(object + 1);
    while (*p == '"') {
        const char *end = string_end(p);
        const char *value = skip_space(end + 1);
        REQUIRE(*value == ':');
        value = skip_space(value + 1);
        if ((size_t)(end - p - 1) == strlen(name) && memcmp(p + 1, name, strlen(name)) == 0)
            return value;
        p = skip_space(skip_value(value));
        if (*p != ',')
            break;
        p = skip_space(p + 1);
    }
    fprintf(stderr, "missing JSON field %s\n", name);
    exit(EXIT_FAILURE);
}

static const char *element(const char *array, unsigned int i)
{
    const char *p;
    REQUIRE(*array == '[');
    p = skip_space(array + 1);
    while (i != 0) {
        p = skip_space(skip_value(p));
        REQUIRE(*p == ',');
        p = skip_space(p + 1);
        --i;
    }
    REQUIRE(*p != ']');
    return p;
}

static uint64_t number(const char *p)
{
    uint64_t value = 0;
    REQUIRE(*p >= '0' && *p <= '9');
    do {
        unsigned int digit = (unsigned int)(*p++ - '0');
        REQUIRE(value <= (UINT64_MAX - digit)/10);
        value = 10*value + digit;
    } while (*p >= '0' && *p <= '9');
    return value;
}

static size_t hex_string(const char *p, uint8_t *out, size_t capacity)
{
    const char *end = string_end(p);
    REQUIRE(end - p >= 3 && p[1] == '0' && p[2] == 'x');
    return unhex(out, capacity, p + 3, (size_t)(end - p - 3));
}

static void hex_field(const char *object, const char *name, uint8_t *out, size_t len)
{
    REQUIRE(hex_string(member(object, name), out, len) == len);
}

static char *load_json(const char *name)
{
    const char *dirs[] = {"../vectors", "vectors"};
    char path[128], *data;
    long len;
    FILE *file = NULL;

    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]) && file == NULL; ++i) {
        int written = snprintf(path, sizeof(path), "%s/%s", dirs[i], name);
        REQUIRE(written > 0 && (size_t)written < sizeof(path));
        file = fopen(path, "rb");
    }
    if (file == NULL) {
        perror(path);
        exit(EXIT_FAILURE);
    }
    REQUIRE(fseek(file, 0, SEEK_END) == 0);
    len = ftell(file);
    REQUIRE(len > 0 && (unsigned long)len < SIZE_MAX);
    data = malloc((size_t)len + 1);
    REQUIRE(data != NULL);
    REQUIRE(fseek(file, 0, SEEK_SET) == 0);
    REQUIRE(fread(data, 1, (size_t)len, file) == (size_t)len);
    REQUIRE(fclose(file) == 0);
    data[len] = '\0';
    return data;
}

static void put_be(uint8_t *bytes, uint64_t value, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        bytes[len - i - 1] = (uint8_t)(value >> (8*i));
}

static void read_value(const char *p, uint8_t value[16])
{
    const char *end;
    if (*p == '"') {
        end = string_end(p);
        ++p;
    } else {
        end = skip_value(p);
    }
    REQUIRE(p < end);
    memset(value, 0, 16);
    for (; p < end; ++p) {
        unsigned int carry;
        REQUIRE(*p >= '0' && *p <= '9');
        carry = (unsigned int)(*p - '0');
        for (size_t i = 16; i != 0; --i) {
            unsigned int digit = 10u*value[i-1] + carry;
            value[i-1] = (uint8_t)digit;
            carry = digit >> 8;
        }
        REQUIRE(carry == 0);
    }
}

struct fixture {
    unsigned int id, mask;
    pors_s1_public_key public_keys[4];
    uint8_t seed[4][32], data[MAX_ENVELOPE];
    pors_s1_message call, rekey;
};

static void read_call(pors_s1_message *message, uint8_t *data, size_t capacity,
                      const char *top, const char *call)
{
    pors_s1_call *fields = &message->action.call;

    message->domain = PORS_S1_CALL;
    hex_field(top, "account", message->account, sizeof(message->account));
    fields->chain_id = number(member(top, "chain_id"));
    fields->nonce = (uint32_t)number(member(call, "nonce"));
    fields->valid_until = number(member(call, "valid_until"));
    hex_field(call, "to", fields->to, sizeof(fields->to));
    read_value(member(call, "value"), fields->value);
    fields->data_len = hex_string(member(call, "data"), data, capacity);
    fields->data = data;
}

static void read_key(pors_s1_public_key *pk, const pors_s1_params *p, unsigned int slot,
                     const uint8_t public_seed[20], const char *object)
{
    uint32_t tag = (uint32_t)number(member(object, "key_tag"));
    REQUIRE((tag & 3) == slot);
    pk->slot = slot;
    pk->generation = tag >> 2;
    pk->param_id = p->id;
    memcpy(pk->p, public_seed, sizeof(pk->p));
    memset(pk->root, 0, sizeof(pk->root));
    hex_field(object, "root", pk->root, p->n);
}

static void read_rekey(pors_s1_rekey *rekey, const char *object, const char *config_field)
{
    const char *config = member(object, config_field);
    rekey->new_epoch = (uint32_t)number(member(object, "new_epoch"));
    for (unsigned int i = 0; i < 4; ++i) {
        const char *slot = element(config, i);
        hex_field(slot, "root", rekey->config[i].root, PORS_S1_ROOT_LEN);
        rekey->config[i].key_tag = (uint32_t)number(member(slot, "key_tag"));
    }
}

static void read_fixture(struct fixture *f, const char *top, const char *profile)
{
    uint8_t factory[20], birth_salt[32], public_seed[20], expected[20];
    const char *keys = member(profile, "keys");
    const pors_s1_params *p;

    f->id = (unsigned int)number(member(profile, "param_id"));
    p = pors_s1_get_params(f->id);
    REQUIRE(p != NULL);
    f->mask = (unsigned int)number(member(top, "mask"));
    REQUIRE(f->mask == 9);
    hex_field(top, "factory", factory, sizeof(factory));
    hex_field(top, "birth_salt", birth_salt, sizeof(birth_salt));
    hex_field(top, f->id == 8 ? "public_seed_p" : "p", expected, sizeof(expected));
    pors_s1_derive_p(public_seed, factory, birth_salt);
    CHECK(memcmp(public_seed, expected, sizeof(expected)) == 0);
    for (unsigned int i = 0; i < 4; ++i) {
        const char *key = element(keys, i);
        pors_s1_public_key *pk = &f->public_keys[i];

        read_key(pk, p, i, public_seed, key);
        if (f->id == 8) {
            /* The V2 JSON omits seeds. Reuse the published fixture seed rule. */
            for (unsigned int j = 0; j < 32; ++j)
                f->seed[i][j] = (uint8_t)(0x51u + 3*j + 29*i);
        } else {
            hex_field(key, "stored_root", expected, sizeof(expected));
            CHECK(memcmp(pk->root, expected, sizeof(expected)) == 0);
            if (i == 0 || i == 3)
                hex_field(key, "seed", f->seed[i], sizeof(f->seed[i]));
        }
    }

    read_call(&f->call, f->data, sizeof(f->data), top, member(profile, "call"));
    f->rekey.domain = PORS_S1_REKEY;
    memcpy(f->rekey.account, f->call.account, sizeof(f->rekey.account));
    read_rekey(&f->rekey.action.rekey, member(profile, "rekey"), "config");
}

/* Encode only the fixture envelope header, independently of message hashing. */
static size_t envelope_header(uint8_t *out, const pors_s1_message *message, unsigned int mask)
{
    const pors_s1_call *call = NULL;
    const pors_s1_rekey *rekey = NULL;
    size_t offset = 2;

    out[1] = (uint8_t)mask;
    if (message->domain == PORS_S1_CALL) {
        out[0] = 1;
        call = &message->action.call;
    } else if (message->domain == PORS_S1_REKEY) {
        out[0] = 2;
        rekey = &message->action.rekey;
    } else {
        REQUIRE(message->domain == PORS_S1_CALL_REKEY);
        out[0] = message->action.call_rekey.is_carry ? 4 : 3;
        call = &message->action.call_rekey.call;
        rekey = &message->action.call_rekey.rekey;
    }
    if (call != NULL) {
        put_be(out + 2, call->nonce, 4);
        put_be(out + 6, call->valid_until, 8);
        memcpy(out + 14, call->to, 20);
        memcpy(out + 34, call->value, 16);
        put_be(out + 50, call->data_len, 2);
        memcpy(out + 52, call->data, call->data_len);
        offset += 50 + call->data_len;
    }
    if (rekey != NULL) {
        put_be(out + offset, rekey->new_epoch, 4);
        offset += 4;
        for (size_t i = 0; i < 4; ++i) {
            memcpy(out + offset, rekey->config[i].root, 20);
            put_be(out + offset + 20, rekey->config[i].key_tag, 4);
            offset += 24;
        }
    }
    if (out[0] == 4) {
        put_be(out + offset, call->chain_id, 8);
        offset += 8;
    }
    return offset;
}

/* Build the fixture's H_msg prefix from the envelope fields. */
static void fixture_h_msg(uint8_t out[78], const pors_s1_public_key *key,
                          const pors_s1_message *message, const uint8_t *r)
{
    uint8_t header[MAX_ENVELOPE], mu[MAX_ENVELOPE] = {0};
    size_t head_len = envelope_header(header, message, 0);
    const pors_s1_params *p = pors_s1_get_params(key->param_id);
    size_t len = 42 + p->n + 16;

    memcpy(mu, key->p, 20);
    mu[20] = (uint8_t)message->domain;
    mu[22] = (uint8_t)key->param_id;
    put_be(mu + 24, (key->generation << 2) | key->slot, 4);
    memcpy(mu + 42, key->root, p->n);
    memcpy(mu + 42 + p->n, r, 16);
    if (message->domain == PORS_S1_CALL)
        put_be(mu + len, message->action.call.chain_id, 8);
    memcpy(mu + len + 8, message->account, 20);
    len += 28;
    if (header[0] == 2) {
        memcpy(mu + len, header + 2, head_len - 2);
        len += head_len - 2;
    } else {
        size_t data_len = (size_t)header[50]*256 + header[51];
        if (header[0] == 3 || header[0] == 4) {
            memcpy(mu + len, header + 52 + data_len, 100);
            put_be(mu + len + 100, message->action.call_rekey.call.chain_id, 8);
            len += 108;
        }
        memcpy(mu + len, header + 2, 48);
        memcpy(mu + len + 48, header + 52, data_len);
        len += 48 + data_len;
    }

    memset(out, 0, 78);
    memcpy(out, key->p, 20);
    pors_s1_keccak256(mu, len, out + 42);
}

static unsigned int signature_auth(const pors_s1_public_key *key,
                                   const pors_s1_message *message, const uint8_t *signature)
{
    const pors_s1_params *p = pors_s1_get_params(key->param_id);
    uint8_t input[78], digest[32];
    pors_s1_selection s;

    fixture_h_msg(input, key, message, signature);
    memcpy(input + 74, signature + 16, 4);
    pors_s1_keccak256(input, sizeof(input), digest);
    REQUIRE(pors_s1_select(digest, p->H, p->k, p->z, p->h, p->m_max, &s) == PORS_S1_OK);
    return s.m_auth;
}

static void test_negative(const pors_s1_public_key *key, const pors_s1_message *message,
                          const uint8_t *signature, size_t len, unsigned int m)
{
    const pors_s1_params *p = pors_s1_get_params(key->param_id);
    const size_t leaves = PORS_S1_HEADER_LEN;
    const size_t offsets[] = {
        0, 16, 22, leaves, leaves + p->k*p->n, leaves + (p->k+m)*p->n,
        leaves + (p->k+m+p->L)*p->n
    };
    pors_s1_public_key modified_key = *key;
    pors_s1_message modified_message = *message;
    uint8_t edited[PORS_S1_MAX_SIGNATURE_LEN + 1];

    memcpy(edited, signature, len);
    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        pors_s1_status status;
        edited[offsets[i]] ^= 1;
        status = pors_s1_verify(key, message, edited, len);
        REJECT(status != PORS_S1_OK);
        if (offsets[i] == 22)
            CHECK(status == PORS_S1_WRONG_WOTS_SUM);
        edited[offsets[i]] ^= 1;
    }
    edited[len] = 0;
    REJECT(pors_s1_verify(key, message, edited, len + 1) == PORS_S1_INVALID_LENGTH);
    REJECT(pors_s1_verify(key, message, edited, len - 1) == PORS_S1_INVALID_LENGTH);
    memcpy(edited + leaves, signature + leaves + p->n, p->n);
    memcpy(edited + leaves + p->n, signature + leaves, p->n);
    REJECT(pors_s1_verify(key, message, edited, len) != PORS_S1_OK);
    memcpy(edited + leaves + p->n, edited + leaves, p->n);
    REJECT(pors_s1_verify(key, message, edited, len) != PORS_S1_OK);

    modified_key.param_id = 255;
    REJECT(pors_s1_verify(&modified_key, message, signature, len) == PORS_S1_INVALID_PARAM);
    modified_key = *key;
    modified_key.slot = 4;
    REJECT(pors_s1_verify(&modified_key, message, signature, len) == PORS_S1_INVALID_SLOT);
    modified_message.account[0] ^= 1;
    REJECT(pors_s1_verify(key, &modified_message, signature, len) != PORS_S1_OK);
    if (message->domain == PORS_S1_CALL) {
        modified_message = *message;
        modified_message.action.call.nonce = UINT32_MAX;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_NONCE);
        modified_message = *message;
        modified_message.action.call.data_len = (size_t)UINT16_MAX + 1;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_LENGTH);
    } else if (message->domain == PORS_S1_REKEY) {
        modified_message = *message;
        memset(modified_message.action.rekey.config[0].root, 0, PORS_S1_ROOT_LEN);
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_CONFIG);
        modified_message = *message;
        modified_message.action.rekey.config[0].key_tag = 0;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_CONFIG);
        modified_message = *message;
        modified_message.action.rekey.config[1].key_tag =
            modified_message.action.rekey.config[0].key_tag;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_CONFIG);
        modified_message = *message;
        memcpy(modified_message.action.rekey.config[1].root,
               modified_message.action.rekey.config[0].root, PORS_S1_ROOT_LEN);
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_CONFIG);
    } else {
        pors_s1_status status;
        modified_message = *message;
        if (!message->action.call_rekey.is_carry) {
            modified_message.action.call_rekey.call.nonce = UINT32_MAX;
            REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_NONCE);
        }
        modified_message = *message;
        modified_message.action.call_rekey.call.chain_id = 0;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_ARGUMENT);
        modified_message = *message;
        /* Fixtures use chain ID 1. Pick another nonzero ID to test its binding in mu. */
        modified_message.action.call_rekey.call.chain_id += 1;
        status = pors_s1_verify(key, &modified_message, signature, len);
        REJECT(status != PORS_S1_OK && status != PORS_S1_INVALID_ARGUMENT);
        modified_message = *message;
        modified_message.action.call_rekey.rekey.config[0].key_tag = 0;
        REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_CONFIG);
    }
    if (p->n == 16) {
        modified_key = *key;
        modified_key.root[16] = 1;
        REJECT(pors_s1_verify(&modified_key, message, signature, len) == PORS_S1_INVALID_PADDING);
        if (message->domain == PORS_S1_REKEY) {
            modified_message = *message;
            modified_message.action.rekey.config[3].root[19] = 1;
            REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_PADDING);
        } else if (message->domain == PORS_S1_CALL_REKEY) {
            modified_message = *message;
            modified_message.action.call_rekey.rekey.config[3].root[19] = 1;
            REJECT(pors_s1_verify(key, &modified_message, signature, len) == PORS_S1_INVALID_PADDING);
        }
    }
}

static void test_selection_rejections(const struct fixture *f, const uint8_t *signature, size_t len)
{
    const pors_s1_public_key *key = &f->public_keys[0];
    const pors_s1_params *p = pors_s1_get_params(f->id);
    int duplicate = 0, excessive = 0;
    uint8_t input[78], digest[32], edited[PORS_S1_MAX_SIGNATURE_LEN];

    memcpy(edited, signature, len);
    fixture_h_msg(input, key, &f->call, signature);
    for (uint32_t ctr = 0; ctr < UINT32_C(1000000) && (!duplicate || !excessive); ++ctr) {
        pors_s1_selection selection;
        pors_s1_status status;
        put_be(input + 74, ctr, 4);
        pors_s1_keccak256(input, sizeof(input), digest);
        status = pors_s1_select(digest, p->H, p->k, p->z, p->h, 2*p->H*p->k, &selection);
        if (!duplicate && status == PORS_S1_INVALID_INDICES) {
            memcpy(edited + 16, input + 74, 4);
            REJECT(pors_s1_verify(key, &f->call, edited, len) == PORS_S1_INVALID_INDICES);
            duplicate = 1;
        }
        if (!excessive && status == PORS_S1_OK && selection.m_auth > p->m_max) {
            memcpy(edited + 16, input + 74, 4);
            REJECT(pors_s1_verify(key, &f->call, edited, len) == PORS_S1_TOO_MANY_AUTH);
            excessive = 1;
        }
    }
    CHECK(duplicate && excessive);
}

static void run_bench(const pors_s1_public_key *key, const pors_s1_message *message,
                      const uint8_t *sig, size_t len)
{
    const unsigned int repeats = 10000;
    clock_t start, finish;
    volatile unsigned int failures = 0;

    REQUIRE(pors_s1_verify(key, message, sig, len) == PORS_S1_OK);
    start = clock();
    for (unsigned int i = 0; i < repeats; ++i)
        failures += pors_s1_verify(key, message, sig, len) != PORS_S1_OK;
    finish = clock();
    REQUIRE(failures == 0 && start != (clock_t)-1 && finish >= start);
    printf("ID %u: %.2f us/verify (%u single-signature CALL verifications, mean CPU time)\n",
           key->param_id, 1e6*((double)finish - (double)start)/CLOCKS_PER_SEC/repeats, repeats);
}

static void test_envelope(const struct fixture *f, const char *object, const pors_s1_message *message,
                          pors_s1_keypair *const keys[4], int bench, uint8_t saved[2][PORS_S1_MAX_SIGNATURE_LEN],
                          size_t saved_len[2])
{
    const pors_s1_params *p = pors_s1_get_params(f->id);
    const char *field = "calldata";
    uint8_t expected[MAX_ENVELOPE], actual[MAX_ENVELOPE];
    if (message->domain == PORS_S1_CALL_REKEY)
        field = message->action.call_rekey.is_carry ? "carry_04" : "call_rekey_03";
    size_t wire_len = hex_string(member(object, field), expected, sizeof(expected));
    size_t offset = envelope_header(actual, message, f->mask);

    if (message->domain == PORS_S1_CALL_REKEY)
        CHECK(wire_len == number(member(object, message->action.call_rekey.is_carry ?
                                              "carry_04_bytes" : "call_rekey_03_bytes")));
    REQUIRE(offset <= wire_len && memcmp(expected, actual, offset) == 0);
    for (unsigned int i = 0; i < 2; ++i) {
        unsigned int slot = 3*i, m;
        const pors_s1_public_key *pk = &f->public_keys[slot];
        const uint8_t *sig = expected + offset;
        size_t len, written;

        REQUIRE(wire_len - offset >= PORS_S1_HEADER_LEN);
        m = signature_auth(pk, message, sig);
        len = PORS_S1_HEADER_LEN + p->n*(p->k + m + p->L + p->h);
        REQUIRE(len <= wire_len - offset);
        if (bench) {
            run_bench(pk, message, sig, len);
            return;
        }
        if (f->id != 8 && message->domain != PORS_S1_CALL_REKEY) {
            uint8_t expected_sig[PORS_S1_MAX_SIGNATURE_LEN];
            const char *entry = element(member(object, "signatures"), i);
            hex_field(entry, "bytes", expected_sig, len);
            CHECK(m == number(member(entry, "m_auth")) && memcmp(sig, expected_sig, len) == 0);
        }

        CHECK(pors_s1_verify(pk, message, sig, len) == PORS_S1_OK);
        CHECK(pors_s1_sign(keys[slot], message, actual + offset, sizeof(actual) - offset,
                           &written) == PORS_S1_OK);
        CHECK(written == len && memcmp(sig, actual + offset, len) == 0);
        if (i == 0) {
            pors_s1_message bad = *message;
            size_t bad_written = 123;
            if (message->domain == PORS_S1_CALL) {
                bad.action.call.nonce = UINT32_MAX;
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_NONCE && bad_written == 0);
                bad = *message;
                bad.action.call.data_len = (size_t)UINT16_MAX + 1;
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_LENGTH && bad_written == 0);
            } else if (message->domain == PORS_S1_REKEY) {
                memset(bad.action.rekey.config[0].root, 0, PORS_S1_ROOT_LEN);
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_CONFIG && bad_written == 0);
                bad = *message;
                bad.action.rekey.config[0].key_tag = 0;
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_CONFIG && bad_written == 0);
                bad = *message;
                bad.action.rekey.config[2].key_tag = bad.action.rekey.config[1].key_tag;
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_CONFIG && bad_written == 0);
                bad = *message;
                memcpy(bad.action.rekey.config[2].root, bad.action.rekey.config[1].root,
                       PORS_S1_ROOT_LEN);
                REJECT(pors_s1_sign(keys[slot], &bad, actual + offset, len, &bad_written) ==
                       PORS_S1_INVALID_CONFIG && bad_written == 0);
            }
        }
        ++signatures;
        test_negative(pk, message, sig, len, m);
        if (message->domain == PORS_S1_CALL) {
            memcpy(saved[i], sig, len);
            saved_len[i] = len;
            REJECT(pors_s1_verify(pk, &f->rekey, sig, len) != PORS_S1_OK);
            if (f->id == 8 && i == 0)
                test_selection_rejections(f, sig, len);
        }
        offset += len;
    }
    CHECK(offset == wire_len && memcmp(expected, actual, wire_len) == 0);
    ++envelopes;
}

static void test_bad_rekey_kats(void)
{
    char *json = load_json("pors_s1_bad_rekey_kats.json");
    uint8_t factory[20], birth_salt[32], public_seed[20], expected_p[20], account[20];
    const char *cases = member(json, "cases");

    REQUIRE(number(member(json, "mask")) == 9);
    hex_field(json, "factory", factory, sizeof(factory));
    hex_field(json, "birth_salt", birth_salt, sizeof(birth_salt));
    hex_field(json, "p", expected_p, sizeof(expected_p));
    hex_field(json, "account", account, sizeof(account));
    pors_s1_derive_p(public_seed, factory, birth_salt);
    CHECK(memcmp(public_seed, expected_p, sizeof(expected_p)) == 0);

    for (unsigned int i = 0; i < 4; ++i) {
        const char *entry = element(cases, i);
        const char *current = member(entry, "current_config");
        const char *cfg = member(entry, "config");
        const char *lens = member(entry, "signature_lengths");
        unsigned int id = (unsigned int)number(member(entry, "param_id"));
        const pors_s1_params *p = pors_s1_get_params(id);
        pors_s1_message rekey = {0};
        uint8_t wire[MAX_ENVELOPE];
        size_t wire_len = hex_string(member(entry, "calldata"), wire, sizeof(wire));
        size_t offset = 102;
        pors_s1_status expected_status =
            id == 3 ? PORS_S1_INVALID_PADDING : PORS_S1_INVALID_CONFIG;

        REQUIRE(p != NULL && wire_len > offset);
        rekey.domain = PORS_S1_REKEY;
        memcpy(rekey.account, account, sizeof(account));
        rekey.action.rekey.new_epoch = (uint32_t)number(member(entry, "new_epoch"));
        for (unsigned int slot = 0; slot < 4; ++slot) {
            const char *s = element(cfg, slot);
            hex_field(s, "root", rekey.action.rekey.config[slot].root, PORS_S1_ROOT_LEN);
            rekey.action.rekey.config[slot].key_tag = (uint32_t)number(member(s, "key_tag"));
        }
        for (unsigned int sig_i = 0; sig_i < 2; ++sig_i) {
            unsigned int slot = 3*sig_i;
            const char *cur = element(current, slot);
            uint32_t tag = (uint32_t)number(member(cur, "key_tag"));
            size_t sig_len = (size_t)number(element(lens, sig_i));
            pors_s1_public_key pk = {{0}, {0}, tag >> 2, id, slot};

            REQUIRE((tag & 3) == slot && offset + sig_len <= wire_len);
            memcpy(pk.p, public_seed, sizeof(pk.p));
            hex_field(cur, "root", pk.root, PORS_S1_ROOT_LEN);
            REJECT(pors_s1_verify(&pk, &rekey, wire + offset, sig_len) == expected_status);
            offset += sig_len;
        }
        CHECK(offset == wire_len);
    }
    free(json);
    puts("Bad REKEY KATs: 4 malformed cases (8 signed rejections)");
}

static void test_bad_tail_kats(void)
{
    char *json = load_json("pors_s1_bad_tail_kats.json");
    const char *profiles[] = {"v2", "legacy"};
    uint8_t factory[20], birth_salt[32], public_seed[20], data[MAX_ENVELOPE];
    uint8_t valid[MAX_ENVELOPE], invalid[MAX_ENVELOPE], header[MAX_ENVELOPE];
    pors_s1_message call = {0};
    unsigned int mask = (unsigned int)number(member(json, "mask"));

    REQUIRE(mask == 9);
    hex_field(json, "factory", factory, sizeof(factory));
    hex_field(json, "birth_salt", birth_salt, sizeof(birth_salt));
    pors_s1_derive_p(public_seed, factory, birth_salt);
    read_call(&call, data, sizeof(data), json, member(json, "call"));
    size_t start = envelope_header(header, &call, mask);

    for (size_t i = 0; i < sizeof(profiles)/sizeof(profiles[0]); ++i) {
        const char *profile = member(json, profiles[i]);
        const char *keys = member(profile, "keys");
        const pors_s1_params *p = pors_s1_get_params((unsigned int)number(member(profile, "param_id")));
        size_t valid_len = hex_string(member(profile, "valid_call"), valid, sizeof(valid));
        size_t invalid_len = hex_string(member(profile, "nonzero_tail_call"), invalid, sizeof(invalid));
        pors_s1_public_key first, last;

        REQUIRE(p != NULL && p->z == number(member(profile, "z")));
        REQUIRE(valid_len >= start + PORS_S1_HEADER_LEN && invalid_len >= start + PORS_S1_HEADER_LEN);
        CHECK(memcmp(valid, header, start) == 0 && memcmp(invalid, header, start) == 0);
        read_key(&first, p, 0, public_seed, element(keys, 0));
        read_key(&last, p, 3, public_seed, element(keys, 3));
        unsigned int m = signature_auth(&first, &call, valid + start);
        size_t first_len = PORS_S1_HEADER_LEN + p->n*(p->k + m + p->L + p->h);

        REQUIRE(first_len <= valid_len - start);
        size_t last_len = valid_len - start - first_len;
        REQUIRE(last_len <= invalid_len - start);
        CHECK(pors_s1_verify(&first, &call, valid + start, first_len) == PORS_S1_OK);
        CHECK(pors_s1_verify(&last, &call, valid + start + first_len, last_len) == PORS_S1_OK);
        CHECK(memcmp(valid + valid_len - last_len, invalid + invalid_len - last_len, last_len) == 0);
        REJECT(pors_s1_verify(&first, &call, invalid + start, invalid_len - start - last_len) ==
               PORS_S1_NONZERO_TAIL);
    }
    free(json);
    puts("Bad tail KATs: V2 and V1 valid CALLs and signed tail rejections");
}

static void test_call_rekey_kats(const struct fixture *f, const char *entry,
                                  pors_s1_keypair *const keys[4])
{
    pors_s1_message message = {0};

    message.domain = PORS_S1_CALL_REKEY;
    memcpy(message.account, f->call.account, sizeof(message.account));
    message.action.call_rekey.call = f->call.action.call;
    read_rekey(&message.action.call_rekey.rekey, entry, f->id == 8 ? "config" : "new_config");
    if (f->id != 8) {
        CHECK(number(member(entry, "param_id")) == f->id);
        for (unsigned int i = 0; i < 4; ++i) {
            const char *current = element(member(entry, "current_keys"), i);
            const pors_s1_public_key *key = &f->public_keys[i];
            uint8_t root[PORS_S1_ROOT_LEN];
            hex_field(current, "root", root, sizeof(root));
            CHECK(memcmp(root, key->root, sizeof(root)) == 0 &&
                  number(member(current, "key_tag")) == ((key->generation << 2) | key->slot));
        }
    }

    test_envelope(f, entry, &message, keys, 0, NULL, NULL);
    {
        uint8_t sig[PORS_S1_MAX_SIGNATURE_LEN];
        size_t written = 123;
        pors_s1_message zero_chain = message;
        zero_chain.action.call_rekey.call.chain_id = 0;
        REJECT(pors_s1_sign(keys[0], &zero_chain, sig, sizeof(sig), &written) ==
               PORS_S1_INVALID_ARGUMENT && written == 0);
        zero_chain.action.call_rekey.is_carry = 1;
        written = 123;
        REJECT(pors_s1_sign(keys[0], &zero_chain, sig, sizeof(sig), &written) ==
               PORS_S1_INVALID_ARGUMENT && written == 0);
    }
    message.action.call_rekey.is_carry = 1;
    test_envelope(f, entry, &message, keys, 0, NULL, NULL);
    if (f->id == 2) {
        uint8_t sig[PORS_S1_MAX_SIGNATURE_LEN];
        size_t len, written;
        message.action.call_rekey.call.nonce = UINT32_MAX;
        CHECK(pors_s1_sign(keys[0], &message, sig, sizeof(sig), &len) == PORS_S1_OK);
        CHECK(pors_s1_verify(&f->public_keys[0], &message, sig, len) == PORS_S1_OK);
        message.action.call_rekey.is_carry = 0;
        REJECT(pors_s1_verify(&f->public_keys[0], &message, sig, len) == PORS_S1_INVALID_NONCE);
        REJECT(pors_s1_sign(keys[0], &message, sig, sizeof(sig), &written) ==
               PORS_S1_INVALID_NONCE && written == 0);
    }
}

static void test_over_top_digit_cap(const struct fixture *f, const char *entry,
                                    pors_s1_keypair *const keys[4])
{
    pors_s1_message call = f->call;
    uint8_t wire[MAX_ENVELOPE], header[MAX_ENVELOPE], sig[PORS_S1_MAX_SIGNATURE_LEN];
    size_t wire_len = hex_string(member(entry, "calldata"), wire, sizeof(wire));
    size_t first_len = (size_t)number(member(entry, "first_sig_bytes"));
    size_t sig_len = 0, stripped_len = 123;

    REQUIRE(wire_len == number(member(entry, "bytes")) && wire_len >= 52);
    /* The over-cap envelope signs a different value from the ordinary CALL. */
    memcpy(call.action.call.value, wire + 34, sizeof(call.action.call.value));
    size_t offset = envelope_header(header, &call, f->mask);
    REQUIRE(offset < wire_len && first_len >= PORS_S1_HEADER_LEN && first_len < wire_len - offset);
    CHECK(memcmp(wire, header, offset) == 0);
    REJECT(pors_s1_verify(&f->public_keys[0], &call, wire + offset, first_len) ==
           PORS_S1_TOO_MANY_TOP_DIGITS);
    REJECT(pors_s1_strip_signature(&f->public_keys[0], &call, 4, wire + offset, first_len,
                                   &stripped_len) == PORS_S1_TOO_MANY_TOP_DIGITS &&
           stripped_len == 0);
    /* Signing the same message skips the over-cap ctrW and produces a valid signature. */
    CHECK(pors_s1_sign(keys[0], &call, sig, sizeof(sig), &sig_len) == PORS_S1_OK);
    CHECK(sig_len == first_len && memcmp(sig, wire + offset, 20) == 0 &&
          memcmp(sig + 20, wire + offset + 20, 3) != 0);
    CHECK(pors_s1_verify(&f->public_keys[0], &call, sig, sig_len) == PORS_S1_OK);
    offset += first_len;
    CHECK(pors_s1_verify(&f->public_keys[3], &call, wire + offset, wire_len - offset) ==
          PORS_S1_OK);
}

static void test_caches(const struct fixture *f, const char *top,
                        pors_s1_keypair *const keys[4],
                        uint8_t full[2][PORS_S1_MAX_SIGNATURE_LEN], const size_t full_len[2])
{
    const unsigned int depths[] = {4, 6, 8};
    const char *cache_fields[] = {"t4", "t6", "t8"};
    const char *call_fields[] = {"call_t4", "call_t6", "call_t8"};

    for (size_t mode = 0; mode < sizeof(depths)/sizeof(depths[0]); ++mode) {
        unsigned int t = depths[mode];
        size_t per_slot = ((size_t)1 << t)*20;
        uint8_t nodes[4*MAX_SLOT_CACHE], computed[MAX_SLOT_CACHE];
        uint8_t wire[MAX_ENVELOPE], actual[MAX_ENVELOPE];
        size_t wire_len = hex_string(member(member(top, call_fields[mode]), "calldata"),
                                     wire, sizeof(wire));
        size_t offset = envelope_header(actual, &f->call, f->mask | 0x80);
        hex_field(member(top, "caches"), cache_fields[mode], nodes, 4*per_slot);
        for (unsigned int slot = 0; slot < 4; ++slot) {
            const pors_s1_public_key *pk = &f->public_keys[slot];
            pors_s1_cache *cache = NULL;
            uint8_t *expected = nodes + slot*per_slot;
            CHECK(pors_s1_export_cache(keys[slot], t, computed, per_slot) == PORS_S1_OK);
            CHECK(memcmp(expected, computed, per_slot) == 0);
            ++caches;
            CHECK(pors_s1_import_cache(&cache, pk, t, expected, per_slot) == PORS_S1_OK);
            if (slot == 0 || slot == 3) {
                unsigned int i = slot/3;
                size_t len, bad_len = 123;
                pors_s1_message bad_call = f->call;
                uint8_t tampered[PORS_S1_MAX_SIGNATURE_LEN];
                CHECK(pors_s1_strip_signature(pk, &f->call, t, full[i], full_len[i], &len) ==
                      PORS_S1_OK);
                CHECK(len == full_len[i] - 20*t && offset + len <= wire_len);
                CHECK(pors_s1_verify_cached(cache, &f->call, wire + offset, len) == PORS_S1_OK);
                REJECT(pors_s1_verify_cached(cache, &f->call, wire + offset, len - 1) ==
                       PORS_S1_INVALID_LENGTH);
                REJECT(pors_s1_verify_cached(cache, &f->call, full[i], full_len[i]) ==
                       PORS_S1_INVALID_LENGTH);
                bad_call.action.call.nonce = UINT32_MAX;
                REJECT(pors_s1_verify_cached(cache, &bad_call, wire + offset, len) ==
                       PORS_S1_INVALID_NONCE);
                memcpy(tampered, wire + offset, len);
                tampered[len - 1] ^= 1;
                REJECT(pors_s1_verify_cached(cache, &f->call, tampered, len) ==
                       PORS_S1_WRONG_ROOT);
                memcpy(tampered, full[i], full_len[i]);
                tampered[full_len[i] - 1] ^= 1;
                REJECT(pors_s1_strip_signature(pk, &f->call, t, tampered, full_len[i], &bad_len) ==
                       PORS_S1_WRONG_ROOT && bad_len == 0);
                REJECT(pors_s1_strip_signature(pk, &f->call, 3, full[i], full_len[i], &bad_len) ==
                       PORS_S1_INVALID_CACHE && bad_len == 0);
                memcpy(actual + offset, full[i], len);
                offset += len;
                ++stripped;
            }
            pors_s1_cache_free(cache);
            REJECT(pors_s1_export_cache(keys[slot], 3, computed, per_slot) ==
                   PORS_S1_INVALID_CACHE);
            REJECT(pors_s1_export_cache(keys[slot], 9, computed, per_slot) ==
                   PORS_S1_INVALID_CACHE);
            REJECT(pors_s1_export_cache(keys[slot], t, computed, per_slot - 1) ==
                   PORS_S1_INVALID_LENGTH);
            REJECT(pors_s1_import_cache(&cache, pk, 3, expected, per_slot) ==
                   PORS_S1_INVALID_CACHE && cache == NULL);
            REJECT(pors_s1_import_cache(&cache, pk, 9, expected, per_slot) ==
                   PORS_S1_INVALID_CACHE && cache == NULL);
            REJECT(pors_s1_import_cache(&cache, pk, t, expected, per_slot - 1) ==
                   PORS_S1_INVALID_LENGTH && cache == NULL);
            expected[0] ^= 1;
            REJECT(pors_s1_import_cache(&cache, pk, t, expected, per_slot) == PORS_S1_WRONG_ROOT);
            REQUIRE(cache == NULL);
            expected[0] ^= 1;
        }
        CHECK(offset == wire_len && memcmp(actual, wire, wire_len) == 0);
        ++envelopes;
    }
}

static void test_profile(const char *top, const char *profile, const char *call_rekey, int bench)
{
    struct fixture f = {0};
    pors_s1_keypair *keys[4] = {NULL};
    uint8_t saved[2][PORS_S1_MAX_SIGNATURE_LEN];
    size_t saved_len[2];
    read_fixture(&f, top, profile);

    if (!bench) {
        const pors_s1_params *p = pors_s1_get_params(f.id);
        printf("ID %u: generating %s fixture keys\n", f.id, f.id == 8 ? "four" : "two");
        fflush(stdout);
        for (unsigned int slot = 0; slot < 4; ++slot) {
            const pors_s1_public_key *pk = &f.public_keys[slot];
            if (f.id != 8 && slot != 0 && slot != 3)
                continue;
            CHECK(pors_s1_keygen(&keys[slot], f.id, slot, pk->generation, pk->p, f.seed[slot]) ==
                  PORS_S1_OK);
            CHECK(memcmp(pors_s1_get_public_key(keys[slot])->root, pk->root, 20) == 0);
            ++roots;
        }
        if (f.id != 8) {
            CHECK(p->n == number(member(profile, "n")) && p->h == number(member(profile, "h")) &&
                  p->H == number(member(profile, "H")) && p->k == number(member(profile, "k")) &&
                  p->z == number(member(profile, "z")) && p->L == number(member(profile, "L")) &&
                  p->S == number(member(profile, "S")) && p->m_max == number(member(profile, "m_max")) &&
                  p->top_cap == p->L);
        }
    }

    test_envelope(&f, member(profile, f.id == 8 ? "call_t0" : "call"),
                  &f.call, keys, bench, saved, saved_len);
    if (bench)
        return;
    test_envelope(&f, member(profile, "rekey"), &f.rekey, keys, 0, NULL, NULL);
    test_call_rekey_kats(&f, call_rekey, keys);
    if (f.id == 8) {
        test_caches(&f, top, keys, saved, saved_len);
        test_over_top_digit_cap(&f, member(top, "call_t0_over_top_digit_cap"), keys);
    }
    for (size_t i = 0; i < 4; ++i)
        pors_s1_keypair_free(keys[i]);
    printf("ID %u: byte-for-byte fixture parity\n", f.id);
}

int main(int argc, char **argv)
{
    int bench = argc == 2 && strcmp(argv[1], "--verify-bench") == 0;
    char *v1, *v2, *extensions = NULL;
    const char *profiles;

    if (argc != 1 && !bench) {
        fprintf(stderr, "usage: %s [--verify-bench]\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (!bench) {
        pors_s1_keypair *key = NULL;
        const uint8_t seed[32] = {0}, p[20] = {0};
        test_hashes();
        test_adrs();
        test_octopus_count();
        test_wots_digits();
        test_pors_batches();
        test_bad_rekey_kats();
        test_bad_tail_kats();
        REJECT(pors_s1_keygen(NULL, 1, 0, 0, p, seed) == PORS_S1_INVALID_ARGUMENT);
        REJECT(pors_s1_keygen(&key, 1, 0, 0, NULL, seed) == PORS_S1_INVALID_ARGUMENT && key == NULL);
        REJECT(pors_s1_keygen(&key, 1, 0, 0, p, NULL) == PORS_S1_INVALID_ARGUMENT && key == NULL);
        REJECT(pors_s1_keygen(&key, 255, 0, 0, p, seed) == PORS_S1_INVALID_PARAM);
        REJECT(pors_s1_keygen(&key, 1, 4, 0, p, seed) == PORS_S1_INVALID_SLOT);
        REJECT(pors_s1_keygen(&key, 1, 0, UINT32_MAX, p, seed) == PORS_S1_INVALID_ARGUMENT);
    }
    v1 = load_json("pors_s1_kats.json");
    v2 = load_json("pors_s1_v2_kats.json");
    profiles = member(v1, "profiles");
    if (bench) {
        test_profile(v1, element(profiles, 0), NULL, 1);
    } else {
        extensions = load_json("pors_s1_extensions_kats.json");
        const char *auto_rekey = member(extensions, "auto_rekey");
        for (unsigned int i = 0; i < 3; ++i)
            test_profile(v1, element(profiles, i), element(auto_rekey, i), 0);
    }
    test_profile(v2, v2, member(v2, "call_rekey"), bench);
    free(extensions);
    free(v2);
    free(v1);

    if (!bench)
        printf("PASS: %u checks, including %u rejections; %u roots, %u full signatures, "
               "%u stripped signatures, %u slot caches, %u envelopes\n",
               checks, negatives, roots, signatures, stripped, caches, envelopes);
    return EXIT_SUCCESS;
}
