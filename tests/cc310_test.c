// SPDX-License-Identifier: Apache-2.0
// Include the port to control readiness and inspect the private workspaces.
#include "../src/cc310.c"
#include <assert.h>
#include <hmac.h>

static long outstanding;
void *__real_calloc(size_t n, size_t size);
void __real_free(void *ptr);

void *__wrap_calloc(size_t n, size_t size) {
    void *ptr = __real_calloc(n, size);
    if (ptr) ++outstanding;
    return ptr;
}

void __wrap_free(void *ptr) {
    if (ptr) --outstanding;
    __real_free(ptr);
}

static void test_sm2(void) {
    long before = outstanding;
    for (int i = 0; i < 10; ++i) {
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        assert(sw_load_group(&grp, SM2) == 0);
        assert(outstanding > before);
        mbedtls_ecp_group_free(&grp);
        assert(outstanding == before);
    }
}

static enum { HASH_OK, HASH_INIT_ERR, HASH_UPDATE_ERR, HASH_FINISH_ERR } hash_fault;
static unsigned hash_calls;
static CRYS_HASH_OperationMode_t hash_mode;
static uint8_t hash_input[sizeof(sha256_ctx_t)];
static size_t hash_len;

CRYSError_t CRYS_HASH_Init(CRYS_HASHUserContext_t *ctx, CRYS_HASH_OperationMode_t mode) {
    assert(cc310_busy);
    ++hash_calls;
    hash_mode = mode;
    hash_len = 0;
    return hash_fault == HASH_INIT_ERR ? 1 : CRYS_OK;
}

CRYSError_t CRYS_HASH_Update(CRYS_HASHUserContext_t *ctx, uint8_t *data, size_t len) {
    assert(hash_len == 0 && len <= sizeof(hash_input));
    memcpy(hash_input, data, len);
    hash_len = len;
    return hash_fault == HASH_UPDATE_ERR ? 1 : CRYS_OK;
}

CRYSError_t CRYS_HASH_Finish(CRYS_HASHUserContext_t *ctx, CRYS_HASH_Result_t result) {
    if (hash_fault == HASH_FINISH_ERR) {
        memset(result, 0xa5, SHA256_DIGEST_LENGTH);
        return 1;
    }
    if (hash_mode == CRYS_HASH_SHA1_mode) return mbedtls_sha1(hash_input, hash_len, (uint8_t *)result);
    assert(hash_mode == CRYS_HASH_SHA256_mode);
    return mbedtls_sha256(hash_input, hash_len, (uint8_t *)result, 0);
}

static void test_hash(void) {
    const size_t cap = sizeof(((cc310_hash_ctx_t *)0)->state.bytes);
    const size_t sizes[] = {0, 1, 64, 65, cap, cap + 1, 1024};
    uint8_t data[1024], expected[32], actual[32];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (uint8_t)(13 * i + 1);
    // Simulate early returns in applets which never call final().
    sha256_ctx_t abandoned[8];
    for (size_t i = 0; i < 8; ++i) {
        sha256_init(&abandoned[i]);
        sha256_update(&abandoned[i], data, 65);
    }
    assert(hash_calls == 0);
    for (hash_fault = HASH_OK; hash_fault <= HASH_FINISH_ERR; ++hash_fault) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            size_t n = sizes[i];
            unsigned before = hash_calls;
            sha1_ctx_t a;
            sha256_ctx_t b;
            sha1_init(&a);
            sha256_init(&b);
            for (size_t pos = 0; pos < n;) {
                size_t len = n - pos > 31 ? 31 : n - pos;
                sha1_update(&a, data + pos, len);
                sha256_update(&b, data + pos, len);
                pos += len;
            }
            sha1_final(&a, actual);
            assert(mbedtls_sha1(data, n, expected) == 0 && !memcmp(actual, expected, 20));
            sha256_final(&b, actual);
            assert(mbedtls_sha256(data, n, expected, 0) == 0 && !memcmp(actual, expected, 32));
            assert(!cc310_busy && hash_calls == before + (n <= cap ? 2 : 0));
        }
        // RFC 4231, case 1: both inner and outer hashes span multiple blocks.
        static const uint8_t mac[] = {
            0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
            0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7,
        };
        uint8_t key[20];
        memset(key, 0x0b, sizeof(key));
        hmac_sha256(key, sizeof(key), (const uint8_t *)"Hi There", 8, actual);
        assert(!memcmp(actual, mac, sizeof(mac)));
    }
    cc310_busy = true;
    sha256_final(&abandoned[0], actual);
    assert(cc310_busy && mbedtls_sha256(data, 65, expected, 0) == 0 && !memcmp(actual, expected, 32));
    cc310_busy = false;
}

// Successful hardware chunks return the corresponding known software result.
static struct {
    const uint8_t *expected;
    size_t done;
    bool fail_second_block;
    bool short_finish;
} aes_mock;

SaSiError_t SaSi_AesInit(SaSiAesUserContext_t *ctx, SaSiAesEncryptMode_t dir,
                         SaSiAesOperationMode_t mode, SaSiAesPaddingType_t padding) {
    aes_mock.done = 0;
    return SASI_OK;
}
SaSiError_t SaSi_AesSetIv(SaSiAesUserContext_t *ctx, SaSiAesIv_t iv) { return SASI_OK; }
SaSiError_t SaSi_AesSetKey(SaSiAesUserContext_t *ctx, SaSiAesKeyType_t type, void *key, size_t len) { return SASI_OK; }
SaSiError_t SaSi_AesFree(SaSiAesUserContext_t *ctx) { return SASI_OK; }

SaSiError_t SaSi_AesBlock(SaSiAesUserContext_t *ctx, uint8_t *in, size_t n, uint8_t *out) {
    if (aes_mock.fail_second_block && aes_mock.done) return 1;
    memcpy(out, aes_mock.expected + aes_mock.done, n);
    aes_mock.done += n;
    return SASI_OK;
}

SaSiError_t SaSi_AesFinish(SaSiAesUserContext_t *ctx, size_t size, uint8_t *in,
                           size_t len, uint8_t *out, size_t *written) {
    memset(out, 0xa5, len);
    *written = 0;
    return aes_mock.short_finish ? SASI_OK : 1;
}

static void test_aes(aes_mode_t mode, aes_operation_t op) {
    uint8_t key[16] = {7}, iv[16] = {9}, input[528], ref[528], buf[528];
    for (size_t i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)(i ^ (i >> 4));
    cc310_ready = false;
    assert(aes_crypt(mode, op, AES_KEY_128, key, iv, input, ref, sizeof(input)) == 0);
    cc310_ready = true;
    aes_mock.expected = ref;
    for (int i = 0; i < 3; ++i) {
        aes_mock.fail_second_block = i == 0;
        aes_mock.short_finish = i == 1;
        memcpy(buf, input, sizeof(buf));
        assert(aes_crypt(mode, op, AES_KEY_128, key, iv, buf, buf, sizeof(buf)) == 0);
        assert(aes_mock.done == (i == 0 ? 256 : 512));
        assert(!cc310_busy && !memcmp(buf, ref, sizeof(buf)));
        assert(!memcmp(iv, (uint8_t[16]){9}, sizeof(iv)));
    }
}

static uint8_t generator[64];
static unsigned dh_calls;
const CRYS_ECPKI_Domain_t *CRYS_ECPKI_GetEcDomain(CRYS_ECPKI_DomainID_t id) {
    static const CRYS_ECPKI_Domain_t domain;
    return &domain;
}
CRYSError_t CRYS_ECPKI_BuildPrivKey(const CRYS_ECPKI_Domain_t *domain, const uint8_t *key, uint32_t len,
                                   CRYS_ECPKI_UserPrivKey_t *priv) {
    assert(len == 32 && key[31] == 1);
    return CRYS_OK;
}
CRYSError_t _DX_ECPKI_BuildPublKey(const CRYS_ECPKI_Domain_t *domain, uint8_t *key, uint32_t len,
                                   EC_PublKeyCheckMode_t check, CRYS_ECPKI_UserPublKey_t *pub,
                                   CRYS_ECPKI_BUILD_TempData_t *tmp) {
    assert(check == ECpublKeyPartlyCheck && len == 65 && key[0] == 4 && !memcmp(key + 1, generator, 64));
    return CRYS_OK;
}
CRYSError_t CRYS_ECDH_SVDP_DH(CRYS_ECPKI_UserPublKey_t *pub, CRYS_ECPKI_UserPrivKey_t *priv,
                              uint8_t *secret, uint32_t *len, CRYS_ECDH_TempData_t *tmp) {
    ++dh_calls;
    assert(*len == 32);
    memcpy(secret, generator, 32);
    return CRYS_OK;
}
CRYSError_t CRYS_ECMONT_Scalarmult(uint8_t *out, size_t *len, const uint8_t *priv, size_t priv_len,
                                   const uint8_t *pub, size_t pub_len, CRYS_ECMONT_TempBuff_t *tmp) {
    abort(); // Not used by P-256.
}

static void test_ecdh(void) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    assert(sw_load_group(&grp, SECP256R1) == 0);
    assert(mbedtls_mpi_write_binary(&grp.G.X, generator, 32) == 0);
    assert(mbedtls_mpi_write_binary(&grp.G.Y, generator + 32, 32) == 0);
    mbedtls_ecp_group_free(&grp);
    uint8_t priv[32] = {0}, point[64] = {0};
    priv[31] = 1;
    assert(ecdh(SECP256R1, priv, generator, point) == 0);
    assert(!memcmp(point, generator, 64) && dh_calls == 0);
    for (int hw = 0; hw <= 1; ++hw) {
        cc310_ready = hw;
        memset(point, 0xaa, sizeof(point));
        assert(cc310_ecdh_x(SECP256R1, priv, generator, point) == 0);
        assert(!memcmp(point, generator, 32) && point[32] == 0xaa && dh_calls == (unsigned)hw);
    }
}

static unsigned rsa_calls;
CRYSError_t CRYS_RSA_Build_PrivKey(CRYS_RSAUserPrivKey_t *priv, uint8_t *d, uint16_t dl,
                                    uint8_t *e, uint16_t el, uint8_t *n, uint16_t nl) {
    ++rsa_calls;
    return 1; // Force checked software fallback.
}
CRYSError_t CRYS_RSA_PRIM_Decrypt(CRYS_RSAUserPrivKey_t *priv, CRYS_RSAPrimeData_t *tmp,
                                 uint8_t *in, uint16_t len, uint8_t *out) {
    abort();
}

static void test_rsa(void) {
    rsa_key_t key = {0};
    assert(sw_rsa_generate_key(&key, 2048) == 0);
    assert(rsa_check_crt(&key) == 0 && rsa_calls == 1);
    key.dp[127] ^= 1;
    assert(rsa_check_crt(&key) < 0 && rsa_calls == 1); // rejected before hardware
    key.dp[127] ^= 1;
    // Valid components left-padded to a larger declared width.
    uint8_t *parts[] = {key.p, key.q, key.dp, key.dq, key.qinv};
    for (unsigned i = 0; i < 5; ++i) {
        memmove(parts[i] + 64, parts[i], 128);
        memset(parts[i], 0, 64);
    }
    key.nbits = 3072;
    uint8_t block[384] = {0};
    assert(sw_rsa_private(&key, block, block) < 0);
}

int main(void) {
    cc310_ready = true;
    test_rsa();
    test_sm2();
    test_hash();
    test_aes(AES_MODE_ECB, AES_OP_ENCRYPT);
    test_aes(AES_MODE_ECB, AES_OP_DECRYPT);
    test_aes(AES_MODE_CBC, AES_OP_ENCRYPT);
    test_aes(AES_MODE_CBC, AES_OP_DECRYPT);
    test_ecdh();
    return 0;
}
