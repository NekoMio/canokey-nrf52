// SPDX-License-Identifier: Apache-2.0
// Include the port to control readiness and inspect the private workspaces.
#define CC310_RSA4096_KAT 1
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

static unsigned next_byte, overflows, reseeds;
static bool fail_reseed;
CRYSError_t CRYS_RND_Reseeding(void *state, CRYS_RND_WorkBuff_t *scratch) {
    assert(state == &rnd_state && scratch != &cc310_work.rnd_work);
    memset(scratch, 0xcc, sizeof(*scratch));
    ++reseeds;
    return fail_reseed ? 1 : CRYS_OK;
}
CRYSError_t CRYS_RND_GenerateVector(void *state, uint16_t len, uint8_t *out) {
    assert(state == &rnd_state && len == 1);
    if (overflows) {
        --overflows;
        return CRYS_RND_RESEED_COUNTER_OVERFLOW_ERROR;
    }
    if (next_byte > 255) return 1;
    *out = (uint8_t)next_byte++;
    return CRYS_OK;
}

static void test_reseed(void) {
    uint8_t out;
    overflows = 1;
    assert(cc310_random_bytes(&out, 1) && reseeds == 1 && !cc310_busy);
    memset(&cc310_work, 0x5a, sizeof(cc310_work));
    cc310_busy = true;
    overflows = 1;
    assert(mr_rng(&rnd_state, &out, 1) == 0 && reseeds == 2);
    overflows = 2;
    assert(cc310_rng(&rnd_state, 1, &out) == CRYS_RND_RESEED_COUNTER_OVERFLOW_ERROR && reseeds == 3);
    overflows = 1;
    fail_reseed = true;
    assert(mr_rng(&rnd_state, &out, 1) != 0 && reseeds == 4 && next_byte == 2);
    for (size_t i = 0; i < sizeof(cc310_work); ++i) assert(((uint8_t *)&cc310_work)[i] == 0x5a);
    memzero(&cc310_work, sizeof(cc310_work));
    fail_reseed = cc310_busy = false;
    next_byte = 0;
}

static void test_mr_bases(void) {
    mbedtls_mpi x, bound;
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&bound);
    assert(mbedtls_mpi_lset(&bound, 250) == 0); // P = 251
    uint8_t out;
    for (unsigned expected = 2; expected <= 249; ++expected) {
        assert(mr_sample_base(&x, &bound, &out, 1) == 0 && out == expected);
    }
    // Reject 250..255, then propagate the RNG failure.
    assert(mr_sample_base(&x, &bound, &out, 1) != 0 && next_byte == 256);
    mbedtls_mpi_free(&bound);
    mbedtls_mpi_free(&x);
}

static unsigned rsa_calls, rsa_pub_calls;
static enum { RSA_FAIL_BUILD, RSA_OK, RSA_BAD_RESULT, RSA_FAIL_SECOND } rsa_mode;
static mbedtls_mpi mock_mod, mock_exp, mock_pub_mod, mock_pub_exp;
CRYSError_t CRYS_RSA_Build_PubKey(CRYS_RSAUserPubKey_t *pub, uint8_t *e, uint16_t el,
                                  uint8_t *n, uint16_t nl) {
    ++rsa_pub_calls;
    if (rsa_mode == RSA_FAIL_BUILD) return 1;
    assert(cc310_busy && nl <= 256 && el <= E_LENGTH);
    assert(mbedtls_mpi_read_binary(&mock_pub_mod, n, nl) == 0);
    assert(mbedtls_mpi_read_binary(&mock_pub_exp, e, el) == 0);
    return CRYS_OK;
}
CRYSError_t CRYS_RSA_PRIM_Encrypt(CRYS_RSAUserPubKey_t *pub, CRYS_RSAPrimeData_t *tmp,
                                  uint8_t *in, uint16_t len, uint8_t *out) {
    assert(cc310_busy && len <= 256);
    mbedtls_mpi base, result;
    mbedtls_mpi_init(&base);
    mbedtls_mpi_init(&result);
    assert(mbedtls_mpi_read_binary(&base, in, len) == 0);
    assert(mbedtls_mpi_exp_mod(&result, &base, &mock_pub_exp, &mock_pub_mod, NULL) == 0);
    assert(mbedtls_mpi_write_binary(&result, out, len) == 0);
    mbedtls_mpi_free(&base);
    mbedtls_mpi_free(&result);
    return CRYS_OK;
}
CRYSError_t CRYS_RSA_Build_PrivKey(CRYS_RSAUserPrivKey_t *priv, uint8_t *d, uint16_t dl,
                                    uint8_t *e, uint16_t el, uint8_t *n, uint16_t nl) {
    ++rsa_calls;
    if (rsa_mode == RSA_FAIL_BUILD) return 1;
    assert(cc310_busy && (nl == 128 || nl == 256) && dl <= nl && el == 3);
    if (nl == 256) assert(!memcmp(n, rsa_calls == 1 ? kat_key.p : kat_key.q, nl));
    assert(mbedtls_mpi_read_binary(&mock_mod, n, nl) == 0);
    assert(mbedtls_mpi_read_binary(&mock_exp, d, dl) == 0);
    return CRYS_OK;
}
CRYSError_t CRYS_RSA_PRIM_Decrypt(CRYS_RSAUserPrivKey_t *priv, CRYS_RSAPrimeData_t *tmp,
                                 uint8_t *in, uint16_t len, uint8_t *out) {
    assert(cc310_busy && (len == 128 || len == 256));
    if (rsa_mode == RSA_FAIL_SECOND && rsa_calls == 2) return 1;
    mbedtls_mpi base, result;
    mbedtls_mpi_init(&base);
    mbedtls_mpi_init(&result);
    assert(mbedtls_mpi_read_binary(&base, in, len) == 0);
    assert(mbedtls_mpi_exp_mod(&result, &base, &mock_exp, &mock_mod, NULL) == 0);
    assert(mbedtls_mpi_write_binary(&result, out, len) == 0);
    mbedtls_mpi_free(&base);
    mbedtls_mpi_free(&result);
    if (rsa_mode == RSA_BAD_RESULT && rsa_calls == 2) out[len - 1] ^= 1;
    return CRYS_OK;
}

static void test_rsa4096(void) {
    mbedtls_mpi_init(&mock_mod);
    mbedtls_mpi_init(&mock_exp);
    mbedtls_mpi_init(&mock_pub_mod);
    mbedtls_mpi_init(&mock_pub_exp);
    rsa_mode = RSA_OK;
    rsa_calls = rsa_pub_calls = 0;
    assert(cc310_rsa4096_kat() && rsa_calls == 2 && rsa_pub_calls == 0);
    rsa_mode = RSA_BAD_RESULT;
    rsa_calls = 0;
    assert(!cc310_rsa4096_kat() && kat_hw_ops == 2 && !kat_sw_ops);
    rsa_mode = RSA_FAIL_SECOND;
    rsa_calls = 0;
    assert(!cc310_rsa4096_kat() && kat_hw_ops == 1 && kat_sw_ops == 1);
    mbedtls_mpi_free(&mock_pub_exp);
    mbedtls_mpi_free(&mock_pub_mod);
    mbedtls_mpi_free(&mock_exp);
    mbedtls_mpi_free(&mock_mod);
}

static void test_rsa(void) {
    rsa_key_t key = {0};
    assert(sw_rsa_generate_key(&key, 2048) == 0);
    // Exercise RSA-2048 hardware private op + hardware CRT verification.
    mbedtls_mpi_init(&mock_mod);
    mbedtls_mpi_init(&mock_exp);
    mbedtls_mpi_init(&mock_pub_mod);
    mbedtls_mpi_init(&mock_pub_exp);
    rsa_mode = RSA_OK;
    rsa_calls = rsa_pub_calls = 0;
    assert(rsa_check_crt(&key) == 0 && rsa_calls == 2 && rsa_pub_calls == 1);
    rsa_mode = RSA_BAD_RESULT;
    rsa_calls = rsa_pub_calls = 0;
    assert(rsa_check_crt(&key) < 0 && rsa_calls == 2 && rsa_pub_calls == 1);
    mbedtls_mpi_free(&mock_pub_exp);
    mbedtls_mpi_free(&mock_pub_mod);
    mbedtls_mpi_free(&mock_exp);
    mbedtls_mpi_free(&mock_mod);
    rsa_mode = RSA_FAIL_BUILD;
    rsa_calls = rsa_pub_calls = 0;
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
    test_reseed();
    test_mr_bases();
    test_rsa();
    test_rsa4096();
    test_sm2();
    test_hash();
    test_aes(AES_MODE_ECB, AES_OP_ENCRYPT);
    test_aes(AES_MODE_ECB, AES_OP_DECRYPT);
    test_aes(AES_MODE_CBC, AES_OP_ENCRYPT);
    test_aes(AES_MODE_CBC, AES_OP_DECRYPT);
    // Verify software AES-192 / AES-256 ECB & CBC in-place roundtrips.
    {
        uint8_t k256[32] = {3}, iv[16] = {5}, pt[64], ct[64], dec[64];
        for (size_t i = 0; i < sizeof(pt); ++i) pt[i] = (uint8_t)(i * 7 + 3);
        memcpy(ct, pt, sizeof(pt));
        assert(aes_crypt(AES_MODE_CBC, AES_OP_ENCRYPT, AES_KEY_256, k256, iv, ct, ct, sizeof(ct)) == 0);
        assert(memcmp(ct, pt, sizeof(pt)) != 0);
        memcpy(dec, ct, sizeof(ct));
        assert(aes_crypt(AES_MODE_CBC, AES_OP_DECRYPT, AES_KEY_256, k256, iv, dec, dec, sizeof(dec)) == 0);
        assert(memcmp(dec, pt, sizeof(pt)) == 0);
        assert(aes192_enc(pt, ct, k256) == 0 && aes192_dec(ct, dec, k256) == 0 && !memcmp(dec, pt, 16));
        assert(aes256_enc(pt, ct, k256) == 0 && aes256_dec(ct, dec, k256) == 0 && !memcmp(dec, pt, 16));
    }
    test_ecdh();
    // Verify trimmed PSA config still provides SHA-384 for CTAP2 ES384 under ENABLE_CC310=1.
    {
        static const uint8_t sha384_abc[48] = {
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
            0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
            0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
            0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
        };
        uint8_t digest[48] = {0};
        size_t hash_len = 0;
        assert(psa_crypto_init() == PSA_SUCCESS);
        assert(psa_hash_compute(PSA_ALG_SHA_384, (const uint8_t *)"abc", 3,
                                digest, sizeof(digest), &hash_len) == PSA_SUCCESS);
        assert(hash_len == sizeof(sha384_abc) && memcmp(digest, sha384_abc, sizeof(sha384_abc)) == 0);
    }
    return 0;
}
