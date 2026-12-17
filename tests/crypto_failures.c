// SPDX-License-Identifier: Apache-2.0
// Exercise the same checked software hooks used when CC310 is unavailable.
#include "../src/cc310.c"
#include <assert.h>
#include <nrf_entropy.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static enum { OK, SETUP_ERROR, UPDATE_ERROR, FINISH_ERROR, SHORT_RESULT } fault;
psa_status_t __real_psa_hash_setup(psa_hash_operation_t *, psa_algorithm_t);
psa_status_t __real_psa_hash_update(psa_hash_operation_t *, const uint8_t *, size_t);
psa_status_t __real_psa_hash_finish(psa_hash_operation_t *, uint8_t *, size_t, size_t *);
psa_status_t __wrap_psa_hash_setup(psa_hash_operation_t *op, psa_algorithm_t alg) {
    return fault == SETUP_ERROR ? PSA_ERROR_HARDWARE_FAILURE : __real_psa_hash_setup(op, alg);
}
psa_status_t __wrap_psa_hash_update(psa_hash_operation_t *op, const uint8_t *data, size_t len) {
    return fault == UPDATE_ERROR ? PSA_ERROR_HARDWARE_FAILURE : __real_psa_hash_update(op, data, len);
}
psa_status_t __wrap_psa_hash_finish(psa_hash_operation_t *op, uint8_t *out, size_t len, size_t *written) {
    if (fault == FINISH_ERROR) return PSA_ERROR_HARDWARE_FAILURE;
    psa_status_t rc = __real_psa_hash_finish(op, out, len, written);
    if (fault == SHORT_RESULT && rc == PSA_SUCCESS) --*written;
    return rc;
}

static void test_sha(void) {
    void (*hash[])(const uint8_t *, size_t, uint8_t *) = {sha1_raw, sha256_raw, sha512_raw};
    const psa_algorithm_t alg[] = {PSA_ALG_SHA_1, PSA_ALG_SHA_256, PSA_ALG_SHA_512};
    uint8_t out[64], ref[64], msg[] = {1, 2, 3};
    size_t written;
    for (unsigned i = 0; i < 3; ++i) {
        hash[i](msg, sizeof(msg), out);
        assert(psa_hash_compute(alg[i], msg, sizeof(msg), ref, sizeof(ref), &written) == PSA_SUCCESS);
        assert(!memcmp(out, ref, written));
        for (int f = SETUP_ERROR; f <= SHORT_RESULT; ++f) {
            pid_t child = fork();
            assert(child >= 0);
            if (!child) {
                fault = f;
                hash[i](msg, sizeof(msg), out);
                _exit(0); // A silent return must fail this test.
            }
            int status;
            assert(waitpid(child, &status, 0) == child);
            assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
        }
    }
}

static bool fail_mul, fail_random;
typedef int (*rng_fn)(void *, unsigned char *, size_t);
int __real_mbedtls_ecp_mul(mbedtls_ecp_group *, mbedtls_ecp_point *, const mbedtls_mpi *,
                           const mbedtls_ecp_point *, rng_fn, void *);
int __wrap_mbedtls_ecp_mul(mbedtls_ecp_group *g, mbedtls_ecp_point *r, const mbedtls_mpi *d,
                           const mbedtls_ecp_point *p, rng_fn rng, void *ctx) {
    if (!fail_mul) return __real_mbedtls_ecp_mul(g, r, d, p, rng, ctx);
    assert(mbedtls_mpi_lset(&r->X, 1) == 0); // a nonzero intermediate is not a valid result
    return MBEDTLS_ERR_ECP_ALLOC_FAILED;
}
int __real_mbedtls_mpi_fill_random(mbedtls_mpi *, size_t, rng_fn, void *);
int __wrap_mbedtls_mpi_fill_random(mbedtls_mpi *v, size_t len, rng_fn rng, void *ctx) {
    return fail_random ? MBEDTLS_ERR_MPI_ALLOC_FAILED : __real_mbedtls_mpi_fill_random(v, len, rng, ctx);
}

static size_t digest_len;
int __wrap_mbedtls_ecdsa_sign(mbedtls_ecp_group *g, mbedtls_mpi *r, mbedtls_mpi *s, const mbedtls_mpi *d,
                             const unsigned char *digest, size_t len, rng_fn rng, void *ctx) {
    digest_len = len;
    return -1;
}

static void test_ecc(void) {
    ecc_key_t key = {0};
    uint8_t sig[132], msg[64] = {1}, zero[132] = {0}, peer[32] = {9}, secret[32];
    key.pri[31] = 1;
    fail_mul = true;
    key_type_t types[] = {ED25519, X25519, SECP256R1};
    for (size_t i = 0; i < 3; ++i) {
        memset(key.pub, 0xa5, sizeof(key.pub));
        assert(ecc_complete_key(types[i], &key) < 0);
        assert(!memcmp(key.pub, zero, PUBLIC_KEY_LENGTH[types[i]]));
    }
    assert(ecdh(X25519, key.pri, peer, secret) < 0 && !memcmp(secret, zero, 32));
    assert(ecc_sign(ED25519, &key, msg, 32, sig) < 0 && !memcmp(sig, zero, 64));
    fail_mul = false;
    assert(ecc_complete_key(SECP256R1, &key) == 0);
    assert(ecc_complete_key(ED25519, &key) == 0);
    assert(ecc_sign(ED25519, &key, msg, 32, sig) == 0);
    assert(ecdh(X25519, key.pri, peer, secret) == 0);
    peer[31] = 128;
    assert(ecdh(X25519, key.pri, peer, sig) == 0 && !memcmp(secret, sig, 32));
    assert(ecc_sign(SECP384R1, &key, msg, 32, sig) < 0 && digest_len == 32);
    digest_len = 0;
    assert(ecc_sign(SECP521R1, &key, msg, 64, sig) < 0 && digest_len == 64);
    fail_random = true;
    memset(sig, 0xa5, sizeof(sig));
    assert(ecc_sign(SM2, &key, msg, 32, sig) < 0 && !memcmp(sig, zero, 64));
    fail_random = false;
    memcpy(key.pri, sm2_n_be, 32);
    --key.pri[31];
    assert(!ecc_verify_private_key(SM2, &key));
}

int main(void) {
    test_sha();
    test_ecc();
    rsa_key_t key = {0};
    assert(rsa_generate_key(&key, 4112) < 0 && rsa_generate_key(&key, 2049) < 0);
    uint8_t data[4] = {0};
    available = 4;
    assert(nrf_entropy_read(data, 4) && !running && data[0] == 4 && data[3] == 1);
    available = 2;
    assert(!nrf_entropy_read(data, 4) && !running && !memcmp(data, (uint8_t[4]){0}, 4));
    return 0;
}
