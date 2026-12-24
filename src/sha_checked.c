// SPDX-License-Identifier: Apache-2.0
// Core's SHA hooks have no error return. Never continue signing after a
// failed PSA call. Keep the PSA operation layout for Ed25519 cancellation.
#include <memzero.h>
#include <sha.h>
#ifdef NRF52840_XXAA
#include <nrf.h>
#else
#include <stdlib.h>
#endif

static _Noreturn void hash_fatal(void) {
#ifdef NRF52840_XXAA
    NVIC_SystemReset();
#else
    abort();
#endif
}

static void checked_init(psa_hash_operation_t *op, psa_algorithm_t alg) {
    *op = psa_hash_operation_init();
    if (psa_crypto_init() != PSA_SUCCESS || psa_hash_setup(op, alg) != PSA_SUCCESS) hash_fatal();
}

static void checked_update(psa_hash_operation_t *op, const uint8_t *data, size_t len) {
    if (len && psa_hash_update(op, data, len) != PSA_SUCCESS) hash_fatal();
}

static void checked_final(psa_hash_operation_t *op, uint8_t *digest, size_t size) {
    size_t written = 0;
    psa_status_t status = psa_hash_finish(op, digest, size, &written);
    memzero(op, sizeof(*op));
    if (status != PSA_SUCCESS || written != size) {
        memzero(digest, size);
        hash_fatal();
    }
}

#ifndef ENABLE_CC310
void sha1_init(sha1_ctx_t *ctx) { checked_init(&ctx->op, PSA_ALG_SHA_1); }
void sha1_update(sha1_ctx_t *ctx, const uint8_t *data, size_t len) { checked_update(&ctx->op, data, len); }
void sha1_final(sha1_ctx_t *ctx, uint8_t digest[SHA1_DIGEST_LENGTH]) {
    checked_final(&ctx->op, digest, SHA1_DIGEST_LENGTH);
}

void sha256_init(sha256_ctx_t *ctx) { checked_init(&ctx->op, PSA_ALG_SHA_256); }
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) { checked_update(&ctx->op, data, len); }
void sha256_final(sha256_ctx_t *ctx, uint8_t digest[SHA256_DIGEST_LENGTH]) {
    checked_final(&ctx->op, digest, SHA256_DIGEST_LENGTH);
}
#endif

void sha512_init(sha512_ctx_t *ctx) { checked_init(&ctx->op, PSA_ALG_SHA_512); }
void sha512_update(sha512_ctx_t *ctx, const uint8_t *data, size_t len) { checked_update(&ctx->op, data, len); }
void sha512_final(sha512_ctx_t *ctx, uint8_t digest[SHA512_DIGEST_LENGTH]) {
    checked_final(&ctx->op, digest, SHA512_DIGEST_LENGTH);
}
