// SPDX-License-Identifier: Apache-2.0
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <aes.h>
#include <block-cipher.h>
#include <cc310.h>
#include <common.h>
#include <device.h>
#include <ecc.h>
#include <memzero.h>
#include <rand.h>
#include <rsa.h>
#include <sha.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/private/aes.h>
#include <mbedtls/private/bignum.h>
#include <mbedtls/private/ecdsa.h>
#include <mbedtls/private/ecp.h>
#include <mbedtls/private/rsa.h>
#include <mbedtls/private/sha1.h>
#include <mbedtls/private/sha256.h>
#include <mbedtls/private/sha512.h>
#ifdef NRF52840_XXAA
#include <nrf.h>
#endif

#include <psa/crypto.h>
#ifdef ENABLE_CC310
#include <crys_common.h>
#include <crys_ec_edw_api.h>
#include <crys_ec_mont_api.h>
#include <crys_ecpki_build.h>
#include <crys_ecpki_dh.h>
#include <crys_ecpki_domain.h>
#include <crys_ecpki_ecdsa.h>
#include <crys_ecpki_kg.h>
#include <crys_hash.h>
#include <crys_rnd.h>
#include <crys_rnd_error.h>
#include <crys_rsa_build.h>
#include <crys_rsa_kg.h>
#include <crys_rsa_prim.h>
#include <sns_silib.h>
#include <ssi_aes.h>
#endif

/* External SM2 signer defined in canokey-crypto/src/ecc.c */
extern int sm2_mbedtls_dsa_sign(uint32_t algo, mbedtls_mpi *key, const uint8_t *msg, size_t msg_len, uint8_t *sig,
                                size_t *sig_len);

#ifdef ENABLE_CC310
static bool cc310_ready;
static bool cc310_busy;
static CRYS_RND_State_t rnd_state;

#ifdef DEBUG_OUTPUT
#define CC310_TICK_START() uint32_t _cc310_t0 = device_get_tick()
#define CC310_TICK_ELAPSED() ((unsigned long)(device_get_tick() - _cc310_t0))
#else
#define CC310_TICK_START() do {} while (0)
#define CC310_TICK_ELAPSED() (0UL)
#endif

/*
 * All crypto runs sequentially in main-loop thread mode. Keep the bulky CC310
 * workspaces in a shared static RAM union rather than on the stack, and always
 * wipe the active member before returning.
 */
static union {
    CRYS_RND_WorkBuff_t rnd_work;
    struct {
        CRYS_ECPKI_UserPrivKey_t priv;
        CRYS_ECPKI_UserPublKey_t pub;
        union {
            CRYS_ECPKI_KG_TempData_t kg;
            CRYS_ECDSA_SignUserContext_t sign;
            struct {
                CRYS_ECPKI_BUILD_TempData_t build;
                CRYS_ECDH_TempData_t dh;
            } ecdh;
        } tmp;
    } ecpki;
    CRYS_ECMONT_TempBuff_t ecmont;
    CRYS_ECEDW_TempBuff_t ecedw;
    SaSiAesUserContext_t aes;
    CRYS_HASHUserContext_t hash;
    struct {
        CRYS_RSAUserPrivKey_t priv;
        CRYS_RSAUserPubKey_t pub;
        union {
            CRYS_RSAPrimeData_t prime;
            struct {
                CRYS_RSAKGData_t data;
                CRYS_RSAKGFipsContext_t fips;
            } kg;
        } tmp;
    } rsa;
} cc310_work;

/* ========================================================================== */
/* Initialization and RNG helper                                              */
/* ========================================================================== */

// RSA/ECC callbacks and Miller-Rabin can request entropy while cc310_work
// holds live keys. Never alias that union. Reserve scratch only on overflow.
static __attribute__((noinline)) CRYSError_t cc310_reseed(void *state) {
    CRYS_RND_WorkBuff_t scratch;
    CRYSError_t err = CRYS_RND_Reseeding(state, &scratch);
    memzero(&scratch, sizeof(scratch));
    return err;
}

static uint32_t cc310_rng(void *state, uint16_t size, uint8_t *out) {
    CRYSError_t err = CRYS_RND_GenerateVector(state, size, out);
    if (err != CRYS_RND_RESEED_COUNTER_OVERFLOW_ERROR) return err;
    err = cc310_reseed(state);
    if (err != CRYS_OK) return err;
    return CRYS_RND_GenerateVector(state, size, out); // at most one retry
}

bool cc310_random_bytes(uint8_t *buf, size_t len) {
    if (!cc310_ready || cc310_busy) return false;
    if (len == 0) return true;

    cc310_busy = true;
    bool ok = true;
    while (len > 0) {
        uint16_t chunk = len > 1024u ? 1024u : (uint16_t)len;
        CRYSError_t err = cc310_rng(&rnd_state, chunk, buf);
        if (err != CRYS_OK) {
            ok = false;
            break;
        }
        buf += chunk;
        len -= chunk;
    }
    cc310_busy = false;
    return ok;
}

void cc310_init(void) {
    if (cc310_ready) return;

    SaSiError_t err = SaSi_LibInit();
    if (err != SA_SILIB_RET_OK) {
        ERR_MSG("CC310 SaSi_LibInit failed: 0x%08lx\n", (unsigned long)err);
        return;
    }

    CRYSError_t rnd_err = CRYS_RndInit(&rnd_state, &cc310_work.rnd_work);
    memzero(&cc310_work.rnd_work, sizeof(cc310_work.rnd_work));
    if (rnd_err != CRYS_OK) {
        ERR_MSG("CC310 CRYS_RndInit failed: 0x%08lx\n", (unsigned long)rnd_err);
        SaSi_LibFini();
        return;
    }

    cc310_ready = true;
    DBG_MSG("CC310 initialized\n");
}

/* ========================================================================== */
/* Software fallback helpers (for SM2, non-standard inputs, or RSA-3072/4096  */
/* key generation)                                                            */
/* ========================================================================== */

#endif

static const uint8_t sw_ecp_grp_id[] = {
    [SECP256R1] = MBEDTLS_ECP_DP_SECP256R1,
    [SECP256K1] = MBEDTLS_ECP_DP_SECP256K1,
    [SECP384R1] = MBEDTLS_ECP_DP_SECP384R1,
    [SECP521R1] = MBEDTLS_ECP_DP_SECP521R1,
};

#define SM2_INT_SIZE_BYTES 32

static const uint8_t sm2_p_be[SM2_INT_SIZE_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};
static const uint8_t sm2_a_be[SM2_INT_SIZE_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
};
static const uint8_t sm2_b_be[SM2_INT_SIZE_BYTES] = {
    0x28, 0xE9, 0xFA, 0x9E, 0x9D, 0x9F, 0x5E, 0x34, 0x4D, 0x5A, 0x9E, 0x4B, 0xCF, 0x65, 0x09, 0xA7,
    0xF3, 0x97, 0x89, 0xF5, 0x15, 0xAB, 0x8F, 0x92, 0xDD, 0xBC, 0xBD, 0x41, 0x4D, 0x94, 0x0E, 0x93,
};
static const uint8_t sm2_gx_be[SM2_INT_SIZE_BYTES] = {
    0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
    0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7,
};
static const uint8_t sm2_gy_be[SM2_INT_SIZE_BYTES] = {
    0xBC, 0x37, 0x36, 0xA2, 0xF4, 0xF6, 0x77, 0x9C, 0x59, 0xBD, 0xCE, 0xE3, 0x6B, 0x69, 0x21, 0x53,
    0xD0, 0xA9, 0x87, 0x7C, 0xC6, 0x2A, 0x47, 0x40, 0x02, 0xDF, 0x32, 0xE5, 0x21, 0x39, 0xF0, 0xA0,
};
static const uint8_t sm2_n_be[SM2_INT_SIZE_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x72, 0x03, 0xDF, 0x6B, 0x21, 0xC6, 0x05, 0x2B, 0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x23,
};

static int sw_load_group(mbedtls_ecp_group *grp, key_type_t type) {
    if (type == SM2) {
        if (mbedtls_mpi_read_binary(&grp->P, sm2_p_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_read_binary(&grp->A, sm2_a_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_read_binary(&grp->B, sm2_b_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_read_binary(&grp->N, sm2_n_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_read_binary(&grp->G.X, sm2_gx_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_read_binary(&grp->G.Y, sm2_gy_be, SM2_INT_SIZE_BYTES) != 0 ||
            mbedtls_mpi_lset(&grp->G.Z, 1) != 0) {
            return -1;
        }
        grp->pbits = mbedtls_mpi_bitlen(&grp->P);
        grp->nbits = mbedtls_mpi_bitlen(&grp->N);
        // h == 1 means static limb storage to TF-PSA, not the curve cofactor.
        // All seven MPIs above are heap-owned; retain group_init's h == 0.
        return 0;
    }
    return mbedtls_ecp_group_load(grp, sw_ecp_grp_id[type]) == 0 ? 0 : -1;
}

// SM2 needs (1 + d) to be invertible. Exclude n - 1 as well as 0 and n.
static int check_scalar(key_type_t type, const mbedtls_ecp_group *grp, const mbedtls_mpi *d) {
    if (mbedtls_ecp_check_privkey(grp, d) != 0) return -1;
    if (type != SM2) return 0;
    mbedtls_mpi limit;
    mbedtls_mpi_init(&limit);
    int ok = mbedtls_mpi_sub_int(&limit, &grp->N, 1) == 0 && mbedtls_mpi_cmp_mpi(d, &limit) < 0;
    mbedtls_mpi_free(&limit);
    return ok ? 0 : -1;
}

int K__short_weierstrass_complete_key(key_type_t type, ecc_key_t *key) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pub;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pub);
    mbedtls_mpi_init(&d);
    size_t len = PRIVATE_KEY_LENGTH[type];
    int ok = sw_load_group(&grp, type) == 0 && mbedtls_mpi_read_binary(&d, key->pri, len) == 0 &&
             check_scalar(type, &grp, &d) == 0 &&
             mbedtls_ecp_mul(&grp, &pub, &d, &grp.G, mbedtls_rnd, NULL) == 0 &&
             mbedtls_mpi_write_binary(&pub.X, key->pub, len) == 0 &&
             mbedtls_mpi_write_binary(&pub.Y, key->pub + len, len) == 0;
    if (!ok) memzero(key->pub, 2 * len);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&pub);
    mbedtls_ecp_group_free(&grp);
    return ok ? 0 : -1;
}

static int sw_short_weierstrass_generate(key_type_t type, ecc_key_t *key) {
    int ret = -1;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pub;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pub);
    mbedtls_mpi_init(&d);

    if (sw_load_group(&grp, type) != 0) goto cleanup;
    if (mbedtls_ecp_gen_privkey(&grp, &d, mbedtls_rnd, NULL) != 0 || check_scalar(type, &grp, &d) != 0) goto cleanup;
    if (mbedtls_ecp_mul(&grp, &pub, &d, &grp.G, mbedtls_rnd, NULL) != 0) goto cleanup;
    size_t key_len = PRIVATE_KEY_LENGTH[type];
    if (mbedtls_mpi_write_binary(&d, key->pri, key_len) != 0 ||
        mbedtls_mpi_write_binary(&pub.X, key->pub, key_len) != 0 ||
        mbedtls_mpi_write_binary(&pub.Y, key->pub + key_len, key_len) != 0) {
        goto cleanup;
    }
    ret = 0;

cleanup:
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&pub);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

static int sw_short_weierstrass_verify_private_key(key_type_t type, const ecc_key_t *key) {
    mbedtls_mpi d;
    mbedtls_ecp_group grp;
    mbedtls_mpi_init(&d);
    mbedtls_ecp_group_init(&grp);
    int res = 0;

    if (sw_load_group(&grp, type) == 0 &&
        mbedtls_mpi_read_binary(&d, key->pri, PRIVATE_KEY_LENGTH[type]) == 0 &&
        check_scalar(type, &grp, &d) == 0) {
        res = 1;
    }

    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return res;
}

static int sw_short_weierstrass_sign(key_type_t type, const ecc_key_t *key,
                                     const uint8_t *data_or_digest, size_t len, uint8_t *sig) {
    if (!data_or_digest || !len) return -1;
    if (type == SM2) {
        mbedtls_mpi bn;
        mbedtls_mpi_init(&bn);
        size_t sig_len = 64;
        int ok = mbedtls_mpi_read_binary(&bn, key->pri, PRIVATE_KEY_LENGTH[type]) == 0 &&
                 sm2_mbedtls_dsa_sign(0, &bn, data_or_digest, len, sig, &sig_len) == 0 && sig_len == 64;
        mbedtls_mpi_free(&bn);
        if (!ok) memzero(sig, 64);
        return ok ? 0 : -1;
    }

    int ret = -1;
    mbedtls_mpi r, s, d;
    mbedtls_ecp_group grp;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_group_init(&grp);

    size_t key_len = PRIVATE_KEY_LENGTH[type];
    if (mbedtls_ecp_group_load(&grp, sw_ecp_grp_id[type]) != 0 ||
        mbedtls_mpi_read_binary(&d, key->pri, key_len) != 0) {
        goto cleanup;
    }

    // Core left-pads SHA-512 for P-521. Do not truncate raw, shorter digests.
    if (type == SECP521R1 && len == key_len && data_or_digest[0] == 0) {
        ++data_or_digest;
        --len;
    }
    int sign_err = mbedtls_ecdsa_sign(&grp, &r, &s, &d, data_or_digest, len, mbedtls_rnd, NULL);
    if (sign_err != 0 ||
        mbedtls_mpi_write_binary(&r, sig, key_len) != 0 ||
        mbedtls_mpi_write_binary(&s, sig + key_len, key_len) != 0) {
        goto cleanup;
    }
    ret = 0;

cleanup:
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

// CanoKey uses big-endian scalars and coordinates, unlike RFC 7748.
static void normalize_x25519(uint8_t sk[32], uint8_t pk[32]) {
    sk[31] &= 248;
    sk[0] = (sk[0] & 127) | 64;
    pk[0] &= 127;
    // Decode noncanonical u >= 2^255 - 19 as required by RFC 7748.
    unsigned i = 1;
    while (i < 31 && pk[i] == 0xff) ++i;
    if (pk[0] == 127 && i == 31 && pk[31] >= 237) {
        memset(pk, 0, 31);
        pk[31] -= 237;
    }
}

static void sw_x25519(K__x25519_key shared_secret, const K__x25519_key private_key,
                      const K__x25519_key public_key) {
    mbedtls_ecp_point base, pub;
    mbedtls_ecp_group cv25519;
    mbedtls_mpi sk;

    mbedtls_ecp_point_init(&base);
    mbedtls_ecp_point_init(&pub);
    mbedtls_ecp_group_init(&cv25519);
    mbedtls_mpi_init(&sk);

    uint8_t scalar[32], u[32];
    memcpy(scalar, private_key, 32);
    memcpy(u, public_key, 32);
    normalize_x25519(scalar, u);
    if (mbedtls_ecp_group_load(&cv25519, MBEDTLS_ECP_DP_CURVE25519) != 0 ||
        mbedtls_mpi_read_binary(&base.X, u, 32) != 0 ||
        mbedtls_mpi_lset(&base.Z, 1) != 0 || mbedtls_mpi_read_binary(&sk, scalar, 32) != 0 ||
        mbedtls_ecp_mul(&cv25519, &pub, &sk, &base, mbedtls_rnd, NULL) != 0 ||
        mbedtls_mpi_write_binary(&pub.X, shared_secret, 32) != 0) memzero(shared_secret, 32);

    memzero(scalar, sizeof(scalar));
    mbedtls_ecp_point_free(&base);
    mbedtls_ecp_point_free(&pub);
    mbedtls_ecp_group_free(&cv25519);
    mbedtls_mpi_free(&sk);
}

static int sw_ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk) {
    uint8_t digest[SHA512_DIGEST_LENGTH];
    if (mbedtls_sha512(sk, 32, digest, 0) != 0) {
        memzero(pk, 32);
        memzero(digest, sizeof(digest));
        return -1;
    }
    digest[0] &= 248;
    digest[31] &= 127;
    digest[31] |= 64;

    mbedtls_ecp_group ed25519;
    mbedtls_ecp_point P;
    mbedtls_mpi s;
    mbedtls_ecp_group_init(&ed25519);
    mbedtls_ecp_point_init(&P);
    mbedtls_mpi_init(&s);

    int ok = mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519) == 0 &&
             mbedtls_mpi_read_binary_le(&s, digest, 32) == 0 &&
             mbedtls_ecp_mul(&ed25519, &P, &s, &ed25519.G, mbedtls_rnd, NULL) == 0 &&
             mbedtls_mpi_write_binary_le(&P.Y, pk, 32) == 0;
    if (!ok) memzero(pk, 32);
    else if (mbedtls_mpi_get_bit(&P.X, 0)) pk[31] |= 0x80;

    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&ed25519);
    memzero(digest, sizeof(digest));
    return ok ? 0 : -1;
}

static void sw_ed25519_sign(const unsigned char *m, size_t mlen, const K__ed25519_secret_key sk,
                            K__ed25519_signature rs) {
    uint8_t digest[SHA512_DIGEST_LENGTH];
    mbedtls_ecp_group ed25519;
    mbedtls_ecp_group_init(&ed25519);
    mbedtls_sha512_context hash;
    mbedtls_sha512_init(&hash);
    uint8_t nonce_hash[SHA512_DIGEST_LENGTH];

    mbedtls_mpi r, k, s;
    mbedtls_ecp_point p;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&s);
    mbedtls_ecp_point_init(&p);

    K__ed25519_public_key pub;
    int ret = -1;
    if (mbedtls_sha512(sk, 32, digest, 0) != 0 ||
        mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519) != 0 ||
        mbedtls_sha512_starts(&hash, 0) != 0 || mbedtls_sha512_update(&hash, digest + 32, 32) != 0 ||
        mbedtls_sha512_update(&hash, m, mlen) != 0 || mbedtls_sha512_finish(&hash, nonce_hash) != 0 ||
        mbedtls_mpi_read_binary_le(&r, nonce_hash, 64) != 0 || mbedtls_mpi_mod_mpi(&r, &r, &ed25519.N) != 0 ||
        mbedtls_ecp_mul(&ed25519, &p, &r, &ed25519.G, mbedtls_rnd, NULL) != 0 ||
        mbedtls_mpi_write_binary_le(&p.Y, rs, 32) != 0) goto cleanup;
    if (mbedtls_mpi_get_bit(&p.X, 0)) rs[31] |= 0x80;
    digest[0] &= 248;
    digest[31] &= 127;
    digest[31] |= 64;
    if (sw_ed25519_publickey(sk, pub) != 0 || mbedtls_sha512_starts(&hash, 0) != 0 ||
        mbedtls_sha512_update(&hash, rs, 32) != 0 || mbedtls_sha512_update(&hash, pub, 32) != 0 ||
        mbedtls_sha512_update(&hash, m, mlen) != 0 || mbedtls_sha512_finish(&hash, nonce_hash) != 0 ||
        mbedtls_mpi_read_binary_le(&k, nonce_hash, 64) != 0 || mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N) != 0 ||
        mbedtls_mpi_read_binary_le(&s, digest, 32) != 0 || mbedtls_mpi_mul_mpi(&k, &k, &s) != 0 ||
        mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N) != 0 || mbedtls_mpi_add_mpi(&k, &k, &r) != 0 ||
        mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N) != 0 || mbedtls_mpi_write_binary_le(&k, rs + 32, 32) != 0)
        goto cleanup;
    ret = 0;
cleanup:
    if (ret != 0) memzero(rs, 64);
    mbedtls_sha512_free(&hash);

    mbedtls_ecp_group_free(&ed25519);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&p);
    mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&s);
    memzero(digest, sizeof(digest));
    memzero(nonce_hash, sizeof(nonce_hash));
}

#ifndef ENABLE_CC310
// Keep the checked software hooks even when building without the Nordic library.
int K__short_weierstrass_generate(key_type_t type, ecc_key_t *key) {
    return sw_short_weierstrass_generate(type, key);
}
int K__short_weierstrass_verify_private_key(key_type_t type, const ecc_key_t *key) {
    return sw_short_weierstrass_verify_private_key(type, key);
}
int K__short_weierstrass_sign(key_type_t type, const ecc_key_t *key, const uint8_t *data, size_t len, uint8_t *sig) {
    return sw_short_weierstrass_sign(type, key, data, len, sig);
}
void K__x25519(K__x25519_key out, const K__x25519_key sk, const K__x25519_key pk) {
    sw_x25519(out, sk, pk);
}
void K__ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk) {
    sw_ed25519_publickey(sk, pk);
}
void K__ed25519_sign(const unsigned char *m, size_t len, const K__ed25519_secret_key sk,
                     const K__ed25519_public_key pk, K__ed25519_signature sig) {
    (void)pk;
    sw_ed25519_sign(m, len, sk, sig);
}
#endif

static int sw_rsa_export(const mbedtls_mpi *value, uint8_t *buf, size_t buf_len) {
    memset(buf, 0, buf_len);
    return mbedtls_mpi_write_binary(value, buf, buf_len);
}

static int sw_rsa_generate_key(rsa_key_t *key, uint16_t nbits) {
    if (!key || !nbits || nbits > RSA_N_BIT_MAX || nbits % 16 != 0) return -1;
    int ret = -1;
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa);
    if (mbedtls_rsa_gen_key(&rsa, mbedtls_rnd, NULL, nbits, 65537) != 0) goto cleanup;

    const size_t pq_len = nbits / 16;
    if (sw_rsa_export(&rsa.MBEDTLS_PRIVATE(P), key->p, pq_len) != 0 ||
        sw_rsa_export(&rsa.MBEDTLS_PRIVATE(Q), key->q, pq_len) != 0 ||
        sw_rsa_export(&rsa.MBEDTLS_PRIVATE(DP), key->dp, pq_len) != 0 ||
        sw_rsa_export(&rsa.MBEDTLS_PRIVATE(DQ), key->dq, pq_len) != 0 ||
        sw_rsa_export(&rsa.MBEDTLS_PRIVATE(QP), key->qinv, pq_len) != 0 ||
        sw_rsa_export(&rsa.MBEDTLS_PRIVATE(E), key->e, E_LENGTH) != 0) {
        goto cleanup;
    }
    key->nbits = nbits;
    ret = 0;

cleanup:
    mbedtls_rsa_free(&rsa);
    return ret;
}

#ifdef CC310_RSA4096_KAT
static unsigned kat_hw_ops, kat_sw_ops;
#endif

static int sw_rsa_private(const rsa_key_t *key, const uint8_t *input, uint8_t *output) {
#ifdef CC310_RSA4096_KAT
    ++kat_sw_ops;
#endif
    if (!key || !input || !output || !key->nbits || key->nbits > RSA_N_BIT_MAX || key->nbits % 16 != 0) return -1;
    int ret = -1;
    const size_t pq_len = key->nbits / 16;
    mbedtls_rsa_context rsa;
    mbedtls_mpi p1, q1, phi;

    mbedtls_rsa_init(&rsa);
    mbedtls_mpi_init(&p1);
    mbedtls_mpi_init(&q1);
    mbedtls_mpi_init(&phi);

    if (mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(P), key->p, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(Q), key->q, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(E), key->e, E_LENGTH) != 0 ||
        mbedtls_mpi_mul_mpi(&rsa.MBEDTLS_PRIVATE(N), &rsa.MBEDTLS_PRIVATE(P), &rsa.MBEDTLS_PRIVATE(Q)) != 0) {
        goto cleanup;
    }
    rsa.MBEDTLS_PRIVATE(len) = mbedtls_mpi_size(&rsa.MBEDTLS_PRIVATE(N));
    if (rsa.MBEDTLS_PRIVATE(len) != key->nbits / 8 || mbedtls_rsa_check_pubkey(&rsa) != 0 ||
        mbedtls_mpi_sub_int(&p1, &rsa.MBEDTLS_PRIVATE(P), 1) != 0 ||
        mbedtls_mpi_sub_int(&q1, &rsa.MBEDTLS_PRIVATE(Q), 1) != 0 ||
        mbedtls_mpi_mul_mpi(&phi, &p1, &q1) != 0 ||
        mbedtls_mpi_inv_mod(&rsa.MBEDTLS_PRIVATE(D), &rsa.MBEDTLS_PRIVATE(E), &phi) != 0 ||
        mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(DP), key->dp, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(DQ), key->dq, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&rsa.MBEDTLS_PRIVATE(QP), key->qinv, pq_len) != 0 ||
        mbedtls_rsa_check_privkey(&rsa) != 0 ||
        mbedtls_rsa_private(&rsa, mbedtls_rnd, NULL, input, output) != 0) {
        goto cleanup;
    }
    ret = 0;

cleanup:
    mbedtls_mpi_free(&phi);
    mbedtls_mpi_free(&q1);
    mbedtls_mpi_free(&p1);
    mbedtls_rsa_free(&rsa);
    return ret;
}

/* ========================================================================== */
/* CC310 ECC overrides                                                        */
/* ========================================================================== */

#ifndef ENABLE_CC310
int rsa_generate_key(rsa_key_t *key, uint16_t nbits) {
    return sw_rsa_generate_key(key, nbits);
}
int rsa_private(const rsa_key_t *key, const uint8_t *input, uint8_t *output) {
    return sw_rsa_private(key, input, output);
}
#else
static const CRYS_ECPKI_Domain_t *cc310_ecpki_domain(key_type_t type) {
    CRYS_ECPKI_DomainID_t id;
    switch (type) {
    case SECP256R1:
        id = CRYS_ECPKI_DomainID_secp256r1;
        break;
    case SECP256K1:
        id = CRYS_ECPKI_DomainID_secp256k1;
        break;
    case SECP384R1:
        id = CRYS_ECPKI_DomainID_secp384r1;
        break;
    case SECP521R1:
        id = CRYS_ECPKI_DomainID_secp521r1;
        break;
    default:
        return NULL;
    }
    return CRYS_ECPKI_GetEcDomain(id);
}

int K__short_weierstrass_generate(key_type_t type, ecc_key_t *key) {
    const CRYS_ECPKI_Domain_t *domain = cc310_ready ? cc310_ecpki_domain(type) : NULL;
    if (domain == NULL) return sw_short_weierstrass_generate(type, key);

    const uint32_t key_len = PRIVATE_KEY_LENGTH[type];
    uint8_t pri_buf[MAX_EC_PRIVATE_KEY];
    uint8_t pub_buf[1 + MAX_EC_PUBLIC_KEY];
    uint32_t pri_len = key_len;
    uint32_t pub_len = 1 + 2 * key_len;

    CC310_TICK_START();
    cc310_busy = true;
    CRYSError_t err = CRYS_ECPKI_GenKeyPair(&rnd_state, cc310_rng, domain,
                                            &cc310_work.ecpki.priv, &cc310_work.ecpki.pub,
                                            &cc310_work.ecpki.tmp.kg, NULL);
    if (err == CRYS_OK) {
        err = CRYS_ECPKI_ExportPrivKey(&cc310_work.ecpki.priv, pri_buf, &pri_len);
    }
    if (err == CRYS_OK) {
        err = CRYS_ECPKI_ExportPublKey(&cc310_work.ecpki.pub, CRYS_EC_PointUncompressed, pub_buf, &pub_len);
    }
    memzero(&cc310_work.ecpki, sizeof(cc310_work.ecpki));
    cc310_busy = false;

    if (err == CRYS_OK && pri_len == key_len && pub_len == 1 + 2 * key_len && pub_buf[0] == 0x04) {
        DBG_MSG("CC310 ecc_gen(%d): %lu ms\n", (int)type, CC310_TICK_ELAPSED());
        memcpy(key->pri, pri_buf, key_len);
        memcpy(key->pub, pub_buf + 1, 2 * key_len);
        memzero(pri_buf, sizeof(pri_buf));
        memzero(pub_buf, sizeof(pub_buf));
        return 0;
    }

    DBG_MSG("CC310 ecc_gen(%d) fallback (err=0x%08lx)\n", (int)type, (unsigned long)err);
    memzero(pri_buf, sizeof(pri_buf));
    memzero(pub_buf, sizeof(pub_buf));
    return sw_short_weierstrass_generate(type, key);
}

int K__short_weierstrass_verify_private_key(key_type_t type, const ecc_key_t *key) {
    const CRYS_ECPKI_Domain_t *domain = cc310_ready ? cc310_ecpki_domain(type) : NULL;
    if (domain == NULL) return sw_short_weierstrass_verify_private_key(type, key);

    const uint32_t key_len = PRIVATE_KEY_LENGTH[type];
    uint8_t pri_buf[MAX_EC_PRIVATE_KEY];
    memcpy(pri_buf, key->pri, key_len);

    cc310_busy = true;
    CRYSError_t err = CRYS_ECPKI_BuildPrivKey(domain, pri_buf, key_len, &cc310_work.ecpki.priv);
    memzero(&cc310_work.ecpki.priv, sizeof(cc310_work.ecpki.priv));
    cc310_busy = false;
    memzero(pri_buf, sizeof(pri_buf));
    return err == CRYS_OK ? 1 : 0;
}

int K__short_weierstrass_sign(key_type_t type, const ecc_key_t *key,
                              const uint8_t *data_or_digest, size_t len, uint8_t *sig) {
    const CRYS_ECPKI_Domain_t *domain = cc310_ready ? cc310_ecpki_domain(type) : NULL;
    if (!data_or_digest || !len) return -1;
    if (domain == NULL) return sw_short_weierstrass_sign(type, key, data_or_digest, len, sig);

    const uint32_t key_len = PRIVATE_KEY_LENGTH[type];
    CRYS_ECPKI_HASH_OpMode_t hash_mode;
    const uint8_t *digest_src = data_or_digest;
    uint32_t digest_len = 0;

    if ((type == SECP256R1 || type == SECP256K1) && len == 32) {
        hash_mode = CRYS_ECPKI_AFTER_HASH_SHA256_mode;
        digest_len = 32;
    } else if (type == SECP384R1 && len == 48) {
        hash_mode = CRYS_ECPKI_AFTER_HASH_SHA384_mode;
        digest_len = 48;
    } else if (type == SECP521R1 && len == 66 && data_or_digest[0] == 0 && data_or_digest[1] == 0) {
        /* 64-byte SHA-512 digest right-aligned in 66 bytes matches ecc.c's 65-byte input. */
        hash_mode = CRYS_ECPKI_AFTER_HASH_SHA512_mode;
        digest_src = data_or_digest + 2;
        digest_len = 64;
    } else {
        return sw_short_weierstrass_sign(type, key, data_or_digest, len, sig);
    }

    /* Copy inputs to RAM (required for DMA and safe when data_or_digest == sig). */
    uint8_t pri_buf[MAX_EC_PRIVATE_KEY];
    uint8_t digest_buf[64];
    uint8_t sig_buf[2 * MAX_EC_PRIVATE_KEY];
    uint32_t sig_len = 2 * key_len;

    memcpy(pri_buf, key->pri, key_len);
    memcpy(digest_buf, digest_src, digest_len);

    CC310_TICK_START();
    cc310_busy = true;
    CRYSError_t err = CRYS_ECPKI_BuildPrivKey(domain, pri_buf, key_len, &cc310_work.ecpki.priv);
    if (err == CRYS_OK) {
        err = CRYS_ECDSA_Sign(&rnd_state, cc310_rng, &cc310_work.ecpki.tmp.sign,
                              &cc310_work.ecpki.priv, hash_mode,
                              digest_buf, digest_len, sig_buf, &sig_len);
    }

    memzero(&cc310_work.ecpki, sizeof(cc310_work.ecpki));
    cc310_busy = false;
    memzero(pri_buf, sizeof(pri_buf));
    memzero(digest_buf, sizeof(digest_buf));

    if (err == CRYS_OK && sig_len == 2 * key_len) {
        DBG_MSG("CC310 ecc_sign(%d): %lu ms\n", (int)type, CC310_TICK_ELAPSED());
        memcpy(sig, sig_buf, sig_len);
        memzero(sig_buf, sizeof(sig_buf));
        return 0;
    }

    DBG_MSG("CC310 ecc_sign(%d) failed (err=0x%08lx)\n", (int)type, (unsigned long)err);
    memzero(sig_buf, sizeof(sig_buf));
    return -1;
}

// SVDP_DH only returns X. Keep Core's full-point ecdh() and its weak backend
// intact; only the applets that explicitly consume X use this narrower API.
int cc310_ecdh_x(key_type_t type, const uint8_t *priv_key, const uint8_t *receiver_pub_key, uint8_t *out) {
    if (!IS_SHORT_WEIERSTRASS(type)) return ecdh(type, priv_key, receiver_pub_key, out);
    const uint32_t key_len = PRIVATE_KEY_LENGTH[type];
    const CRYS_ECPKI_Domain_t *domain = cc310_ready && !cc310_busy ? cc310_ecpki_domain(type) : NULL;
    if (domain == NULL) {
        uint8_t point[MAX_EC_PUBLIC_KEY];
        int ret = ecdh(type, priv_key, receiver_pub_key, point);
        if (ret == 0) memcpy(out, point, key_len);
        memzero(point, sizeof(point));
        return ret;
    }

    /* SECP521R1 is 66 bytes; CC310 SVDP_DH requires word-aligned output size (68 bytes). */
    uint32_t aligned_len = (key_len + 3u) & ~3u;
    uint8_t pri_buf[MAX_EC_PRIVATE_KEY];
    uint8_t pub_buf[1 + MAX_EC_PUBLIC_KEY];
    uint8_t secret_buf[(MAX_EC_PRIVATE_KEY + 3u) & ~3u];

    memcpy(pri_buf, priv_key, key_len);
    pub_buf[0] = 0x04;
    memcpy(pub_buf + 1, receiver_pub_key, 2 * key_len);

    CC310_TICK_START();
    cc310_busy = true;
    CRYSError_t err = CRYS_ECPKI_BuildPrivKey(domain, pri_buf, key_len, &cc310_work.ecpki.priv);
    if (err == CRYS_OK) {
        /* PartlyCheck validates X,Y < p and the curve equation (full check for h=1 curves). */
        err = CRYS_ECPKI_BuildPublKeyPartlyCheck(domain, pub_buf, 1 + 2 * key_len,
                                                 &cc310_work.ecpki.pub, &cc310_work.ecpki.tmp.ecdh.build);
    }
    if (err == CRYS_OK) {
        err = CRYS_ECDH_SVDP_DH(&cc310_work.ecpki.pub, &cc310_work.ecpki.priv,
                                secret_buf, &aligned_len, &cc310_work.ecpki.tmp.ecdh.dh);
    }

    memzero(&cc310_work.ecpki, sizeof(cc310_work.ecpki));
    cc310_busy = false;
    memzero(pri_buf, sizeof(pri_buf));
    memzero(pub_buf, sizeof(pub_buf));

    if (err == CRYS_OK && aligned_len >= key_len && aligned_len <= sizeof(secret_buf)) {
        DBG_MSG("CC310 ecdh(%d): %lu ms\n", (int)type, CC310_TICK_ELAPSED());
        memcpy(out, secret_buf + (aligned_len - key_len), key_len);
        memzero(secret_buf, sizeof(secret_buf));
        return 0;
    }

    DBG_MSG("CC310 ecdh(%d) failed (err=0x%08lx)\n", (int)type, (unsigned long)err);
    memzero(secret_buf, sizeof(secret_buf));
    return -1;
}

void K__x25519(K__x25519_key shared_secret, const K__x25519_key private_key,
               const K__x25519_key public_key) {
    if (!cc310_ready) {
        sw_x25519(shared_secret, private_key, public_key);
        return;
    }

    /* CanoKey passes big-endian X25519 inputs/outputs; CC310 uses RFC 7748 little-endian. */
    uint8_t sk_le[32];
    uint8_t pk_le[32];
    uint8_t res_le[32];
    size_t res_len = sizeof(res_le);

    memcpy(sk_le, private_key, 32);
    memcpy(pk_le, public_key, 32);
    normalize_x25519(sk_le, pk_le);
    swap_big_number_endian(sk_le);
    swap_big_number_endian(pk_le);

    cc310_busy = true;
    CRYSError_t err = CRYS_ECMONT_Scalarmult(res_le, &res_len, sk_le, sizeof(sk_le),
                                             pk_le, sizeof(pk_le), &cc310_work.ecmont);
    memzero(&cc310_work.ecmont, sizeof(cc310_work.ecmont));
    cc310_busy = false;
    memzero(sk_le, sizeof(sk_le));
    memzero(pk_le, sizeof(pk_le));

    if (err == CRYS_OK && res_len == 32) {
        swap_big_number_endian(res_le);
        memcpy(shared_secret, res_le, 32);
        memzero(res_le, sizeof(res_le));
        return;
    }

    memzero(res_le, sizeof(res_le));
    sw_x25519(shared_secret, private_key, public_key);
}

void K__ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk) {
    if (!cc310_ready) {
        sw_ed25519_publickey(sk, pk);
        return;
    }

    uint8_t seed_ram[CRYS_ECEDW_SEED_BYTES];
    uint8_t secr_ram[CRYS_ECEDW_SECRET_KEY_BYTES];
    uint8_t pk_ram[CRYS_ECEDW_MOD_SIZE_IN_BYTES];
    size_t secr_len = sizeof(secr_ram);
    size_t pk_len = sizeof(pk_ram);

    memcpy(seed_ram, sk, sizeof(seed_ram));
    cc310_busy = true;
    CRYSError_t err = CRYS_ECEDW_SeedKeyPair(seed_ram, sizeof(seed_ram),
                                             secr_ram, &secr_len,
                                             pk_ram, &pk_len,
                                             &cc310_work.ecedw);
    memzero(&cc310_work.ecedw, sizeof(cc310_work.ecedw));
    cc310_busy = false;
    memzero(seed_ram, sizeof(seed_ram));
    memzero(secr_ram, sizeof(secr_ram));

    if (err == CRYS_OK && pk_len == sizeof(pk_ram)) {
        memcpy(pk, pk_ram, sizeof(pk_ram));
        memzero(pk_ram, sizeof(pk_ram));
        return;
    }

    memzero(pk_ram, sizeof(pk_ram));
    sw_ed25519_publickey(sk, pk);
}

void K__ed25519_sign(const unsigned char *m, size_t mlen, const K__ed25519_secret_key sk,
                     const K__ed25519_public_key pk, K__ed25519_signature rs) {
    (void)pk; /* Derive public key from sk, matching canokey-crypto/src/ecc.c. */
    if (!cc310_ready || mlen > 65000u) {
        sw_ed25519_sign(m, mlen, sk, rs);
        return;
    }

    uint8_t seed_ram[CRYS_ECEDW_SEED_BYTES];
    uint8_t secr_ram[CRYS_ECEDW_SECRET_KEY_BYTES];
    uint8_t pk_ram[CRYS_ECEDW_MOD_SIZE_IN_BYTES];
    uint8_t sig_ram[CRYS_ECEDW_SIGNATURE_BYTES];
    uint8_t dummy = 0;
    size_t secr_len = sizeof(secr_ram);
    size_t pk_len = sizeof(pk_ram);
    size_t sig_len = sizeof(sig_ram);

    memcpy(seed_ram, sk, sizeof(seed_ram));
    cc310_busy = true;
    CRYSError_t err = CRYS_ECEDW_SeedKeyPair(seed_ram, sizeof(seed_ram),
                                             secr_ram, &secr_len,
                                             pk_ram, &pk_len,
                                             &cc310_work.ecedw);
    if (err == CRYS_OK) {
        err = CRYS_ECEDW_Sign(sig_ram, &sig_len,
                              mlen ? m : &dummy, mlen,
                              secr_ram, secr_len,
                              &cc310_work.ecedw);
    }

    memzero(&cc310_work.ecedw, sizeof(cc310_work.ecedw));
    cc310_busy = false;
    memzero(seed_ram, sizeof(seed_ram));
    memzero(secr_ram, sizeof(secr_ram));
    memzero(pk_ram, sizeof(pk_ram));

    if (err == CRYS_OK && sig_len == sizeof(sig_ram)) {
        memcpy(rs, sig_ram, sizeof(sig_ram));
        memzero(sig_ram, sizeof(sig_ram));
        return;
    }

    memzero(sig_ram, sizeof(sig_ram));
    sw_ed25519_sign(m, mlen, sk, rs);
}

/* ========================================================================== */
/* CC310 RSA overrides (RSA-2048/3072/4096 keygen + xRSA/CRT private op)      */
/* ========================================================================== */

static size_t strip_leading_zeros(const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off + 1 < len && buf[off] == 0) ++off;
    return off;
}

/* First 256 odd primes (3..1621) for fast incremental candidate sieving. */
static const uint16_t small_odd_primes[256] = {
       3,    5,    7,   11,   13,   17,   19,   23,   29,   31,   37,   41,   43,   47,   53,   59,
      61,   67,   71,   73,   79,   83,   89,   97,  101,  103,  107,  109,  113,  127,  131,  137,
     139,  149,  151,  157,  163,  167,  173,  179,  181,  191,  193,  197,  199,  211,  223,  227,
     229,  233,  239,  241,  251,  257,  263,  269,  271,  277,  281,  283,  293,  307,  311,  313,
     317,  331,  337,  347,  349,  353,  359,  367,  373,  379,  383,  389,  397,  401,  409,  419,
     421,  431,  433,  439,  443,  449,  457,  461,  463,  467,  479,  487,  491,  499,  503,  509,
     521,  523,  541,  547,  557,  563,  569,  571,  577,  587,  593,  599,  601,  607,  613,  617,
     619,  631,  641,  643,  647,  653,  659,  661,  673,  677,  683,  691,  701,  709,  719,  727,
     733,  739,  743,  751,  757,  761,  769,  773,  787,  797,  809,  811,  821,  823,  827,  829,
     839,  853,  857,  859,  863,  877,  881,  883,  887,  907,  911,  919,  929,  937,  941,  947,
     953,  967,  971,  977,  983,  991,  997, 1009, 1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051,
    1061, 1063, 1069, 1087, 1091, 1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163, 1171,
    1181, 1187, 1193, 1201, 1213, 1217, 1223, 1229, 1231, 1237, 1249, 1259, 1277, 1279, 1283, 1289,
    1291, 1297, 1301, 1303, 1307, 1319, 1321, 1327, 1361, 1367, 1373, 1381, 1399, 1409, 1423, 1427,
    1429, 1433, 1439, 1447, 1451, 1453, 1459, 1471, 1481, 1483, 1487, 1489, 1493, 1499, 1511, 1523,
    1531, 1543, 1549, 1553, 1559, 1567, 1571, 1579, 1583, 1597, 1601, 1607, 1609, 1613, 1619, 1621,
};

#define RSA_MR_ROUNDS 12
#define RSA_SIEVE_WINDOW 4096u
#define RSA_PUB_EXP 65537u

static uint32_t bytes_mod_u32(const uint8_t *buf, size_t len, uint32_t mod) {
    uint32_t r = 0;
    for (size_t i = 0; i < len; ++i) {
        r = ((r << 8) | buf[i]) % mod;
    }
    return r;
}

// Use the same bounded reseed policy as the SDK callbacks.
static int mr_rng(void *state, unsigned char *out, size_t len) {
    if (len > UINT16_MAX) return -1;
    return cc310_rng(state, (uint16_t)len, out) == CRYS_OK ? 0 : -1;
}

static int mr_sample_base(mbedtls_mpi *base, const mbedtls_mpi *p_minus_one, uint8_t *out, size_t len) {
    // mbedtls_mpi_random uses rejection sampling with an exclusive upper bound.
    if (mbedtls_mpi_random(base, 2, p_minus_one, mr_rng, &rnd_state) != 0) return -1;
    return mbedtls_mpi_write_binary(base, out, len);
}

/*
 * Run RSA_MR_ROUNDS Miller-Rabin rounds on an odd candidate P of pq_len bytes
 * (192 for RSA-3072, 256 for RSA-4096; MSB=1). Uses CC310's unblinded RSAEP
 * (CRYS_RSA_Build_PubKey + CRYS_RSA_PRIM_Encrypt) for A^D mod P, building the
 * modulus/Barrett tag once per candidate.
 * Sets *hw_ok = false if CC310 rejects the call so the caller can fall back.
 */
static bool cc310_miller_rabin(const mbedtls_mpi *P, size_t pq_len, bool *hw_ok) {
    *hw_ok = true;
    bool is_prime = false;

    uint8_t mod_ram[PQ_LENGTH_MAX];
    uint8_t exp_ram[PQ_LENGTH_MAX];
    uint8_t base_ram[PQ_LENGTH_MAX];
    uint8_t out_ram[PQ_LENGTH_MAX];

    mbedtls_mpi P1, D, X;
    mbedtls_mpi_init(&P1);
    mbedtls_mpi_init(&D);
    mbedtls_mpi_init(&X);

    if (mbedtls_mpi_sub_int(&P1, P, 1) != 0 ||
        mbedtls_mpi_copy(&D, &P1) != 0) {
        *hw_ok = false;
        goto cleanup;
    }

    size_t s = mbedtls_mpi_lsb(&P1);
    if (s == 0 || mbedtls_mpi_shift_r(&D, s) != 0 ||
        mbedtls_mpi_write_binary(P, mod_ram, pq_len) != 0 ||
        mbedtls_mpi_write_binary(&D, exp_ram, pq_len) != 0) {
        *hw_ok = false;
        goto cleanup;
    }

    size_t exp_off = strip_leading_zeros(exp_ram, pq_len);
    uint16_t eff_exp_len = (uint16_t)(pq_len - exp_off);

    cc310_busy = true;
    CRYSError_t err = CRYS_RSA_Build_PubKey(&cc310_work.rsa.pub,
                                            exp_ram + exp_off, eff_exp_len,
                                            mod_ram, (uint16_t)pq_len);
    if (err != CRYS_OK) {
        *hw_ok = false;
        goto cleanup_cc310;
    }

    // Test deterministic witness a = 2 first to reject almost all composites
    // without RNG/rejection-sampling overhead, then run RSA_MR_ROUNDS random rounds.
    for (unsigned round = 0; round <= RSA_MR_ROUNDS; ++round) {
        if (round == 0) {
            memset(base_ram, 0, pq_len);
            base_ram[pq_len - 1] = 2;
        } else if (mr_sample_base(&X, &P1, base_ram, pq_len) != 0) {
            *hw_ok = false;
            goto cleanup_cc310;
        }

        err = CRYS_RSA_PRIM_Encrypt(&cc310_work.rsa.pub,
                                    &cc310_work.rsa.tmp.prime,
                                    base_ram, (uint16_t)pq_len, out_ram);
        if (err != CRYS_OK || mbedtls_mpi_read_binary(&X, out_ram, pq_len) != 0) {
            *hw_ok = false;
            goto cleanup_cc310;
        }

        if (mbedtls_mpi_cmp_int(&X, 1) == 0 || mbedtls_mpi_cmp_mpi(&X, &P1) == 0) {
            continue;
        }

        bool witness_passed = false;
        for (size_t j = 1; j < s; ++j) {
            if (mbedtls_mpi_mul_mpi(&X, &X, &X) != 0 ||
                mbedtls_mpi_mod_mpi(&X, &X, P) != 0) {
                *hw_ok = false;
                goto cleanup_cc310;
            }
            if (mbedtls_mpi_cmp_mpi(&X, &P1) == 0) {
                witness_passed = true;
                break;
            }
            if (mbedtls_mpi_cmp_int(&X, 1) == 0) {
                goto cleanup_cc310; /* Composite */
            }
        }
        if (!witness_passed) {
            goto cleanup_cc310; /* Composite */
        }
    }

    is_prime = true;

cleanup_cc310:
    memzero(&cc310_work.rsa, sizeof(cc310_work.rsa));
    cc310_busy = false;
cleanup:
    mbedtls_mpi_free(&X);
    mbedtls_mpi_free(&D);
    mbedtls_mpi_free(&P1);
    memzero(mod_ram, sizeof(mod_ram));
    memzero(exp_ram, sizeof(exp_ram));
    memzero(base_ram, sizeof(base_ram));
    memzero(out_ram, sizeof(out_ram));
    return is_prime;
}

/*
 * Generate a prime P of exact bit length pq_len*8 with top two bits set
 * (ensuring N = P*Q has exact bit length 2*pq_len*8 and MSB=1) and
 * gcd(P - 1, 65537) == 1.
 */
static int cc310_gen_prime(mbedtls_mpi *P, size_t pq_len, bool *hw_ok) {
    *hw_ok = true;
    const size_t pq_bits = pq_len * 8;
    uint8_t base_buf[PQ_LENGTH_MAX];
    uint16_t rem[sizeof(small_odd_primes) / sizeof(small_odd_primes[0])];
    mbedtls_mpi base;
    mbedtls_mpi_init(&base);

    int ret = -1;
    for (;;) {
        random_buffer(base_buf, pq_len);
        /* Set top two bits so P*Q >= (9/16)*2^nbits > 2^(nbits-1), and make odd. */
        base_buf[0] |= 0xC0u;
        base_buf[pq_len - 1] |= 0x01u;

        if (mbedtls_mpi_read_binary(&base, base_buf, pq_len) != 0) goto cleanup;

        for (size_t i = 0; i < sizeof(rem) / sizeof(rem[0]); ++i) {
            rem[i] = (uint16_t)bytes_mod_u32(base_buf, pq_len, small_odd_primes[i]);
        }
        uint32_t rem_e = bytes_mod_u32(base_buf, pq_len, RSA_PUB_EXP);

        for (uint32_t step = 0; step < RSA_SIEVE_WINDOW; ++step) {
            bool divisible = (rem_e == 1u);
            if (!divisible) {
                for (size_t i = 0; i < sizeof(rem) / sizeof(rem[0]); ++i) {
                    if (rem[i] == 0) {
                        divisible = true;
                        break;
                    }
                }
            }

            if (!divisible) {
                if (mbedtls_mpi_add_int(P, &base, step * 2u) != 0) goto cleanup;
                if (mbedtls_mpi_bitlen(P) != pq_bits) break;

                if (cc310_miller_rabin(P, pq_len, hw_ok)) {
                    ret = 0;
                    goto cleanup;
                }
                if (!*hw_ok) goto cleanup;
            }

            for (size_t i = 0; i < sizeof(rem) / sizeof(rem[0]); ++i) {
                uint16_t r = (uint16_t)(rem[i] + 2u);
                if (r >= small_odd_primes[i]) r = (uint16_t)(r - small_odd_primes[i]);
                rem[i] = r;
            }
            rem_e += 2u;
            if (rem_e >= RSA_PUB_EXP) rem_e -= RSA_PUB_EXP;
        }
    }

cleanup:
    mbedtls_mpi_free(&base);
    memzero(base_buf, sizeof(base_buf));
    memzero(rem, sizeof(rem));
    return ret;
}

static int cc310_rsa_generate_large(rsa_key_t *key, uint16_t nbits) {
    const size_t pq_len = nbits / 16;
    const size_t min_diff_bits = (nbits / 2) - 100;
    int ret = -1;
    bool hw_ok = true;

    mbedtls_mpi P, Q, E, P1, Q1, DP, DQ, Qinv, diff;
    mbedtls_mpi_init(&P);
    mbedtls_mpi_init(&Q);
    mbedtls_mpi_init(&E);
    mbedtls_mpi_init(&P1);
    mbedtls_mpi_init(&Q1);
    mbedtls_mpi_init(&DP);
    mbedtls_mpi_init(&DQ);
    mbedtls_mpi_init(&Qinv);
    mbedtls_mpi_init(&diff);

    if (mbedtls_mpi_lset(&E, RSA_PUB_EXP) != 0) goto cleanup;

    CC310_TICK_START();
    if (cc310_gen_prime(&P, pq_len, &hw_ok) != 0) goto cleanup;

    for (;;) {
        if (cc310_gen_prime(&Q, pq_len, &hw_ok) != 0) goto cleanup;
        if (mbedtls_mpi_sub_mpi(&diff, &P, &Q) != 0) goto cleanup;
        if (mbedtls_mpi_bitlen(&diff) > min_diff_bits) break;
    }

    if (mbedtls_mpi_sub_int(&P1, &P, 1) != 0 ||
        mbedtls_mpi_sub_int(&Q1, &Q, 1) != 0 ||
        mbedtls_mpi_inv_mod(&DP, &E, &P1) != 0 ||
        mbedtls_mpi_inv_mod(&DQ, &E, &Q1) != 0 ||
        mbedtls_mpi_inv_mod(&Qinv, &Q, &P) != 0 ||
        sw_rsa_export(&P, key->p, pq_len) != 0 ||
        sw_rsa_export(&Q, key->q, pq_len) != 0 ||
        sw_rsa_export(&DP, key->dp, pq_len) != 0 ||
        sw_rsa_export(&DQ, key->dq, pq_len) != 0 ||
        sw_rsa_export(&Qinv, key->qinv, pq_len) != 0 ||
        sw_rsa_export(&E, key->e, E_LENGTH) != 0) {
        goto cleanup;
    }
    key->nbits = nbits;

    if (rsa_check_crt(key) != 0) {
        memzero(key, sizeof(*key));
        goto cleanup;
    }

    DBG_MSG("CC310 rsa_keygen(%u) hw: %lu ms\n", nbits, CC310_TICK_ELAPSED());
    ret = 0;

cleanup:
    mbedtls_mpi_free(&diff);
    mbedtls_mpi_free(&Qinv);
    mbedtls_mpi_free(&DQ);
    mbedtls_mpi_free(&DP);
    mbedtls_mpi_free(&Q1);
    mbedtls_mpi_free(&P1);
    mbedtls_mpi_free(&E);
    mbedtls_mpi_free(&Q);
    mbedtls_mpi_free(&P);

    if (ret != 0) {
        DBG_MSG("CC310 rsa_keygen(%u) fallback (hw_ok=%d)\n", nbits, hw_ok ? 1 : 0);
        return sw_rsa_generate_key(key, nbits);
    }
    return 0;
}

int rsa_generate_key(rsa_key_t *key, uint16_t nbits) {
    if (!key || !nbits || nbits > RSA_N_BIT_MAX || nbits % 16 != 0) return -1;
    if (!cc310_ready) {
        return sw_rsa_generate_key(key, nbits);
    }
    if (nbits == 3072 || nbits == 4096) {
        return cc310_rsa_generate_large(key, nbits);
    }
    if (nbits != 2048) {
        return sw_rsa_generate_key(key, nbits);
    }

    CC310_TICK_START();
    uint8_t pub_exp[3] = {0x01, 0x00, 0x01};
    cc310_busy = true;
    CRYSError_t err = CRYS_RSA_KG_GenerateKeyPairCRT(&rnd_state, cc310_rng,
                                                     pub_exp, sizeof(pub_exp), 2048,
                                                     &cc310_work.rsa.priv, &cc310_work.rsa.pub,
                                                     &cc310_work.rsa.tmp.kg.data,
                                                     &cc310_work.rsa.tmp.kg.fips);
    if (err != CRYS_OK) {
        memzero(&cc310_work.rsa, sizeof(cc310_work.rsa));
        cc310_busy = false;
        DBG_MSG("CC310 rsa_keygen(2048) fallback (err=0x%08lx)\n", (unsigned long)err);
        return sw_rsa_generate_key(key, nbits);
    }

    CRYSRSAPrivKey_t *priv_db = (CRYSRSAPrivKey_t *)cc310_work.rsa.priv.PrivateKeyDbBuff;
    const uint32_t pq_len = 128;
    bool ok = (priv_db->OperationMode == CRYS_RSA_Crt);
    if (ok) {
        CRYSRSAPrivCRTKey_t *crt = &priv_db->PriveKeyDb.Crt;
        ok = (CRYS_COMMON_ConvertLswMswWordsToMsbLsbBytes(key->p, pq_len, crt->P, pq_len) == CRYS_OK) &&
             (CRYS_COMMON_ConvertLswMswWordsToMsbLsbBytes(key->q, pq_len, crt->Q, pq_len) == CRYS_OK) &&
             (CRYS_COMMON_ConvertLswMswWordsToMsbLsbBytes(key->dp, pq_len, crt->dP, pq_len) == CRYS_OK) &&
             (CRYS_COMMON_ConvertLswMswWordsToMsbLsbBytes(key->dq, pq_len, crt->dQ, pq_len) == CRYS_OK) &&
             (CRYS_COMMON_ConvertLswMswWordsToMsbLsbBytes(key->qinv, pq_len, crt->qInv, pq_len) == CRYS_OK);
    }
    memzero(&cc310_work.rsa, sizeof(cc310_work.rsa));
    cc310_busy = false;

    if (!ok) {
        memzero(key, sizeof(*key));
        return sw_rsa_generate_key(key, nbits);
    }

    key->e[0] = 0x00;
    key->e[1] = 0x01;
    key->e[2] = 0x00;
    key->e[3] = 0x01;
    key->nbits = 2048;

    /* Self-check extracted CRT parameters before returning the generated key. */
    if (rsa_check_crt(key) != 0) {
        memzero(key, sizeof(*key));
        return sw_rsa_generate_key(key, nbits);
    }
    DBG_MSG("CC310 rsa_keygen(2048) hw: %lu ms\n", CC310_TICK_ELAPSED());
    return 0;
}

/*
 * Compute out = base^exp mod mod using CC310's non-CRT RSA primitive.
 * Works for 512..2048-bit prime factors (256-bit multiples, MSB=1), covering
 * RSA-2048 (1024-bit p,q), RSA-3072 (1536-bit p,q), and RSA-4096 (2048-bit p,q).
 * Passing the RSA public exponent e satisfies e*d_p == 1 (mod p-1), keeping
 * CC310's internal RSA blinding mathematically valid modulo p and q.
 */
static CRYSError_t cc310_crt_modexp(const uint8_t *mod_be, uint16_t mod_len,
                                    const uint8_t *exp_be, uint16_t exp_len,
                                    const uint8_t *pub_exp_be, uint16_t pub_exp_len,
                                    const mbedtls_mpi *base, mbedtls_mpi *out) {
    if (mbedtls_mpi_cmp_int(base, 1) <= 0) {
        return mbedtls_mpi_copy(out, base) == 0 ? CRYS_OK : (CRYSError_t)1u;
    }

    uint8_t mod_ram[PQ_LENGTH_MAX];
    uint8_t exp_ram[PQ_LENGTH_MAX];
    uint8_t pub_ram[E_LENGTH];
    uint8_t in_ram[PQ_LENGTH_MAX];
    uint8_t out_ram[PQ_LENGTH_MAX];

    size_t exp_off = strip_leading_zeros(exp_be, exp_len);
    size_t pub_off = strip_leading_zeros(pub_exp_be, pub_exp_len);
    uint16_t eff_exp_len = (uint16_t)(exp_len - exp_off);
    uint16_t eff_pub_len = (uint16_t)(pub_exp_len - pub_off);

    memcpy(mod_ram, mod_be, mod_len);
    memcpy(exp_ram, exp_be + exp_off, eff_exp_len);
    memcpy(pub_ram, pub_exp_be + pub_off, eff_pub_len);

    CRYSError_t err = (CRYSError_t)1u;
    cc310_busy = true;
    if (mbedtls_mpi_write_binary(base, in_ram, mod_len) == 0) {
        err = CRYS_RSA_Build_PrivKey(&cc310_work.rsa.priv,
                                     exp_ram, eff_exp_len,
                                     pub_ram, eff_pub_len,
                                     mod_ram, mod_len);
        if (err == CRYS_OK) {
            err = CRYS_RSA_PRIM_Decrypt(&cc310_work.rsa.priv,
                                        &cc310_work.rsa.tmp.prime,
                                        in_ram, mod_len, out_ram);
        }
#ifdef CC310_RSA4096_KAT
        if (err == CRYS_OK) ++kat_hw_ops;
#endif
        if (err == CRYS_OK && mbedtls_mpi_read_binary(out, out_ram, mod_len) != 0) {
            err = (CRYSError_t)1u;
        }
    }

    memzero(&cc310_work.rsa, sizeof(cc310_work.rsa));
    cc310_busy = false;
    memzero(mod_ram, sizeof(mod_ram));
    memzero(exp_ram, sizeof(exp_ram));
    memzero(pub_ram, sizeof(pub_ram));
    memzero(in_ram, sizeof(in_ram));
    memzero(out_ram, sizeof(out_ram));
    return err;
}

static int verify_crt_params(const mbedtls_mpi *P, const mbedtls_mpi *Q, const mbedtls_mpi *E,
                             const mbedtls_mpi *DP, const mbedtls_mpi *DQ, const mbedtls_mpi *Qinv) {
    int ret = -1;
    mbedtls_mpi t1, t2;
    mbedtls_mpi_init(&t1);
    mbedtls_mpi_init(&t2);

    /* Check (DP * E) mod (P - 1) == 1, (DQ * E) mod (Q - 1) == 1, (Qinv * Q) mod P == 1 */
    if (mbedtls_mpi_sub_int(&t1, P, 1) != 0 ||
        mbedtls_mpi_mul_mpi(&t2, DP, E) != 0 ||
        mbedtls_mpi_mod_mpi(&t2, &t2, &t1) != 0 ||
        mbedtls_mpi_cmp_int(&t2, 1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_sub_int(&t1, Q, 1) != 0 ||
        mbedtls_mpi_mul_mpi(&t2, DQ, E) != 0 ||
        mbedtls_mpi_mod_mpi(&t2, &t2, &t1) != 0 ||
        mbedtls_mpi_cmp_int(&t2, 1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mul_mpi(&t2, Qinv, Q) != 0 ||
        mbedtls_mpi_mod_mpi(&t2, &t2, P) != 0 ||
        mbedtls_mpi_cmp_int(&t2, 1) != 0) {
        goto cleanup;
    }
    ret = 0;

cleanup:
    mbedtls_mpi_free(&t2);
    mbedtls_mpi_free(&t1);
    return ret;
}

static bool cc310_rsa_pub_verify(const mbedtls_mpi *M, const uint8_t *pub_exp_be, uint16_t pub_exp_len,
                                 const mbedtls_mpi *N, size_t n_len, const mbedtls_mpi *C, bool *verified) {
    *verified = false;
    if (!cc310_ready || cc310_busy || n_len < 64 || n_len > 256 || (n_len % 32) != 0) return false;

    uint8_t mod_ram[256];
    uint8_t exp_ram[E_LENGTH];
    uint8_t in_ram[256];
    uint8_t out_ram[256];
    uint8_t ref_ram[256];

    size_t exp_off = strip_leading_zeros(pub_exp_be, pub_exp_len);
    uint16_t eff_exp_len = (uint16_t)(pub_exp_len - exp_off);
    memcpy(exp_ram, pub_exp_be + exp_off, eff_exp_len);

    if (mbedtls_mpi_write_binary(N, mod_ram, n_len) != 0 ||
        mbedtls_mpi_write_binary(M, in_ram, n_len) != 0 ||
        mbedtls_mpi_write_binary(C, ref_ram, n_len) != 0) {
        goto cleanup;
    }

    cc310_busy = true;
    CRYSError_t err = CRYS_RSA_Build_PubKey(&cc310_work.rsa.pub,
                                            exp_ram, eff_exp_len,
                                            mod_ram, (uint16_t)n_len);
    if (err == CRYS_OK) {
        err = CRYS_RSA_PRIM_Encrypt(&cc310_work.rsa.pub,
                                    &cc310_work.rsa.tmp.prime,
                                    in_ram, (uint16_t)n_len, out_ram);
    }
    memzero(&cc310_work.rsa, sizeof(cc310_work.rsa));
    cc310_busy = false;

    if (err == CRYS_OK) {
        uint8_t diff = 0;
        for (size_t i = 0; i < n_len; ++i) diff |= (uint8_t)(out_ram[i] ^ ref_ram[i]);
        *verified = (diff == 0);
        memzero(mod_ram, sizeof(mod_ram));
        memzero(exp_ram, sizeof(exp_ram));
        memzero(in_ram, sizeof(in_ram));
        memzero(out_ram, sizeof(out_ram));
        memzero(ref_ram, sizeof(ref_ram));
        return true;
    }

cleanup:
    memzero(mod_ram, sizeof(mod_ram));
    memzero(exp_ram, sizeof(exp_ram));
    memzero(in_ram, sizeof(in_ram));
    memzero(out_ram, sizeof(out_ram));
    memzero(ref_ram, sizeof(ref_ram));
    return false;
}

int rsa_private(const rsa_key_t *key, const uint8_t *input, uint8_t *output) {
    if (key == NULL || input == NULL || output == NULL) return -1;
    if (key->nbits == 0 || key->nbits > RSA_N_BIT_MAX || (key->nbits % 16) != 0) return -1;

    const size_t pq_len = key->nbits / 16;
    const size_t n_len = key->nbits / 8;

    /* CC310 requires 512..2048-bit prime factors (256-bit multiples) with MSB set. */
    if (!cc310_ready || pq_len < 64 || pq_len > 256 || (pq_len % 32) != 0 ||
        (key->p[0] & 0x80) == 0 || (key->q[0] & 0x80) == 0) {
        return sw_rsa_private(key, input, output);
    }

    /* Constant-time structural checks: odd factors, p != q. */
    if ((key->p[pq_len - 1] & 1) == 0 || (key->q[pq_len - 1] & 1) == 0) return -1;
    uint8_t pq_diff = 0;
    for (size_t i = 0; i < pq_len; ++i) pq_diff |= (uint8_t)(key->p[i] ^ key->q[i]);
    if (pq_diff == 0) return -1;

    CC310_TICK_START();
    int ret = -1;
    bool fallback = false;
    mbedtls_mpi P, Q, E, DP, DQ, Qinv, N, C, C1, C2, M1, M2, H, M, V;
    mbedtls_mpi_init(&P);
    mbedtls_mpi_init(&Q);
    mbedtls_mpi_init(&E);
    mbedtls_mpi_init(&DP);
    mbedtls_mpi_init(&DQ);
    mbedtls_mpi_init(&Qinv);
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&C);
    mbedtls_mpi_init(&C1);
    mbedtls_mpi_init(&C2);
    mbedtls_mpi_init(&M1);
    mbedtls_mpi_init(&M2);
    mbedtls_mpi_init(&H);
    mbedtls_mpi_init(&M);
    mbedtls_mpi_init(&V);

    if (mbedtls_mpi_read_binary(&P, key->p, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&Q, key->q, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&E, key->e, E_LENGTH) != 0 ||
        mbedtls_mpi_read_binary(&DP, key->dp, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&DQ, key->dq, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&Qinv, key->qinv, pq_len) != 0 ||
        mbedtls_mpi_read_binary(&C, input, n_len) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_cmp_int(&E, 3) < 0 || mbedtls_mpi_get_bit(&E, 0) == 0 ||
        mbedtls_mpi_cmp_int(&DP, 1) < 0 || mbedtls_mpi_cmp_mpi(&DP, &P) >= 0 ||
        mbedtls_mpi_cmp_int(&DQ, 1) < 0 || mbedtls_mpi_cmp_mpi(&DQ, &Q) >= 0 ||
        mbedtls_mpi_cmp_int(&Qinv, 1) < 0 || mbedtls_mpi_cmp_mpi(&Qinv, &P) >= 0 ||
        mbedtls_mpi_mul_mpi(&N, &P, &Q) != 0 ||
        mbedtls_mpi_cmp_mpi(&C, &N) >= 0 ||
        verify_crt_params(&P, &Q, &E, &DP, &DQ, &Qinv) != 0) {
        goto cleanup;
    }

    /* Reduce input modulo P and Q, then run both half-size modexps in CC310. */
    if (mbedtls_mpi_mod_mpi(&C1, &C, &P) != 0 ||
        mbedtls_mpi_mod_mpi(&C2, &C, &Q) != 0) {
        goto cleanup;
    }

    if (cc310_crt_modexp(key->p, (uint16_t)pq_len, key->dp, (uint16_t)pq_len,
                         key->e, E_LENGTH, &C1, &M1) != CRYS_OK ||
        cc310_crt_modexp(key->q, (uint16_t)pq_len, key->dq, (uint16_t)pq_len,
                         key->e, E_LENGTH, &C2, &M2) != CRYS_OK) {
        fallback = true;
        goto cleanup;
    }

    /* Garner's CRT recombination: H = ((M1 - M2) * Qinv) mod P; M = M2 + H * Q. */
    if (mbedtls_mpi_sub_mpi(&H, &M1, &M2) != 0 ||
        mbedtls_mpi_mod_mpi(&H, &H, &P) != 0 ||
        mbedtls_mpi_mul_mpi(&H, &H, &Qinv) != 0 ||
        mbedtls_mpi_mod_mpi(&H, &H, &P) != 0 ||
        mbedtls_mpi_mul_mpi(&M, &H, &Q) != 0 ||
        mbedtls_mpi_add_mpi(&M, &M, &M2) != 0) {
        goto cleanup;
    }

    /*
     * Mandatory CRT verification (required by rsa.h and protects against
     * inconsistent CRT imports and Bellcore faults). Use CC310 when N <= 2048
     * bits, falling back to software MPI for RSA-3072/4096 or HW error.
     */
    bool hw_verified = false;
    if (cc310_rsa_pub_verify(&M, key->e, E_LENGTH, &N, n_len, &C, &hw_verified)) {
        if (!hw_verified) goto cleanup;
    } else if (mbedtls_mpi_exp_mod(&V, &M, &E, &N, NULL) != 0 ||
               mbedtls_mpi_cmp_mpi(&V, &C) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_write_binary(&M, output, n_len) != 0) goto cleanup;
    DBG_MSG("CC310 rsa_private(%u) hw: %lu ms\n", key->nbits, CC310_TICK_ELAPSED());
    ret = 0;

cleanup:
    mbedtls_mpi_free(&V);
    mbedtls_mpi_free(&M);
    mbedtls_mpi_free(&H);
    mbedtls_mpi_free(&M2);
    mbedtls_mpi_free(&M1);
    mbedtls_mpi_free(&C2);
    mbedtls_mpi_free(&C1);
    mbedtls_mpi_free(&C);
    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&Qinv);
    mbedtls_mpi_free(&DQ);
    mbedtls_mpi_free(&DP);
    mbedtls_mpi_free(&E);
    mbedtls_mpi_free(&Q);
    mbedtls_mpi_free(&P);

    if (fallback) {
        DBG_MSG("CC310 rsa_private(%u) fallback to sw\n", key->nbits);
        return sw_rsa_private(key, input, output);
    }
    return ret;
}

#ifdef CC310_RSA4096_KAT
#include "../tests/rsa4096_vector.h"

bool cc310_rsa4096_kat(void) {
    uint8_t block[sizeof(kat_expected)];
    if (!cc310_ready || cc310_busy) return false;
    kat_hw_ops = kat_sw_ops = 0;
    for (size_t i = 0; i < sizeof(block); ++i) block[i] = (uint8_t)i;
    // Match PIV's in-place private operation. A correct software fallback is NOT a pass.
    return rsa_private(&kat_key, block, block) == 0 && kat_hw_ops == 2 && kat_sw_ops == 0 &&
           !cc310_busy && memcmp(block, kat_expected, sizeof(block)) == 0;
}
#endif

/* ========================================================================== */
/* CC310 AES-128 overrides (aes128_enc, aes128_dec, aes_crypt ECB/CBC)        */
/* ========================================================================== */

static int sw_aes_crypt(aes_mode_t mode, aes_operation_t operation, aes_key_size_t key_size,
                        const uint8_t *key, const uint8_t iv[AES_BLOCK_SIZE],
                        const uint8_t *in, uint8_t *out, size_t len) {
    unsigned int keybits = (unsigned int)key_size;
    int mbed_dir = (operation == AES_OP_ENCRYPT) ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT;
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);

    int err = (operation == AES_OP_ENCRYPT) ? mbedtls_aes_setkey_enc(&ctx, key, keybits)
                                            : mbedtls_aes_setkey_dec(&ctx, key, keybits);
    if (err == 0) {
        if (mode == AES_MODE_CBC) {
            uint8_t iv_buf[AES_BLOCK_SIZE];
            memcpy(iv_buf, iv, sizeof(iv_buf));
            err = mbedtls_aes_crypt_cbc(&ctx, mbed_dir, len, iv_buf, in, out);
            memzero(iv_buf, sizeof(iv_buf));
        } else {
            for (size_t off = 0; off < len && err == 0; off += AES_BLOCK_SIZE) {
                err = mbedtls_aes_crypt_ecb(&ctx, mbed_dir, in + off, out + off);
            }
        }
    }

    mbedtls_aes_free(&ctx);
    return err == 0 ? 0 : -1;
}

// Return only bytes already committed to out. For CBC, resume_iv tracks the
// ciphertext immediately preceding the first uncommitted input block.
static size_t cc310_aes128_run(SaSiAesOperationMode_t mode, SaSiAesEncryptMode_t dir,
                               const uint8_t *key, uint8_t *resume_iv,
                               const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t key_ram[16];
    uint8_t iv_ram[16];
    uint8_t buf_in[256];
    uint8_t buf_out[256];
    SaSiAesUserKeyData_t key_data = {.pKey = key_ram, .keySize = sizeof(key_ram)};

    memcpy(key_ram, key, sizeof(key_ram));
    if (mode == SASI_AES_MODE_CBC) memcpy(iv_ram, resume_iv, sizeof(iv_ram));

    cc310_busy = true;
    SaSiError_t err = SaSi_AesInit(&cc310_work.aes, dir, mode, SASI_AES_PADDING_NONE);
    if (err == SASI_OK && mode == SASI_AES_MODE_CBC) {
        err = SaSi_AesSetIv(&cc310_work.aes, iv_ram);
    }
    if (err == SASI_OK) {
        err = SaSi_AesSetKey(&cc310_work.aes, SASI_AES_USER_KEY, &key_data, sizeof(key_data));
    }

    size_t off = 0;
    while (err == SASI_OK && len - off > sizeof(buf_in)) {
        memcpy(buf_in, in + off, sizeof(buf_in));
        err = SaSi_AesBlock(&cc310_work.aes, buf_in, sizeof(buf_in), buf_out);
        if (err == SASI_OK) {
            if (mode == SASI_AES_MODE_CBC) {
                // For in-place decryption, save ciphertext before overwriting it.
                const uint8_t *ciphertext = dir == SASI_AES_DECRYPT ? in + off : buf_out;
                memcpy(resume_iv, ciphertext + sizeof(buf_in) - AES_BLOCK_SIZE, AES_BLOCK_SIZE);
            }
            memcpy(out + off, buf_out, sizeof(buf_in));
            off += sizeof(buf_in);
        }
    }
    if (err == SASI_OK) {
        size_t rem = len - off;
        size_t out_size = rem;
        memcpy(buf_in, in + off, rem);
        err = SaSi_AesFinish(&cc310_work.aes, rem, buf_in, rem, buf_out, &out_size);
        if (err == SASI_OK && out_size == rem) {
            memcpy(out + off, buf_out, rem);
            off += rem;
        }
    }

    SaSi_AesFree(&cc310_work.aes);
    memzero(&cc310_work.aes, sizeof(cc310_work.aes));
    cc310_busy = false;

    memzero(key_ram, sizeof(key_ram));
    memzero(iv_ram, sizeof(iv_ram));
    memzero(buf_in, sizeof(buf_in));
    memzero(buf_out, sizeof(buf_out));
    return off;
}

int aes128_enc(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_ENCRYPT, AES_KEY_128, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes128_dec(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_DECRYPT, AES_KEY_128, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes192_enc(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_ENCRYPT, AES_KEY_192, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes192_dec(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_DECRYPT, AES_KEY_192, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes256_enc(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_ENCRYPT, AES_KEY_256, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes256_dec(const uint8_t *in, uint8_t *out, const uint8_t *key) {
    return aes_crypt(AES_MODE_ECB, AES_OP_DECRYPT, AES_KEY_256, key, NULL, in, out, AES_BLOCK_SIZE);
}

int aes_crypt(aes_mode_t mode, aes_operation_t operation, aes_key_size_t key_size,
              const uint8_t *key, const uint8_t iv[AES_BLOCK_SIZE], const uint8_t *in,
              uint8_t *out, size_t len) {
    SaSiAesOperationMode_t cc_mode;
    switch (mode) {
    case AES_MODE_ECB:
        cc_mode = SASI_AES_MODE_ECB;
        break;
    case AES_MODE_CBC:
        cc_mode = SASI_AES_MODE_CBC;
        break;
    default:
        return -1;
    }

    if (operation != AES_OP_ENCRYPT && operation != AES_OP_DECRYPT) return -1;
    if (key_size != AES_KEY_128 && key_size != AES_KEY_192 && key_size != AES_KEY_256) return -1;
    if (len % AES_BLOCK_SIZE != 0) return -1;
    if (len == 0) return 0;
    if (in == NULL || out == NULL || key == NULL || (mode == AES_MODE_CBC && iv == NULL)) return -1;

    uint8_t resume_iv[AES_BLOCK_SIZE];
    if (key_size == AES_KEY_128 && cc310_ready && !cc310_busy) {
        SaSiAesEncryptMode_t dir = (operation == AES_OP_ENCRYPT) ? SASI_AES_ENCRYPT : SASI_AES_DECRYPT;
        if (mode == AES_MODE_CBC) {
            memcpy(resume_iv, iv, sizeof(resume_iv));
            iv = resume_iv;
        }
        size_t done = cc310_aes128_run(cc_mode, dir, key, resume_iv, in, out, len);
        if (done == len) {
            memzero(resume_iv, sizeof(resume_iv));
            return 0;
        }
        in += done;
        out += done;
        len -= done;
    }

    int ret = sw_aes_crypt(mode, operation, key_size, key, iv, in, out, len);
    memzero(resume_iv, sizeof(resume_iv));
    return ret;
}

/* ========================================================================== */
/* CC310 SHA-1 / SHA-256 overrides                                            */
/* ========================================================================== */

/* Core may abandon a context without finalizing it. Keep the complete state
 * in the caller's buffer, and only borrow the accelerator during final().
 * Once a message no longer fits, stream it through the allocation-free TF-PSA
 * software backend instead of losing the prefix needed to recover from DMA errors. */
typedef struct {
    uint32_t mode;
    uint32_t used;
    union {
        uint8_t bytes[sizeof(psa_hash_operation_t) - 2 * sizeof(uint32_t)];
        mbedtls_sha1_context sha1;
        mbedtls_sha256_context sha256;
    } state;
} cc310_hash_ctx_t;

#define HASH_STREAMING UINT32_MAX
_Static_assert(sizeof(cc310_hash_ctx_t) <= sizeof(sha1_ctx_t), "SHA-1 context too small");
_Static_assert(sizeof(cc310_hash_ctx_t) <= sizeof(sha256_ctx_t), "SHA-256 context too small");
_Static_assert(alignof(cc310_hash_ctx_t) <= alignof(sha1_ctx_t), "SHA-1 context alignment");
_Static_assert(alignof(cc310_hash_ctx_t) <= alignof(sha256_ctx_t), "SHA-256 context alignment");

/* The upstream SHA API is void. If even the software backend fails, never
 * let a caller sign or authenticate with a fabricated or partial digest. */
static void hash_check(int status) {
    if (status != 0) {
#ifdef NRF52840_XXAA
        NVIC_SystemReset();
#else
        abort();
#endif
    }
}

static void hash_start_stream(cc310_hash_ctx_t *h) {
    if (h->mode == CRYS_HASH_SHA1_mode) {
        mbedtls_sha1_context sw;
        mbedtls_sha1_init(&sw);
        hash_check(mbedtls_sha1_starts(&sw));
        hash_check(mbedtls_sha1_update(&sw, h->state.bytes, h->used));
        h->state.sha1 = sw;
        mbedtls_sha1_free(&sw);
    } else {
        mbedtls_sha256_context sw;
        mbedtls_sha256_init(&sw);
        hash_check(mbedtls_sha256_starts(&sw, 0));
        hash_check(mbedtls_sha256_update(&sw, h->state.bytes, h->used));
        h->state.sha256 = sw;
        mbedtls_sha256_free(&sw);
    }
    h->used = HASH_STREAMING;
}

static void cc310_hash_init(void *raw_ctx, CRYS_HASH_OperationMode_t mode) {
    cc310_hash_ctx_t *h = raw_ctx;
    memzero(h, sizeof(*h));
    h->mode = mode;
}

static void cc310_hash_update(void *raw_ctx, const uint8_t *data, size_t len) {
    cc310_hash_ctx_t *h = raw_ctx;
    if (len == 0) return;
    if (h->used != HASH_STREAMING) {
        if (len <= sizeof(h->state.bytes) - h->used) {
            memcpy(h->state.bytes + h->used, data, len);
            h->used += len;
            return;
        }
        hash_start_stream(h);
    }
    if (h->mode == CRYS_HASH_SHA1_mode) {
        hash_check(mbedtls_sha1_update(&h->state.sha1, data, len));
    } else {
        hash_check(mbedtls_sha256_update(&h->state.sha256, data, len));
    }
}

static void cc310_hash_final(void *raw_ctx, uint8_t *digest, size_t digest_len) {
    cc310_hash_ctx_t *h = raw_ctx;
    if (h->used != HASH_STREAMING && cc310_ready && !cc310_busy) {
        CRYS_HASH_Result_t result;
        cc310_busy = true;
        CRYSError_t err = CRYS_HASH_Init(&cc310_work.hash, h->mode);
        if (err == CRYS_OK && h->used) err = CRYS_HASH_Update(&cc310_work.hash, h->state.bytes, h->used);
        if (err == CRYS_OK) err = CRYS_HASH_Finish(&cc310_work.hash, result);
        memzero(&cc310_work.hash, sizeof(cc310_work.hash));
        cc310_busy = false;
        if (err == CRYS_OK) memcpy(digest, result, digest_len);
        memzero(result, sizeof(result));
        if (err == CRYS_OK) {
            memzero(h, sizeof(*h));
            return;
        }
    }
    if (h->used != HASH_STREAMING) hash_start_stream(h);
    if (h->mode == CRYS_HASH_SHA1_mode) {
        hash_check(mbedtls_sha1_finish(&h->state.sha1, digest));
    } else {
        hash_check(mbedtls_sha256_finish(&h->state.sha256, digest));
    }
    memzero(h, sizeof(*h));
}

void sha1_init(sha1_ctx_t *ctx) {
    cc310_hash_init(ctx, CRYS_HASH_SHA1_mode);
}

void sha1_update(sha1_ctx_t *ctx, const uint8_t *data, size_t len) {
    cc310_hash_update(ctx, data, len);
}

void sha1_final(sha1_ctx_t *ctx, uint8_t digest[SHA1_DIGEST_LENGTH]) {
    cc310_hash_final(ctx, digest, SHA1_DIGEST_LENGTH);
}

void sha256_init(sha256_ctx_t *ctx) {
    cc310_hash_init(ctx, CRYS_HASH_SHA256_mode);
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    cc310_hash_update(ctx, data, len);
}

void sha256_final(sha256_ctx_t *ctx, uint8_t digest[SHA256_DIGEST_LENGTH]) {
    cc310_hash_final(ctx, digest, SHA256_DIGEST_LENGTH);
}
#endif // ENABLE_CC310
