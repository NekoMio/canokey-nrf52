// SPDX-License-Identifier: Apache-2.0
// End-to-end host regression test built against the firmware's exact trimmed
// config/psa_config.h. Exercises FIDO2/CTAP2 (including ES384, PIN/UV,
// hmac-secret), PIV algorithms (ECC, Ed25519 randomized, X25519, RSA, 3DES,
// AES-192/256, ML-DSA-65, ML-KEM-512/768), OpenPGP APDUs (keygen, sign, ECDH
// decipher), and OATH HMAC-SHA1/256/512.
#include "../src/cc310.c"
#include "rsa4096_vector.h"
#include <aes.h>
#include <apdu.h>
#include <applets.h>
#include <assert.h>
#include <des.h>
#include <device-config.h>
#include <device.h>
#include <ecc.h>
#include <hmac.h>
#include <lfs_init.h>
#include <ml-dsa-65.h>
#include <ml-kem-512.h>
#include <ml-kem-768.h>
#include <nrf_nvmc.h>
#include <nrfx_nvmc.h>
#include <rsa.h>
#include <sha.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "cose-key.h"
#include "secret.h"

extern int ctap_platform_sha384(const uint8_t *input, size_t len, uint8_t digest[SHA384_DIGEST_LENGTH]);

/* Simulated 256 KiB Flash backing for real applet startup (OpenPGP/CTAP/PIV). */
alignas(4096) uint8_t _lfs_begin[256 * 1024];
static uintptr_t pe_addr;
static uint32_t pe_duration, pe_elapsed;

void nrf_nvmc_write_words(uintptr_t address, const uint32_t *data, uint32_t words) {
    for (size_t i = 0; i < words * 4; ++i) ((uint8_t *)address)[i] &= ((const uint8_t *)data)[i];
}
int nrfx_nvmc_page_erase(uintptr_t address) {
    memset((void *)address, 0xff, 4096);
    return NRFX_SUCCESS;
}
int nrfx_nvmc_page_partial_erase_init(uintptr_t address, uint32_t duration_ms) {
    assert(address % 4096 == 0 && duration_ms > 0);
    pe_addr = address;
    pe_duration = duration_ms;
    pe_elapsed = 0;
    return NRFX_SUCCESS;
}
bool nrfx_nvmc_page_partial_erase_continue(void) {
    pe_elapsed += pe_duration;
    if (pe_elapsed < 85) return false;
    memset((void *)pe_addr, 0xff, 4096);
    return true;
}

static uint16_t send_apdu(const uint8_t *cmd, size_t len, uint8_t *resp, size_t *resp_len) {
    CAPDU in = {.data = shared_io_buffer};
    RAPDU out = {.data = shared_io_buffer};
    assert(build_capdu(&in, cmd, (uint16_t)len) == 0);
    process_apdu_from(&in, &out, APDU_TRANSPORT_CCID);
    if (resp && resp_len) {
        assert(out.len <= *resp_len);
        memcpy(resp, out.data, out.len);
        *resp_len = out.len;
    }
    return out.sw;
}

static void test_ctap_sha384_and_signing(void) {
    // NIST SHA-384("abc") vector — catches accidental PSA_WANT_ALG_SHA_384 removal.
    static const uint8_t sha384_abc[48] = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
        0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
        0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    };
    uint8_t digest[48] = {0};
    assert(ctap_platform_sha384((const uint8_t *)"abc", 3, digest) == 0);
    assert(memcmp(digest, sha384_abc, sizeof(sha384_abc)) == 0);

    const int32_t algs[] = {COSE_ALG_ES256, COSE_ALG_ES384, COSE_ALG_EDDSA};
    const key_type_t types[] = {SECP256R1, SECP384R1, ED25519};
    const uint8_t msg[32] = {0x42, 0x11, 0x22, 0x33};
    for (size_t i = 0; i < 3; ++i) {
        ecc_key_t key = {0};
        uint8_t sig[128] = {0};
        assert(ecc_generate(types[i], &key) == 0);
        int sig_len = sign_with_private_key(algs[i], &key, msg, sizeof(msg), sig);
        assert(sig_len > 0);
    }
}

static void test_ctap_pin_uv_and_hmac_secret(void) {
    // Exercise CTAP2 ClientPIN v1 & v2 (ECDH + AES-256-CBC + HMAC-SHA256).
    cp_initialize(true);
    uint8_t host_pub[64];
    ecc_key_t host = {0};
    assert(ecc_generate(SECP256R1, &host) == 0);

    for (int proto = 1; proto <= 2; ++proto) {
        uint8_t key_buf[64];
        memcpy(key_buf, host.pub, 64);
        assert(cp_decapsulate(key_buf, proto) == 0);
        size_t shared_len = (proto == 1) ? 32 : 64;
        size_t ct_len = (proto == 1) ? 32 : 48;
        uint8_t pt[32], ct[48], dec[32], mac[32];
        for (size_t i = 0; i < sizeof(pt); ++i) pt[i] = (uint8_t)(i + proto * 17);
        assert(cp_encrypt(key_buf, pt, sizeof(pt), ct, proto) == 0);
        assert(cp_decrypt(key_buf, ct, ct_len, dec, proto) == 0);
        assert(memcmp(dec, pt, sizeof(pt)) == 0);

        hmac_sha256(key_buf, 32, ct, ct_len, mac);
        assert(cp_verify(key_buf, shared_len, ct, ct_len, mac, proto));
        mac[0] ^= 1;
        assert(!cp_verify(key_buf, shared_len, ct, ct_len, mac, proto));
    }
    (void)host_pub;

    // Exercise CTAP2 hmac-secret (32B and 64B salts, UV separation).
    const uint8_t nonce[32] = {1, 2, 3, 4};
    uint8_t salt[64], out1[64], out2[64], out_uv[64];
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)(0x80 + i);
    assert(make_hmac_secret_output(nonce, salt, 32, out1, false) == 0);
    assert(make_hmac_secret_output(nonce, salt, 32, out2, false) == 0);
    assert(memcmp(out1, out2, 32) == 0);
    assert(make_hmac_secret_output(nonce, salt, 32, out_uv, true) == 0);
    assert(memcmp(out1, out_uv, 32) != 0);
    assert(make_hmac_secret_output(nonce, salt, 64, out1, true) == 0);
    assert(memcmp(out1, out1 + 32, 32) != 0);
}

static void test_piv_and_crypto_algorithms(void) {
    // 1. All short-Weierstrass ECC curves (including SM2): keygen, verify, sign, ECDH.
    const key_type_t ecc_types[] = {SECP256R1, SECP256K1, SECP384R1, SECP521R1, SM2};
    for (size_t i = 0; i < sizeof(ecc_types) / sizeof(ecc_types[0]); ++i) {
        key_type_t t = ecc_types[i];
        ecc_key_t a = {0}, b = {0};
        uint8_t digest[66] = {0}, sig[132] = {0}, s1[132] = {0}, s2[132] = {0};
        digest[PRIVATE_KEY_LENGTH[t] - 1] = 0x5a;
        assert(ecc_generate(t, &a) == 0 && ecc_verify_private_key(t, &a) == 1);
        assert(ecc_generate(t, &b) == 0);
        assert(ecc_sign(t, &a, digest, PRIVATE_KEY_LENGTH[t], sig) == 0);
        assert(ecdh(t, a.pri, b.pub, s1) == 0 && ecdh(t, b.pri, a.pub, s2) == 0);
        assert(memcmp(s1, s2, PRIVATE_KEY_LENGTH[t]) == 0);
    }

    // 2. Ed25519 (standard + PIV randomized streaming) and X25519 ECDH.
    ecc_key_t ed = {0}, x1 = {0}, x2 = {0};
    uint8_t ed_sig[64] = {0}, xs1[32] = {0}, xs2[32] = {0};
    assert(ecc_generate(ED25519, &ed) == 0);
    assert(ecc_sign(ED25519, &ed, (const uint8_t *)"hello", 5, ed_sig) == 0);
    ed25519_randomized_sign_state_t rstate;
    assert(ed25519_randomized_sign_init(&rstate, &ed) == 0);
    assert(ed25519_randomized_sign_update(&rstate, (const uint8_t *)"part1", 5) == 0);
    assert(ed25519_randomized_sign_update(&rstate, (const uint8_t *)"part2", 5) == 0);
    assert(ed25519_randomized_sign_final(&rstate, ed_sig) == 0);
    ed25519_randomized_sign_clear(&rstate);

    assert(ecc_generate(X25519, &x1) == 0 && ecc_generate(X25519, &x2) == 0);
    // ecc_generate() stores X25519 pubkeys big-endian; ecdh(X25519) takes RFC 7748 little-endian.
    uint8_t x1_pub_le[32], x2_pub_le[32];
    memcpy(x1_pub_le, x1.pub, 32);
    memcpy(x2_pub_le, x2.pub, 32);
    swap_big_number_endian(x1_pub_le);
    swap_big_number_endian(x2_pub_le);
    assert(ecdh(X25519, x1.pri, x2_pub_le, xs1) == 0 && ecdh(X25519, x2.pri, x1_pub_le, xs2) == 0);
    assert(memcmp(xs1, xs2, 32) == 0);

    // 3. RSA-2048 keygen/CRT/sign/decrypt + RSA-4096 private op KAT.
    rsa_key_t rsa = {0};
    uint8_t sig2048[256] = {0}, pub_n[256] = {0};
    assert(rsa_generate_key(&rsa, 2048) == 0);
    assert(rsa_check_crt(&rsa) == 0);
    assert(rsa_get_public_key(&rsa, pub_n) == 0);
    assert(rsa_sign_pkcs_v15(&rsa, (const uint8_t *)"digest-for-rsa", 14, sig2048) == 0);

    // Build PKCS#1 v1.5 type-2 block, encrypt with public e=65537, then decrypt via rsa_decrypt_pkcs_v15.
    uint8_t msg[] = "secret-piv-msg";
    uint8_t em[256], ct[256], pt[256];
    em[0] = 0x00;
    em[1] = 0x02;
    memset(em + 2, 0x55, sizeof(em) - 3 - sizeof(msg));
    em[sizeof(em) - 1 - sizeof(msg)] = 0x00;
    memcpy(em + sizeof(em) - sizeof(msg), msg, sizeof(msg));
    mbedtls_mpi m, n, e, c;
    mbedtls_mpi_init(&m);
    mbedtls_mpi_init(&n);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&c);
    assert(mbedtls_mpi_read_binary(&m, em, sizeof(em)) == 0);
    assert(mbedtls_mpi_read_binary(&n, pub_n, sizeof(pub_n)) == 0);
    assert(mbedtls_mpi_lset(&e, 65537) == 0);
    assert(mbedtls_mpi_exp_mod(&c, &m, &e, &n, NULL) == 0);
    assert(mbedtls_mpi_write_binary(&c, ct, sizeof(ct)) == 0);
    mbedtls_mpi_free(&c);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&m);
    size_t olen = 0;
    uint8_t bad_pad = 1;
    assert(rsa_decrypt_pkcs_v15(&rsa, ct, &olen, pt, &bad_pad) == 0);
    assert(bad_pad == 0 && olen == sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);

    uint8_t r4096[sizeof(kat_expected)];
    for (size_t i = 0; i < sizeof(r4096); ++i) r4096[i] = (uint8_t)i;
    assert(rsa_private(&kat_key, r4096, r4096) == 0);
    assert(memcmp(r4096, kat_expected, sizeof(kat_expected)) == 0);

    // 4. Symmetric: AES-128/192/256 ECB/CBC + 3DES (PIV management key).
    uint8_t k32[32] = {0x11}, iv[16] = {0x22}, in[48], tmp[48], out[48];
    for (size_t i = 0; i < sizeof(in); ++i) in[i] = (uint8_t)(i * 3 + 1);
    const aes_key_size_t ks[] = {AES_KEY_128, AES_KEY_192, AES_KEY_256};
    for (size_t i = 0; i < 3; ++i) {
        assert(aes_crypt(AES_MODE_ECB, AES_OP_ENCRYPT, ks[i], k32, NULL, in, tmp, sizeof(in)) == 0);
        assert(aes_crypt(AES_MODE_ECB, AES_OP_DECRYPT, ks[i], k32, NULL, tmp, out, sizeof(in)) == 0);
        assert(memcmp(in, out, sizeof(in)) == 0);
        assert(aes_crypt(AES_MODE_CBC, AES_OP_ENCRYPT, ks[i], k32, iv, in, tmp, sizeof(in)) == 0);
        assert(aes_crypt(AES_MODE_CBC, AES_OP_DECRYPT, ks[i], k32, iv, tmp, out, sizeof(in)) == 0);
        assert(memcmp(in, out, sizeof(in)) == 0);
    }
    uint8_t des_key[24] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t des_in[8] = "ABCDEFGH", des_ct[8], des_pt[8];
    assert(tdes_enc(des_in, des_ct, des_key) == 0 && tdes_dec(des_ct, des_pt, des_key) == 0);
    assert(memcmp(des_in, des_pt, 8) == 0);

    // 5. Post-Quantum: ML-DSA-65 + ML-KEM-512 + ML-KEM-768.
    static uint8_t mldsa_pk[MLDSA_PK_BYTES], mldsa_sig[MLDSA_SIG_BYTES];
    uint8_t mldsa_seed[MLDSA_SEEDBYTES] = {0x33}, mldsa_tr[MLDSA_TRBYTES];
    size_t mldsa_sig_len = 0;
    assert(ml_dsa_65_keygen(mldsa_pk, NULL, mldsa_tr, mldsa_seed) == 0);
    assert(ml_dsa_65_sign_seed(mldsa_sig, &mldsa_sig_len, (const uint8_t *)"pq-msg", 6,
                               NULL, 0, mldsa_seed, mldsa_tr) == 0);
    assert(mldsa_sig_len == MLDSA_SIG_BYTES);

    static uint8_t ek512[MLKEM512_PUBLIC_KEY_BYTES], ct512[MLKEM512_CIPHERTEXT_BYTES];
    static uint8_t ek512_scratch[MLKEM512_PUBLIC_KEY_BYTES];
    uint8_t seed512[MLKEM512_KEYGEN_SEED_BYTES] = {0x44}, ss512_a[32], ss512_b[32];
    assert(ml_kem_512_seed_to_public(ek512, seed512) == 0);
    assert(ml_kem_512_encaps(ct512, ss512_a, ek512, NULL) == 0);
    assert(ml_kem_512_decaps_seed(ss512_b, ct512, seed512, ek512_scratch) == 0);
    assert(memcmp(ss512_a, ss512_b, 32) == 0);

    static uint8_t ek768[MLKEM768_PUBLIC_KEY_BYTES], ct768[MLKEM768_CIPHERTEXT_BYTES];
    static uint8_t ek768_scratch[MLKEM768_PUBLIC_KEY_BYTES];
    uint8_t seed768[MLKEM768_KEYGEN_SEED_BYTES] = {0x55}, ss768_a[32], ss768_b[32];
    assert(ml_kem_768_seed_to_public(ek768, seed768) == 0);
    assert(ml_kem_768_encaps(ct768, ss768_a, ek768, NULL) == 0);
    assert(ml_kem_768_decaps_seed(ss768_b, ct768, seed768, ek768_scratch) == 0);
    assert(memcmp(ss768_a, ss768_b, 32) == 0);
}

static void test_openpgp_apdu(void) {
    uint8_t resp[512];
    size_t rlen;

    // SELECT OpenPGP
    static const uint8_t sel[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};
    rlen = sizeof(resp);
    assert(send_apdu(sel, sizeof(sel), resp, &rlen) == SW_NO_ERROR);

    // VERIFY PW3 ("12345678")
    static const uint8_t pw3[] = {0x00, 0x20, 0x00, 0x83, 0x08, '1', '2', '3', '4', '5', '6', '7', '8'};
    assert(send_apdu(pw3, sizeof(pw3), NULL, NULL) == SW_NO_ERROR);

    // Set SIG (C1) to P-256 (ECDSA 0x13 + OID 2A 86 48 CE 3D 03 01 07)
    static const uint8_t set_sig_p256[] = {
        0x00, 0xDA, 0x00, 0xC1, 0x09, 0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    };
    assert(send_apdu(set_sig_p256, sizeof(set_sig_p256), NULL, NULL) == SW_NO_ERROR);

    // Set DEC (C2) to X25519 (ECDH 0x12 + OID 2B 06 01 04 01 97 55 01 05 01)
    static const uint8_t set_dec_x25519[] = {
        0x00, 0xDA, 0x00, 0xC2, 0x0B, 0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
    };
    assert(send_apdu(set_dec_x25519, sizeof(set_dec_x25519), NULL, NULL) == SW_NO_ERROR);

    // GENERATE ASYMMETRIC KEY PAIR: SIG (B6 00) and DEC (B8 00)
    static const uint8_t gen_sig[] = {0x00, 0x47, 0x80, 0x00, 0x02, 0xB6, 0x00, 0x00};
    rlen = sizeof(resp);
    assert(send_apdu(gen_sig, sizeof(gen_sig), resp, &rlen) == SW_NO_ERROR && rlen > 65);

    static const uint8_t gen_dec[] = {0x00, 0x47, 0x80, 0x00, 0x02, 0xB8, 0x00, 0x00};
    rlen = sizeof(resp);
    assert(send_apdu(gen_dec, sizeof(gen_dec), resp, &rlen) == SW_NO_ERROR && rlen >= 34);
    // Extract 32-byte X25519 card public key (7F49 len 86 20 <32B>).
    assert(resp[0] == 0x7F && resp[1] == 0x49 && resp[3] == 0x86 && resp[4] == 0x20);
    uint8_t card_x25519_pub[32];
    memcpy(card_x25519_pub, resp + 5, 32);

    // VERIFY PW1 for CDS (mode 81) and sign 32-byte digest via PSO:CDS (2A 9E 9A)
    static const uint8_t pw1_81[] = {0x00, 0x20, 0x00, 0x81, 0x06, '1', '2', '3', '4', '5', '6'};
    assert(send_apdu(pw1_81, sizeof(pw1_81), NULL, NULL) == SW_NO_ERROR);
    uint8_t cds[5 + 32 + 1] = {0x00, 0x2A, 0x9E, 0x9A, 0x20};
    for (int i = 0; i < 32; ++i) cds[5 + i] = (uint8_t)(i + 1);
    cds[37] = 0x00;
    rlen = sizeof(resp);
    assert(send_apdu(cds, sizeof(cds), resp, &rlen) == SW_NO_ERROR && rlen == 64);

    // VERIFY PW1 for DEC (mode 82) and run PSO:DECIPHER (2A 80 86) with ephemeral X25519 key
    static const uint8_t pw1_82[] = {0x00, 0x20, 0x00, 0x82, 0x06, '1', '2', '3', '4', '5', '6'};
    assert(send_apdu(pw1_82, sizeof(pw1_82), NULL, NULL) == SW_NO_ERROR);
    ecc_key_t eph = {0};
    assert(ecc_generate(X25519, &eph) == 0);
    uint8_t eph_pub_le[32], expected_ss[32];
    memcpy(eph_pub_le, eph.pub, 32);
    swap_big_number_endian(eph_pub_le);
    // OpenPGP returns X25519 pubkey and expects/returns ECDH shared secret in RFC 7748 little-endian.
    assert(ecdh(X25519, eph.pri, card_x25519_pub, expected_ss) == 0);

    // Cipher DO: A6 25 | 7F49 22 | 86 20 <32B ephemeral LE pubkey>
    uint8_t dec_cmd[5 + 7 + 32 + 1] = {
        0x00, 0x2A, 0x80, 0x86, 39,
        0xA6, 0x25, 0x7F, 0x49, 0x22, 0x86, 0x20,
    };
    memcpy(dec_cmd + 12, eph_pub_le, 32);
    dec_cmd[44] = 0x00;
    rlen = sizeof(resp);
    assert(send_apdu(dec_cmd, sizeof(dec_cmd), resp, &rlen) == SW_NO_ERROR && rlen == 32);
    assert(memcmp(resp, expected_ss, 32) == 0);
}

static void test_oath_hmacs(void) {
    // RFC 2202 / RFC 4231 test case 1 (key = 20x 0x0b, data = "Hi There").
    uint8_t key[20], mac[64];
    memset(key, 0x0b, sizeof(key));
    static const uint8_t exp_sha1[20] = {
        0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b,
        0xc0, 0xb6, 0xfb, 0x37, 0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00,
    };
    static const uint8_t exp_sha256[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    };
    static const uint8_t exp_sha512[64] = {
        0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d, 0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
        0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78, 0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
        0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02, 0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
        0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70, 0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54,
    };
    hmac_sha1(key, sizeof(key), (const uint8_t *)"Hi There", 8, mac);
    assert(memcmp(mac, exp_sha1, 20) == 0);
    hmac_sha256(key, sizeof(key), (const uint8_t *)"Hi There", 8, mac);
    assert(memcmp(mac, exp_sha256, 32) == 0);
    hmac_sha512(key, sizeof(key), (const uint8_t *)"Hi There", 8, mac);
    assert(memcmp(mac, exp_sha512, 64) == 0);
}

int main(void) {
    memset(_lfs_begin, 0xff, sizeof(_lfs_begin));
    assert(littlefs_init() == 0);
    init_apdu_buffer();
    device_init();
    assert(storage_start_applets() == 0);

    test_ctap_sha384_and_signing();
    test_ctap_pin_uv_and_hmac_secret();
    test_piv_and_crypto_algorithms();
    test_openpgp_apdu();
    test_oath_hmacs();
    return 0;
}
