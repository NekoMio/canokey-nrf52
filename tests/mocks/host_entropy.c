// SPDX-License-Identifier: Apache-2.0
// Host entropy driver matching MBEDTLS_PSA_DRIVER_GET_ENTROPY in config/psa_config.h.
#include <mbedtls/platform.h>
#include <psa/crypto.h>
#include <stdint.h>
#include <stdio.h>

int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size) {
    *estimate_bits = 0;
    if (flags) return PSA_ERROR_NOT_SUPPORTED;
    if (!output_size) return 0;

    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t n = fread(output, 1, output_size, f);
        fclose(f);
        if (n == output_size) {
            *estimate_bits = output_size * 8;
            return 0;
        }
    }
    return PSA_ERROR_INSUFFICIENT_ENTROPY;
}
