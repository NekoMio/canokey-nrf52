// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <algo.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void cc310_init(void);
#ifdef CC310_RSA4096_KAT
bool cc310_rsa4096_kat(void);
#endif
bool cc310_random_bytes(uint8_t *buf, size_t len);

// For applets consuming only PRIVATE_KEY_LENGTH[type] bytes, not a full point.
int cc310_ecdh_x(key_type_t type, const uint8_t *priv_key, const uint8_t *receiver_pub_key, uint8_t *out);
