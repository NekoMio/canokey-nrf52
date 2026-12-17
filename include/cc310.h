// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void cc310_init(void);
bool cc310_random_bytes(uint8_t *buf, size_t len);
