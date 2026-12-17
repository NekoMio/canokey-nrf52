// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>

void nrf_nvmc_write_words(uintptr_t address, const uint32_t *data, uint32_t words);
