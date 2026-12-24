// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define NRFX_SUCCESS 0
#define NRF_NVMC_PARTIAL_ERASE_PRESENT 1
#define __get_IPSR() 0
#define __get_PRIMASK() 0
#define __disable_irq() ((void)0)
#define __set_PRIMASK(mask) ((void)(mask))
#define nrfx_nvmc_flash_page_size_get() 4096u
int nrfx_nvmc_page_erase(uintptr_t address);
int nrfx_nvmc_page_partial_erase_init(uintptr_t address, uint32_t duration_ms);
bool nrfx_nvmc_page_partial_erase_continue(void);
