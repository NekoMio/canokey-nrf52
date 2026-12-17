// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>

#define NRFX_SUCCESS 0
#define __get_IPSR() 0
#define __get_PRIMASK() 0
#define __disable_irq() ((void)0)
#define __set_PRIMASK(mask) ((void)(mask))
#define nrfx_nvmc_flash_page_size_get() 4096u
int nrfx_nvmc_page_erase(uintptr_t address);
