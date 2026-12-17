// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <memzero.h>
#include <nrf_rng.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Hardware bias correction is enabled in board_init. Bound each byte by
// polls, not SysTick: this must terminate even when interrupts are masked.
static inline bool nrf_entropy_read(uint8_t *buf, size_t len) {
    if (!len) return true;
    nrf_rng_event_clear(NRF_RNG_EVENT_VALRDY);
    nrf_rng_task_trigger(NRF_RNG_TASK_START);
    for (size_t i = 0; i < len; ++i) {
        unsigned remaining = 1000000;
        while (!nrf_rng_event_get(NRF_RNG_EVENT_VALRDY)) {
            if (--remaining == 0) {
                nrf_rng_task_trigger(NRF_RNG_TASK_STOP);
                memzero(buf, len);
                return false;
            }
        }
        buf[i] = nrf_rng_random_value_get();
        nrf_rng_event_clear(NRF_RNG_EVENT_VALRDY);
    }
    nrf_rng_task_trigger(NRF_RNG_TASK_STOP);
    return true;
}
