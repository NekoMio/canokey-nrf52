// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { NRF_RNG_TASK_STOP, NRF_RNG_TASK_START, NRF_RNG_EVENT_VALRDY };
static unsigned available;
static bool running;
static inline void nrf_rng_event_clear(int event) { (void)event; }
static inline void nrf_rng_task_trigger(int task) { running = task == NRF_RNG_TASK_START; }
static inline bool nrf_rng_event_get(int event) { return event == NRF_RNG_EVENT_VALRDY && running && available; }
static inline uint8_t nrf_rng_random_value_get(void) { return available--; }
