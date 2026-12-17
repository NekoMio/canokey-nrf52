/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2019 Ha Thach (tinyusb.org)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 */

#include <board.h>
#include <device.h>
#ifdef ENABLE_CC310
#include <cc310.h>
#endif

#include "boards.h"
#include "nrf_clock.h"
#include "nrf_drv_clock.h"
#include "nrf_gpio.h"

#include "nrfx.h"
#include "nrfx_power.h"
#include "nrf_rng.h"
#include "nrfx_timer.h"
#include "nrfx_uarte.h"

#include "app_error.h"

/*------------------------------------------------------------------*/
/* MACRO TYPEDEF CONSTANT ENUM
 *------------------------------------------------------------------*/
nrfx_timer_t m_timer_touch = NRFX_TIMER_INSTANCE(0);
nrfx_timer_t m_timer_timeout = NRFX_TIMER_INSTANCE(1);
nrfx_uarte_t m_uart_id = NRFX_UARTE_INSTANCE(0);

void board_init(void) {
    // stop LF clock just in case we jump from application without reset
    NRF_CLOCK->TASKS_LFCLKSTOP = 1UL;

    // Use Internal OSC to compatible with all boards
    NRF_CLOCK->LFCLKSRC = CLOCK_LFCLKSRC_SRC_RC;
    NRF_CLOCK->TASKS_LFCLKSTART = 1UL;

    // Clock init
    APP_ERROR_CHECK(nrf_drv_clock_init());
    nrf_drv_clock_hfclk_request(NULL);
    while (!nrf_drv_clock_hfclk_is_running()) {}
    nrf_rng_error_correction_enable();

#ifdef ENABLE_CC310
    // CRYS_RndInit samples the CryptoCell TRNG; do it before SysTick and
    // application timers start interrupting the sampling loop.
    cc310_init();
#endif

    // LED & buttons
    bsp_board_init(BSP_INIT_LEDS | BSP_INIT_BUTTONS);

    // 1ms tick timer
    SysTick_Config(SystemCoreClock / 1000);

// UART
#if defined(TX_PIN_NUMBER)
    nrfx_uarte_config_t uart_cfg =
        {
            .pseltxd = TX_PIN_NUMBER,
            .pselrxd = RX_PIN_NUMBER,
            .pselcts = CTS_PIN_NUMBER,
            .pselrts = RTS_PIN_NUMBER,
            .p_context = NULL,
            .baudrate = NRF_UARTE_BAUDRATE_115200, // CFG_BOARD_UART_BAUDRATE
            .interrupt_priority = 7,
            .hwfc = HWFC ? NRF_UARTE_HWFC_ENABLED : NRF_UARTE_HWFC_DISABLED,
            .parity = NRF_UARTE_PARITY_EXCLUDED,
        };

    nrfx_uarte_init(&m_uart_id, &uart_cfg, NULL);
#endif

    // Timer
    nrfx_timer_config_t timer_cfg = NRFX_TIMER_DEFAULT_CONFIG;
    timer_cfg.bit_width = NRF_TIMER_BIT_WIDTH_32;

    // Touch timer is executed every 10ms
    nrfx_err_t ret;
    ret = nrfx_timer_init(&m_timer_touch, &timer_cfg, timer_touch_handler);
    APP_ERROR_CHECK(ret);

    nrfx_timer_extended_compare(&m_timer_touch, NRF_TIMER_CC_CHANNEL0, nrfx_timer_ms_to_ticks(&m_timer_touch, 10), NRF_TIMER_SHORT_COMPARE0_CLEAR_MASK, true);

    nrfx_timer_enable(&m_timer_touch);

    // Timeout timer oneshot, configured in device_set_timeout()
    ret = nrfx_timer_init(&m_timer_timeout, &timer_cfg, timer_timeout_handler);
    APP_ERROR_CHECK(ret);

    const nrfx_power_config_t pwr_cfg = {0};
    APP_ERROR_CHECK(nrfx_power_init(&pwr_cfg));
}

//--------------------------------------------------------------------+
// Board porting API
//--------------------------------------------------------------------+

volatile uint32_t system_ticks = 0;
void SysTick_Handler(void) {
    system_ticks++;
}

int board_uart_write(void const *buf, int len) {
#if defined(TX_PIN_NUMBER)
    return (NRFX_SUCCESS == nrfx_uarte_tx(&m_uart_id, (uint8_t const *)buf, (size_t)len)) ? len : 0;
#else
    return 0;
#endif
}

// printf to UART
int _write(int fd, char *str, int len) {
    board_uart_write(str, len);
    return len;
}

// The USB and timer IRQs also use this hook. Use Cortex-M4 exclusive accesses
// rather than invoking an SVC from an interrupt handler.
int device_atomic_compare_and_swap(volatile uint32_t *var, uint32_t expect, uint32_t update) {
    return __atomic_compare_exchange_n(var, &expect, update, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 0 : -1;
}

int device_spinlock_lock(volatile uint32_t *lock, uint32_t blocking) {
    while(device_atomic_compare_and_swap(lock, 0, 1) != 0)
        if(!blocking) return -1;
    return 0;
}
void device_spinlock_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}
