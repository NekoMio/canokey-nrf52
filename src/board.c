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
#include "nrf_delay.h"
#include "nrf_drv_clock.h"
#include "nrf_gpio.h"

#include "nrfx.h"
#include "nrfx_power.h"
#include "nrf_rng.h"
#include "nrfx_timer.h"
#if defined(PORT_DEBUG_OUTPUT) && defined(TX_PIN_NUMBER)
#include "nrfx_uarte.h"
#endif

#include "app_error.h"

/*------------------------------------------------------------------*/
/* MACRO TYPEDEF CONSTANT ENUM
 *------------------------------------------------------------------*/
// RTC0 runs on 32.768 kHz LFCLK with PRESCALER=3 -> 8192 Hz (122.07 us/tick).
// Exact ms conversion: (ticks * 1000) / 8192 == (ticks * 125) >> 10.
// 82 ticks = 10.01 ms periodic touch/LED polling; CC[1] handles WFE delays.
#define BOARD_RTC_PRESCALER      3u
#define BOARD_RTC_FREQ_HZ        8192u
#define BOARD_RTC_COUNTER_MASK   0x00FFFFFFu
#define BOARD_RTC_TOUCH_TICKS    82u

nrfx_timer_t m_timer_timeout = NRFX_TIMER_INSTANCE(1);
#if defined(PORT_DEBUG_OUTPUT) && defined(TX_PIN_NUMBER)
nrfx_uarte_t m_uart_id = NRFX_UARTE_INSTANCE(0);
#endif

static volatile uint32_t rtc_overflows;

static void rtc0_init(void) {
    NRF_RTC0->TASKS_STOP = 1UL;
    NRF_RTC0->TASKS_CLEAR = 1UL;
    NRF_RTC0->PRESCALER = BOARD_RTC_PRESCALER;
    NRF_RTC0->EVENTS_OVRFLW = 0UL;
    NRF_RTC0->EVENTS_COMPARE[0] = 0UL;
    NRF_RTC0->EVENTS_COMPARE[1] = 0UL;
    NRF_RTC0->CC[0] = BOARD_RTC_TOUCH_TICKS;
    NRF_RTC0->EVTENCLR = 0xFFFFFFFFUL;
    NRF_RTC0->INTENCLR = 0xFFFFFFFFUL;
    NRF_RTC0->INTENSET = RTC_INTENSET_OVRFLW_Msk | RTC_INTENSET_COMPARE0_Msk;

    NVIC_ClearPendingIRQ(RTC0_IRQn);
    NVIC_SetPriority(RTC0_IRQn, 6);
    NVIC_EnableIRQ(RTC0_IRQn);

    NRF_RTC0->TASKS_START = 1UL;
}

void RTC0_IRQHandler(void) {
    if (NRF_RTC0->EVENTS_OVRFLW) {
        NRF_RTC0->EVENTS_OVRFLW = 0UL;
        (void)NRF_RTC0->EVENTS_OVRFLW;
        rtc_overflows++;
    }
    if (NRF_RTC0->EVENTS_COMPARE[1]) {
        NRF_RTC0->EVENTS_COMPARE[1] = 0UL;
        NRF_RTC0->INTENCLR = RTC_INTENCLR_COMPARE1_Msk;
        (void)NRF_RTC0->EVENTS_COMPARE[1];
    }
    if (NRF_RTC0->EVENTS_COMPARE[0]) {
        NRF_RTC0->EVENTS_COMPARE[0] = 0UL;
        NRF_RTC0->CC[0] = (NRF_RTC0->COUNTER + BOARD_RTC_TOUCH_TICKS) & BOARD_RTC_COUNTER_MASK;
        (void)NRF_RTC0->EVENTS_COMPARE[0];
        board_touch_tick();
    }
}

uint64_t board_rtc_ticks(void) {
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    uint32_t ovf = rtc_overflows;
    uint32_t cnt = NRF_RTC0->COUNTER;
    if (NRF_RTC0->EVENTS_OVRFLW) {
        cnt = NRF_RTC0->COUNTER;
        if (cnt < 0x800000u) ++ovf;
    }
    __set_PRIMASK(mask);
    return ((uint64_t)ovf << 24) | cnt;
}

void board_rtc_arm_wakeup(uint32_t delay_ms) {
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    if (!(NRF_RTC0->INTENSET & RTC_INTENSET_COMPARE1_Msk)) {
        // nRF52840 RTC requires CC >= COUNTER + 2 to guarantee a compare match.
        uint32_t delta = delay_ms > 500000u ? 0x00400000u : ((delay_ms * BOARD_RTC_FREQ_HZ + 999u) / 1000u);
        if (delta < 2u) delta = 2u;
        NRF_RTC0->EVENTS_COMPARE[1] = 0UL;
        NRF_RTC0->CC[1] = (NRF_RTC0->COUNTER + delta) & BOARD_RTC_COUNTER_MASK;
        NRF_RTC0->INTENSET = RTC_INTENSET_COMPARE1_Msk;
        (void)NRF_RTC0->INTENSET;
    }
    __set_PRIMASK(mask);
}

void board_rtc_disarm_wakeup(void) {
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    NRF_RTC0->INTENCLR = RTC_INTENCLR_COMPARE1_Msk;
    NRF_RTC0->EVENTS_COMPARE[1] = 0UL;
    (void)NRF_RTC0->EVENTS_COMPARE[1];
    __set_PRIMASK(mask);
}

// 1 KiB MPU no-access guard at the bottom of the reserved stack region.
// __StackLimit is 0x20028000 (32 KiB aligned for 96 KiB stack at 0x20040000).
// __StackLimit and __StackTop are declared as extern uint32_t in app_util.h.
static void mpu_stack_guard_init(void) {
    uintptr_t guard_base = ((uintptr_t)&__StackLimit + 1023u) & ~(uintptr_t)1023u;
    if (guard_base + 1024u > (uintptr_t)&__StackTop) return;

    __DMB();
    MPU->CTRL = 0UL;
    MPU->RNR = 0UL;
    MPU->RBAR = (uint32_t)guard_base;
    // SIZE=9 -> 2^(9+1) = 1024 bytes, AP=0 (no access), XN=1, ENABLE=1.
    MPU->RASR = (9UL << MPU_RASR_SIZE_Pos) | MPU_RASR_XN_Msk | MPU_RASR_ENABLE_Msk;
    // Enable default privileged memory map; keep HFNMIENA=0 so HardFault never double-faults.
    MPU->CTRL = MPU_CTRL_PRIVDEFENA_Msk | MPU_CTRL_ENABLE_Msk;
    SCB->SHCSR |= SCB_SHCSR_MEMFAULTENA_Msk;
    __DSB();
    __ISB();
}

_Noreturn void board_fatal_blink(unsigned flashes) {
    __disable_irq();
    MPU->CTRL = 0UL;
    __DSB();
    __ISB();
    NRF_USBD->USBPULLUP = 0UL;
    if (flashes == 4u && (SCB->CFSR & SCB_CFSR_MEMFAULTSR_Msk)) {
        flashes = 5u; // Escalated MPU / stack-overflow fault
    }
    bsp_board_init(BSP_INIT_LEDS);
    for (;;) {
        for (unsigned i = 0; i < flashes; ++i) {
            led_on();
            nrf_delay_ms(120);
            led_off();
            nrf_delay_ms(120);
        }
        nrf_delay_ms(1000);
    }
}

__attribute__((naked)) void HardFault_Handler(void) {
    __asm volatile(
        "ldr r0, =__StackTop\n"
        "msr msp, r0\n"
        "movs r0, #4\n"
        "b board_fatal_blink\n"
    );
}

__attribute__((naked)) void MemoryManagement_Handler(void) {
    __asm volatile(
        "ldr r0, =__StackTop\n"
        "msr msp, r0\n"
        "movs r0, #5\n"
        "b board_fatal_blink\n"
    );
}

void board_init(void) {
    // Enable Flash instruction cache (disabled by default after reset).
    NRF_NVMC->ICACHECNF = NVMC_ICACHECNF_CACHEEN_Enabled << NVMC_ICACHECNF_CACHEEN_Pos;
    mpu_stack_guard_init();

    // Use internal RC LFCLK so all boards work regardless of 32 kHz crystal population.
    if ((NRF_CLOCK->LFCLKSTAT & CLOCK_LFCLKSTAT_STATE_Msk) &&
        ((NRF_CLOCK->LFCLKSTAT & CLOCK_LFCLKSTAT_SRC_Msk) !=
         (CLOCK_LFCLKSTAT_SRC_RC << CLOCK_LFCLKSTAT_SRC_Pos))) {
        NRF_CLOCK->TASKS_LFCLKSTOP = 1UL;
        while (NRF_CLOCK->LFCLKSTAT & CLOCK_LFCLKSTAT_STATE_Msk) {}
    }
    if (!(NRF_CLOCK->LFCLKSTAT & CLOCK_LFCLKSTAT_STATE_Msk)) {
        NRF_CLOCK->EVENTS_LFCLKSTARTED = 0UL;
        NRF_CLOCK->LFCLKSRC = CLOCK_LFCLKSRC_SRC_RC;
        NRF_CLOCK->TASKS_LFCLKSTART = 1UL;
        while (!NRF_CLOCK->EVENTS_LFCLKSTARTED) {}
    }

    // sdk_config.h selects RC LFCLK, matching the source started above, so
    // nrfx_clock_enable() cannot switch LFCLK away from RC (some boards have
    // no 32.768 kHz crystal, and RTC0 tick/WFE wakeups depend on LFCLK).
    NRF_CLOCK->EVENTS_LFCLKSTARTED = 0UL;

    // Clock init
    APP_ERROR_CHECK(nrf_drv_clock_init());
    nrf_drv_clock_hfclk_request(NULL);
    while (!nrf_drv_clock_hfclk_is_running()) {}
    nrf_rng_error_correction_enable();

    // CC310 can log during initialization, before RTC and timers start.
#if defined(PORT_DEBUG_OUTPUT) && defined(TX_PIN_NUMBER)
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

    APP_ERROR_CHECK(nrfx_uarte_init(&m_uart_id, &uart_cfg, NULL));
#endif

#ifdef ENABLE_CC310
    // Keep periodic interrupts out of the TRNG sampling loop.
    cc310_init();
#endif

    bsp_board_init(BSP_INIT_LEDS | BSP_INIT_BUTTONS);
    rtc0_init();

    // Timeout timer oneshot, configured in device_set_timeout()
    nrfx_timer_config_t timer_cfg = NRFX_TIMER_DEFAULT_CONFIG;
    timer_cfg.bit_width = NRF_TIMER_BIT_WIDTH_32;
    nrfx_err_t ret = nrfx_timer_init(&m_timer_timeout, &timer_cfg, timer_timeout_handler);
    APP_ERROR_CHECK(ret);

    const nrfx_power_config_t pwr_cfg = {0};
    APP_ERROR_CHECK(nrfx_power_init(&pwr_cfg));
}

//--------------------------------------------------------------------+
// Board porting API
//--------------------------------------------------------------------+

int board_uart_write(void const *buf, int len) {
#if defined(PORT_DEBUG_OUTPUT) && defined(TX_PIN_NUMBER)
    return (NRFX_SUCCESS == nrfx_uarte_tx(&m_uart_id, (uint8_t const *)buf, (size_t)len)) ? len : 0;
#else
    (void)buf;
    (void)len;
    return 0;
#endif
}

// printf to UART
int _write(int fd, char *str, int len) {
    (void)fd;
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
