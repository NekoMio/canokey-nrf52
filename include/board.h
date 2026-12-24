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

/** \ingroup group_demo
 * \defgroup group_board Boards Abstraction Layer
 *  @{ */

#ifndef _BSP_BOARD_H_
#define _BSP_BOARD_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include "nrfx_timer.h"

#define CFG_BOARD_UART_BAUDRATE 115200

// Initialize clocks, I-Cache, MPU stack guard, LEDs, button, optional UART, RTC/timers, RNG and power.
void board_init(void);
void board_usb_poll(void);
_Noreturn void board_fatal_blink(unsigned flashes);

// Write data to UART (no-op unless PORT_DEBUG_OUTPUT is enabled).
int board_uart_write(void const *buf, int len);

// Monotonic 8192 Hz RTC0 ticks (continues running across WFE sleep).
uint64_t board_rtc_ticks(void);
void board_rtc_arm_wakeup(uint32_t delay_ms);
void board_rtc_disarm_wakeup(void);

// Oneshot timeout timer
extern nrfx_timer_t m_timer_timeout;

// Periodic 10 ms touch/LED callback (invoked from RTC0 IRQ) and oneshot timeout handler
void board_touch_tick(void);
void timer_timeout_handler(nrf_timer_event_t event_type, void * p_context);

#ifdef __cplusplus
}
#endif

#endif /* _BSP_BOARD_H_ */

/** @} */
