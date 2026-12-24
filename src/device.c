// SPDX-License-Identifier: Apache-2.0
#include <board.h>
#include <boards.h>
#ifdef ENABLE_CC310
#include <cc310.h>
#endif
#include <device.h>
#include <mbedtls/platform.h>
#include <nrf_entropy.h>
#include <psa/crypto.h>
#include <rand.h>
#ifdef CANOKEY_DAILY_TOUCHLESS
#include <reset-touch.h>
#endif

const uint32_t TOUCH_GAP_TIME = 800; /* Gap period (in ms) between two consecutive touch events */
const uint32_t MIN_LONG_TOUCH_TIME = 500;
const uint32_t MIN_TOUCH_TIME = 20;


uint32_t device_get_tick(void) {
    return (uint32_t)((board_rtc_ticks() * 125ULL) >> 10);
}

void device_delay(int ms) {
    if (ms <= 0) return;
    uint32_t start_ms = device_get_tick();
    bool in_thread = (__get_IPSR() == 0);
    while (device_get_tick() - start_ms < (uint32_t)ms) {
        if (in_thread) {
            uint32_t elapsed = device_get_tick() - start_ms;
            if (elapsed >= (uint32_t)ms) break;
            board_rtc_arm_wakeup((uint32_t)ms - elapsed);
            __WFE();
        } else {
            __NOP();
        }
    }
    if (in_thread) board_rtc_disarm_wakeup();
}

void led_on() {
    bsp_board_led_on(BSP_BOARD_LED_0);
}

void led_off() {
    bsp_board_led_off(BSP_BOARD_LED_0);
}

inline static bool btn_down() {
    return bsp_board_button_state_get(BSP_BOARD_BUTTON_0);
}

#ifdef CANOKEY_DAILY_TOUCHLESS
static volatile bool require_release;

void board_begin_reset_touch(void) {
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    require_release = true;
    set_touch_result(TOUCH_NO);
    __set_PRIMASK(mask);
}
#endif

static void (*volatile tim_callback)(void);

// every ~10ms (from RTC0 CC[0] IRQ)
void board_touch_tick(void) {
  enum {
    TOUCH_STATE_IDLE,
    TOUCH_STATE_DOWN,
    TOUCH_STATE_ASSERT,
    TOUCH_STATE_DEASSERT,
  };
  static uint32_t event_tick, fsm = TOUCH_STATE_IDLE;
  uint32_t tick = device_get_tick();
#ifdef CANOKEY_DAILY_TOUCHLESS
  if (require_release) {
    fsm = TOUCH_STATE_DEASSERT;
    require_release = false;
  }
#endif
  switch (fsm)
  {
  case TOUCH_STATE_IDLE:
    if(btn_down()) {
      fsm = TOUCH_STATE_DOWN;
      event_tick = tick;
    }
    break;
  case TOUCH_STATE_DOWN:
    if(!btn_down() || tick - event_tick > MIN_LONG_TOUCH_TIME) {
      if (tick - event_tick > MIN_TOUCH_TIME) {
        set_touch_result(tick - event_tick > MIN_LONG_TOUCH_TIME ? TOUCH_LONG : TOUCH_SHORT);
        fsm = TOUCH_STATE_ASSERT;
        event_tick = tick;
      } else
        fsm = TOUCH_STATE_IDLE;
    }
    break;
  case TOUCH_STATE_ASSERT:
    if (tick - event_tick > TOUCH_GAP_TIME) {
      set_touch_result(TOUCH_NO);
      fsm = TOUCH_STATE_DEASSERT;
      DBG_MSG("touch deasserted\r\n");
    }
    break;
  case TOUCH_STATE_DEASSERT:
    if(!btn_down()) {
      fsm = TOUCH_STATE_IDLE;
    }
    break;
  default:
    break;
  }
  device_update_led();
}

void device_set_timeout(void (*callback)(void), uint16_t timeout) {
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    nrfx_timer_disable(&m_timer_timeout);
    nrf_timer_event_clear(m_timer_timeout.p_reg, NRF_TIMER_EVENT_COMPARE0);
    tim_callback = timeout ? callback : NULL;
    if (tim_callback) {
        nrfx_timer_extended_compare(&m_timer_timeout, NRF_TIMER_CC_CHANNEL0,
                                    nrfx_timer_ms_to_ticks(&m_timer_timeout, timeout),
                                    NRF_TIMER_SHORT_COMPARE0_STOP_MASK, true);
        nrfx_timer_enable(&m_timer_timeout);
    }
    __set_PRIMASK(mask);
}

void timer_timeout_handler(nrf_timer_event_t event_type, void *p_context) {
    void (*callback)(void) = tim_callback;
    tim_callback = NULL;
    if (callback) callback();
}

// Only main-loop crypto consumes the RNG. Prefer CC310's NIST CTR-DRBG
// (seeded from CC310's TRNG) when enabled; keep NRF_RNG with hardware bias
// correction as fallback when CC310 is disabled, uninitialized, or in IRQ.
void random_buffer(uint8_t *buf, size_t len) {
    if (len == 0) return;
#ifdef ENABLE_CC310
    if (__get_IPSR() == 0 && cc310_random_bytes(buf, len)) return;
#endif
    // The void Core API cannot report failure. Never return partial randomness.
    if (!nrf_entropy_read(buf, len)) NVIC_SystemReset();
}

uint32_t random32(void) {
    uint32_t word;
    random_buffer((uint8_t *)&word, sizeof(word));
    return word;
}

int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size) {
    *estimate_bits = 0;
    if (flags) return PSA_ERROR_NOT_SUPPORTED;
    // A DRBG is suitable for random_buffer, but not a fresh entropy source.
    if (!nrf_entropy_read(output, output_size)) return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *estimate_bits = output_size * 8;
    return 0;
}
