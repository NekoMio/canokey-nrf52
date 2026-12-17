// SPDX-License-Identifier: Apache-2.0
// Standalone self-test: never mount LittleFS or start USB.
#include <board.h>
#include <cc310.h>
#include <device.h>
#include <nrf_delay.h>

int main(void) {
    board_init();
    bool passed = cc310_rsa4096_kat();
    // Only report a result after completion. Stop the normal LED timer IRQ.
    __disable_irq();
    for (;;) {
        for (unsigned i = 0; i < (passed ? 1u : 3u); ++i) {
            led_on();
            nrf_delay_ms(150);
            led_off();
            nrf_delay_ms(150);
        }
        nrf_delay_ms(1200);
    }
}
