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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <board.h>
#include <apdu.h>
#include <applets.h>
#include <device-config.h>
#include <device.h>
#include <lfs_init.h>
#include <usb_device.h>

#ifdef PORT_DEBUG_OUTPUT
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"

/**
 *@brief Function for initializing logging.
 */
static void log_init(void) {
    ret_code_t err_code = NRF_LOG_INIT(NULL);
    APP_ERROR_CHECK(err_code);

    NRF_LOG_DEFAULT_BACKENDS_INIT();
}
#endif

/*------------- MAIN -------------*/
int main(void) {
    board_init();
#ifdef PORT_DEBUG_OUTPUT
    log_init();
#endif

    if (littlefs_init() < 0) {
        ERR_MSG("Unrecognized or damaged storage; refusing to initialize\n");
        board_fatal_blink(2);
    }
    init_apdu_buffer();
    device_init();
    if (storage_start_applets() != 0) {
        ERR_MSG("Applet installation failed\n");
        board_fatal_blink(3);
    }
    usb_device_init();

    while (1) {
#ifdef PORT_DEBUG_OUTPUT
        NRF_LOG_FLUSH();
#endif
        device_loop();
        board_usb_poll();
        __WFE();
    }

    return 0;
}
