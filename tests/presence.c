// SPDX-License-Identifier: Apache-2.0
#include <admin.h>
#include <assert.h>
#include <ctap.h>
#include <reset-touch.h>
#include <usb_device.h>
#include <usbd_canokey.h>

// Simulated time advances quickly enough to exercise real Core wait timeouts.
static uint32_t tick;
static unsigned prompts;
static uint8_t press_after_prompt;

uint32_t device_get_tick(void) {
    tick += 10;
    if (press_after_prompt && device_is_blinking()) {
        set_touch_result(press_after_prompt);
        press_after_prompt = TOUCH_NO;
    }
    return tick;
}

void board_begin_reset_touch(void) {
    ++prompts;
    set_touch_result(TOUCH_NO);
}

static uint8_t ctap(uint8_t *request, size_t length, ctap_src_t src) {
    uint8_t response[256];
    size_t len = sizeof(response);
    assert(ctap_process_cbor_with_src(request, length, response, &len, src) == 0);
    assert(len > 0);
    apdu_response_source_clear();
    return response[0];
}

static uint16_t admin(uint8_t ins, const char *payload) {
    CAPDU in = {.ins = ins, .lc = strlen(payload), .data = (uint8_t *)payload};
    RAPDU out = {.data = shared_io_buffer};
    assert(admin_process_apdu(&in, &out) == 0);
    return out.sw;
}

void test_presence(void) {
    USBD_CANOKEY.Init(&usb_device, 0);
    device_usb_service();
    assert(device_usb_ready());
    set_touch_result(TOUCH_NO);
    uint8_t select = 0x0b, reset = 0x07;
    assert(ctap(&select, 1, CTAP_SRC_HID) == 0);

    // ES256 resident credential, RP example.org, user ID 01, zero client hash.
    uint8_t make[] = "\x01\xa5\x01\x58\x20"
                     "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                     "\x02\xa1\x62id\x6b" "example.org" "\x03\xa1\x62id\x41\x01"
                     "\x04\x81\xa2\x63" "alg\x26\x64type\x6apublic-key\x07\xa1\x62rk\xf5";
    uint8_t sign[18 + 32] = "\x02\xa2\x01\x6b" "example.org" "\x02\x58\x20";
    assert(ctap(make, sizeof(make) - 1, CTAP_SRC_HID) == 0);
    assert(ctap(sign, sizeof(sign), CTAP_SRC_HID) == 0);
    uint8_t toggle_uv[] = {0x0d, 0xa1, 0x01, 0x02};
    assert(ctap(toggle_uv, sizeof(toggle_uv), CTAP_SRC_HID) == 0);
    assert(ctap(sign, sizeof(sign), CTAP_SRC_HID) == 0x36); // PIN/UV still required
    assert(ctap(toggle_uv, sizeof(toggle_uv), CTAP_SRC_HID) == 0);
    assert(prompts == 0 && get_touch_result() == TOUCH_NO);

    tick = 0;
    set_touch_result(TOUCH_SHORT); // Not a response to the upcoming request.
    assert(ctap(&reset, 1, CTAP_SRC_CCID) == 0x2f); // USER_ACTION_TIMEOUT
    assert(prompts == 1 && tick >= 30000);
    assert(ctap(&reset, 1, CTAP_SRC_HID) == 0x30); // outside startup window
    assert(ctap(sign, sizeof(sign), CTAP_SRC_HID) == 0);
    assert(admin(ADMIN_INS_RESET_CTAP, "") == SW_SECURITY_STATUS_NOT_SATISFIED);
    assert(prompts == 1); // no prompt until PIN verified
    assert(admin(ADMIN_INS_VERIFY, "123456") == SW_NO_ERROR);
    const uint8_t commands[] = {ADMIN_INS_RESET_CTAP, ADMIN_INS_RESET_OPENPGP, ADMIN_INS_RESET_PIV, ADMIN_INS_RESET_OATH};
    for (size_t i = 0; i < sizeof(commands); ++i) {
        set_touch_result(TOUCH_LONG);
        assert(admin(commands[i], "") == SW_SECURITY_STATUS_NOT_SATISFIED);
        assert(prompts == 2 + i);
    }
    assert(ctap(sign, sizeof(sign), CTAP_SRC_HID) == 0);
    tick = 0;
    press_after_prompt = TOUCH_SHORT;
    assert(ctap(&reset, 1, CTAP_SRC_HID) == 0);
    assert(!press_after_prompt && prompts == 6);
    assert(ctap(sign, sizeof(sign), CTAP_SRC_HID) == 0x2e); // NO_CREDENTIALS

    uint8_t long_reset[] = {0x0d, 0xa1, 0x01, 0x04};
    assert(ctap(long_reset, sizeof(long_reset), CTAP_SRC_HID) == 0);
    tick = 0;
    press_after_prompt = TOUCH_SHORT;
    assert(ctap(&reset, 1, CTAP_SRC_HID) == 0x2f && !press_after_prompt);
    tick = 0;
    press_after_prompt = TOUCH_LONG;
    assert(ctap(&reset, 1, CTAP_SRC_HID) == 0 && !press_after_prompt);

    // Exercise the actual factory reset gate after blocking the simulated Admin PIN.
    for (int i = 0; i < 3; ++i) assert(admin(ADMIN_INS_VERIFY, "000000") != SW_NO_ERROR);
    set_touch_result(TOUCH_SHORT);
    assert(admin(ADMIN_INS_FACTORY_RESET, "RESET") == SW_SECURITY_STATUS_NOT_SATISFIED);
    assert(prompts == 9);
}
