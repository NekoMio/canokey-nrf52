// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <device.h>

#if defined(BYPASS_USER_PRESENCE) || defined(TEST) || defined(FUZZ) || ENABLE_PASS || ENABLE_IFACE_KBDHID || ENABLE_APPLET_NDEF
#error "Unexpected presence policy: review physical reset checks"
#endif

// Discard old events and require a fresh press after the reset request.
void board_begin_reset_touch(void);

static inline bool board_confirm_applet_reset(void) {
    board_begin_reset_touch();
    return wait_for_user_presence(WAIT_ENTRY_CCID) == USER_PRESENCE_OK;
}
