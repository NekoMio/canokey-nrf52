// SPDX-License-Identifier: Apache-2.0
#include <board.h>
#include <device.h>
#include <string.h>
#include <admin.h>
#include <git-rev.h>

#include <nrf_gpio.h>
#include <nrf_nvmc.h>
#include <nrfx.h>
#include <nrfx_timer.h>

#include <boards.h>


#define VENDOR_NFC_SET 0x01
#define VENDOR_NFC_GET 0x02
#define VENDOR_STACK_TEST 0x03
#define VENDOR_RDP 0x55
#define VENDOR_DFU 0x22

void EnableRDP(void);
void EnterDFUBootloader(void);

// override functions defined in admin.c

int admin_vendor_hw_variant(const CAPDU *capdu, RAPDU *rapdu) {
  UNUSED(capdu);

  const char *s;
  static const char *const hw_variant_str[] = {
      [0] = "CanoKey ES (NRF52)",
  };

  s = hw_variant_str[0];

  size_t len = strlen(s);
  memcpy(RDATA, s, len);
  LL = len;
  if (LL > LE) LL = LE;

  return 0;
}

int admin_vendor_hw_sn(const CAPDU *capdu, RAPDU *rapdu) {
  UNUSED(capdu);

  const size_t snlen = 8;
  const uint32_t id[] = {NRF_FICR->DEVICEID[0], NRF_FICR->DEVICEID[1]};
  memcpy(RDATA, id, snlen);
  LL = snlen;
  if (LL > LE) LL = LE;

  return 0;
}

int admin_vendor_version(const CAPDU *capdu, RAPDU *rapdu) {
  UNUSED(capdu);

  // Clients select Core protocol capabilities from this version string.
  // This port tracks canokey-core dev after 3.0.3, which exposes the 3.1.0
  // Admin/config contract. Keep the port Git revision as the build suffix.
  static const char base[] = "3.1.0+";
  size_t base_len = sizeof(base) - 1;
  size_t rev_len = strlen(GIT_REV);
  memcpy(RDATA, base, base_len);
  memcpy(RDATA + base_len, GIT_REV, rev_len);
  LL = base_len + rev_len;
  if (LL > LE) LL = LE;

  return 0;
}

int admin_vendor_nfc_enable(const CAPDU *capdu, RAPDU *rapdu, bool pin_validated) {
  UNUSED(rapdu);

  if (P1 == 0x00) {
    // Read NFC switch state. This port has no NFC hardware.
    if (P2 != 0x00 || LC != 0) EXCEPT(SW_WRONG_P1P2);
    if (LE < 1) EXCEPT(SW_WRONG_LENGTH);
    RDATA[0] = 0;
    LL = 1;
    return 0;
  }
  if (P1 == 0x01) {
    if (!pin_validated) EXCEPT(SW_SECURITY_STATUS_NOT_SATISFIED);
    if (LC != 0 || P2 > 1) EXCEPT(SW_WRONG_P1P2);
    if (P2 != 0) EXCEPT(SW_CONDITIONS_NOT_SATISFIED);
    return 0;
  }
  EXCEPT(SW_WRONG_P1P2);
}

int admin_vendor_specific(const CAPDU *capdu, RAPDU *rapdu) {

  switch (P1) {
  case VENDOR_RDP:
    DBG_MSG("Enable RDP level %d\n", (int)P2);
    if (P2 == 1)
      EnableRDP();
    // else if (P2 == 2)
    //   EnableRDP(OB_RDP_LEVEL_2);
    else
      EXCEPT(SW_WRONG_P1P2);
    break;

#ifdef BSP_SELF_PINRESET_PIN
  case VENDOR_DFU:
    if (P2 != VENDOR_DFU) EXCEPT(SW_WRONG_P1P2);
    DBG_MSG("Entering DFU\n");
    EnterDFUBootloader();
    ERR_MSG("Failed to enter DFU\n");
    for (;;)
      ;
#endif

  default:
    EXCEPT(SW_WRONG_P1P2);
  }

  return 0;
}


void EnableRDP() {
  // Note: UICR->APPROTECT takes effect after a system reset; on nRF52840 Rev 3
  // silicon, permanent SWD lock also requires building with ENABLE_APPROTECT.
  if (NRF_UICR->APPROTECT != 0x0)
  {
    nrf_nvmc_write_word((uint32_t)&NRF_UICR->APPROTECT, 0x0);
  }
}

#ifdef BSP_SELF_PINRESET_PIN
void EnterDFUBootloader(void) {
  nrf_gpio_cfg_output(BSP_SELF_PINRESET_PIN);
  nrf_gpio_pin_clear(BSP_SELF_PINRESET_PIN);
}
#endif

