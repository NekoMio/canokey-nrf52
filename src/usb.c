// SPDX-License-Identifier: Apache-2.0
#include <board.h>
#include <app_error.h>
#include <app_util_platform.h>
#include <nrfx_power.h>
#include <nrfx_usbd.h>
#include <apdu.h>
#include <device.h>
#include <usb_device.h>
#include <usbd_core.h>
#if ENABLE_IFACE_CTAPHID
#include <usbd_ctaphid.h>
#endif

_Static_assert(sizeof(nrfx_usbd_setup_t) == 8, "USB setup packet layout");
_Static_assert(USB_MAX_EP0_SIZE == NRFX_USBD_EPSIZE, "EP0 descriptor and driver must agree");

// Core advances control transfers one packet at a time. nrfx does its own
// packetization for bulk IN. Keep short-lived HID reports in EasyDMA RAM.
static uint8_t tx[USBD_EP_SIZE][NRFX_USBD_EPSIZE];
static const uint8_t *ep0_next;
static uint8_t *ep0_out;
static uint16_t ep0_expected;
static bool address_status;
static nrfx_usbd_transfer_t rx[USBD_EP_SIZE];
static volatile uint8_t pending_rx;

// Class Init runs in main, but the lifecycle gate opens only after it
// returns. A completion IRQ before then would consume the first OUT without
// the class seeing it. Leave data in the controller until Core is ready.
void board_usb_poll(void) {
    if (!pending_rx || !device_usb_ready()) return;
    CRITICAL_REGION_ENTER();
    if (device_usb_ready() && usb_device.dev_state == USBD_STATE_CONFIGURED) {
        for (unsigned i = 1; i < USBD_EP_SIZE; ++i) {
            if ((pending_rx & (1u << i)) && nrfx_usbd_ep_transfer(NRFX_USBD_EPOUT(i), &rx[i]) == NRFX_SUCCESS)
                pending_rx &= ~(1u << i);
        }
    }
    CRITICAL_REGION_EXIT();
}

static void close_data_endpoints(void) {
    pending_rx = 0;
    for (unsigned i = 1; i < USBD_EP_SIZE; ++i) {
        nrfx_usbd_ep_disable(NRFX_USBD_EPIN(i));
        nrfx_usbd_ep_disable(NRFX_USBD_EPOUT(i));
    }
}

static void handle_setup(void) {
    nrfx_usbd_setup_t setup;
    nrfx_usbd_setup_get(&setup);
    // nrfx aborts the previous EP0 transfer before delivering SETUP.
    release_apdu_buffer(BUFFER_OWNER_USBD);
    address_status = false;
    USBD_LL_SetupStage(&usb_device, (uint8_t *)&setup);
    if (setup.bmRequestType == 0 && setup.bRequest == USB_REQ_SET_CONFIGURATION &&
        usb_device.dev_state != USBD_STATE_CONFIGURED) close_data_endpoints();
}

static void handle_transfer(nrfx_usbd_ep_t ep, nrfx_usbd_ep_status_t status) {
    uint8_t num = NRF_USBD_EP_NR_GET(ep);
    if (num >= USBD_EP_SIZE) return;
    if (status == NRFX_USBD_EP_OVERLOAD) {
        nrfx_usbd_transfer_out_drop(ep);
        if (num == 0) nrfx_usbd_setup_stall();
        else pending_rx |= 1u << num;
        return;
    }
    // In particular, leave WAITING data in hardware until Core rearms OUT.
    if (status != NRFX_USBD_EP_OK) return;
    if (NRF_USBD_EPIN_CHECK(ep)) {
        USBD_LL_DataInStage(&usb_device, num, num ? NULL : (uint8_t *)ep0_next);
        return;
    }
    size_t received = USBD_LL_GetRxDataSize(&usb_device, num);
    if (num == 0 && received != ep0_expected) {
        nrfx_usbd_setup_stall();
        return;
    }
    // CTAPHID consumes fixed-length reports, unlike CCID (short packets).
#if ENABLE_IFACE_CTAPHID
    if (num == EP_OUT(ctap_hid) && received != EP_SIZE(ctap_hid)) {
        USBD_CTAPHID_PrepareReceive();
        return;
    }
#endif
    USBD_LL_DataOutStage(&usb_device, num, num ? NULL : ep0_out + received);
}

static void usb_event(const nrfx_usbd_evt_t *event) {
    switch (event->type) {
    case NRFX_USBD_EVT_RESET:
        close_data_endpoints();
        nrfx_usbd_ep_abort(NRFX_USBD_EPIN0);
        nrfx_usbd_ep_abort(NRFX_USBD_EPOUT0);
        nrfx_usbd_ep_default_config();
        USBD_LL_SetSpeed(&usb_device, USBD_SPEED_FULL);
        USBD_LL_Reset(&usb_device);
        break;
    case NRFX_USBD_EVT_SETUP:
        handle_setup();
        break;
    case NRFX_USBD_EVT_EPTRANSFER:
        handle_transfer(event->data.eptransfer.ep, event->data.eptransfer.status);
        break;
    case NRFX_USBD_EVT_SUSPEND:
    case NRFX_USBD_EVT_RESUME:
        // Keep configuration and queued transfers across bus idle. Entering
        // nrfx low-power mode aborts all endpoints; changing only dev_state
        // would make Core discard responses to commands already in flight.
        break;
    default:
        break;
    }
}

static void power_event(nrfx_power_usb_evt_t event) {
    if (event == NRFX_POWER_USB_EVT_REMOVED) {
        pending_rx = 0;
        if (nrfx_usbd_is_enabled()) nrfx_usbd_disable();
        USBD_LL_DevDisconnected(&usb_device);
        release_apdu_buffer(BUFFER_OWNER_USBD);
        return;
    }
    if (!nrfx_usbd_is_enabled()) nrfx_usbd_enable();
    if (event == NRFX_POWER_USB_EVT_READY && !nrfx_usbd_is_started()) {
        nrfx_usbd_start(false);
        USBD_LL_DevConnected(&usb_device);
    }
}

USBD_StatusTypeDef USBD_LL_Init(USBD_HandleTypeDef *pdev) {
    APP_ERROR_CHECK(nrfx_usbd_init(usb_event));
    const nrfx_power_usbevt_config_t events = {.handler = power_event};
    nrfx_power_usbevt_init(&events);
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_Start(USBD_HandleTypeDef *pdev) {
    // USB is normally already powered when the bootloader jumps here.
    CRITICAL_REGION_ENTER();
    nrfx_power_usbevt_enable();
    uint32_t power = NRF_POWER->USBREGSTATUS;
    if (power & POWER_USBREGSTATUS_VBUSDETECT_Msk) {
        power_event(NRFX_POWER_USB_EVT_DETECTED);
        if (power & POWER_USBREGSTATUS_OUTPUTRDY_Msk) power_event(NRFX_POWER_USB_EVT_READY);
    }
    CRITICAL_REGION_EXIT();
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_Stop(USBD_HandleTypeDef *pdev) {
    nrfx_power_usbevt_disable();
    if (nrfx_usbd_is_enabled()) nrfx_usbd_disable();
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_DeInit(USBD_HandleTypeDef *pdev) {
    nrfx_power_usbevt_uninit();
    nrfx_usbd_uninit();
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_OpenEP(USBD_HandleTypeDef *pdev, uint8_t addr, uint8_t type, uint16_t mps) {
    USBD_StatusTypeDef result = USBD_FAIL;
    CRITICAL_REGION_ENTER();
    if (!(addr & 0x7f) || pdev->dev_state == USBD_STATE_CONFIGURED) {
        nrfx_usbd_ep_max_packet_size_set(addr, mps);
        nrfx_usbd_ep_enable(addr);
        if (addr & 0x7f) USBD_LL_ClearStallEP(pdev, addr);
        result = USBD_OK;
    }
    CRITICAL_REGION_EXIT();
    return result;
}

USBD_StatusTypeDef USBD_LL_CloseEP(USBD_HandleTypeDef *pdev, uint8_t addr) {
    nrfx_usbd_ep_disable(addr);
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_FlushEP(USBD_HandleTypeDef *pdev, uint8_t addr) {
    nrfx_usbd_ep_abort(addr);
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_StallEP(USBD_HandleTypeDef *pdev, uint8_t addr) {
    if (addr & 0x7f) nrfx_usbd_ep_stall(addr);
    else nrfx_usbd_setup_stall();
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_ClearStallEP(USBD_HandleTypeDef *pdev, uint8_t addr) {
    nrfx_usbd_ep_stall_clear(addr);
    nrfx_usbd_ep_dtoggle_clear(addr);
    return USBD_OK;
}

uint8_t USBD_LL_IsStallEP(USBD_HandleTypeDef *pdev, uint8_t addr) {
    return (addr & 0x7f) && nrfx_usbd_ep_stall_check(addr);
}

USBD_StatusTypeDef USBD_LL_SetUSBAddress(USBD_HandleTypeDef *pdev, uint8_t addr) {
    // The controller performs SET_ADDRESS including its status stage.
    address_status = true;
    return USBD_OK;
}

USBD_StatusTypeDef USBD_LL_Transmit(USBD_HandleTypeDef *pdev, uint8_t addr, const uint8_t *buf, uint16_t len) {
    uint8_t num = addr & 0x7f;
    if (num >= USBD_EP_SIZE) return USBD_FAIL;
    if (num == 0 && pdev->ep0_state == USBD_EP0_STATUS_IN) {
        if (!address_status) nrfx_usbd_setup_clear();
        return USBD_OK;
    }
    nrfx_usbd_ep_t ep = NRFX_USBD_EPIN(num);
    nrfx_err_t result = NRFX_ERROR_BUSY;
    CRITICAL_REGION_ENTER();
    if ((num && (!device_usb_ready() || pdev->dev_state != USBD_STATE_CONFIGURED)) || nrfx_usbd_ep_is_busy(ep))
        goto done;
    if (num == 0) {
        len = MIN(len, USB_MAX_EP0_SIZE);
        ep0_next = len ? buf + len : NULL;
    }
    if (len <= sizeof(tx[num])) {
        if (len) memcpy(tx[num], buf, len);
        buf = tx[num];
    }
    NRFX_USBD_TRANSFER_IN(transfer, buf, len, 0);
    result = nrfx_usbd_ep_transfer(ep, &transfer);
done:
    CRITICAL_REGION_EXIT();
    return result == NRFX_SUCCESS ? USBD_OK : USBD_BUSY;
}

USBD_StatusTypeDef USBD_LL_PrepareReceive(USBD_HandleTypeDef *pdev, uint8_t addr, uint8_t *buf, uint16_t len) {
    if (addr == 0) {
        // A zero-size receive during DATA_IN is Core's premature status
        // listener. nRF handles that in hardware, not as a second transfer.
        if (pdev->ep0_state == USBD_EP0_STATUS_OUT) nrfx_usbd_setup_clear();
        if (pdev->ep0_state != USBD_EP0_DATA_OUT) return USBD_OK;
        ep0_out = buf;
        ep0_expected = len = MIN(len, USB_MAX_EP0_SIZE);
    }
    if (addr >= USBD_EP_SIZE) return USBD_FAIL;
    USBD_StatusTypeDef result = USBD_OK;
    CRITICAL_REGION_ENTER();
    rx[addr] = (nrfx_usbd_transfer_t){.p_data.rx = buf, .size = len};
    if (addr && pdev->dev_state != USBD_STATE_CONFIGURED) result = USBD_FAIL;
    else if (addr && !device_usb_ready()) pending_rx |= 1u << addr;
    else if (nrfx_usbd_ep_transfer(addr, &rx[addr]) != NRFX_SUCCESS) result = USBD_BUSY;
    else if (addr == 0) nrfx_usbd_setup_data_clear();
    CRITICAL_REGION_EXIT();
    return result;
}

uint32_t USBD_LL_GetRxDataSize(USBD_HandleTypeDef *pdev, uint8_t addr) {
    size_t size;
    nrfx_usbd_ep_status_get(addr, &size);
    return size;
}

void USBD_LL_Delay(uint32_t ms) { device_delay(ms); }
void USBD_LL_Init_Done(void) {}
