// SPDX-License-Identifier: Apache-2.0
#include <admin.h>
#include <applets.h>
#include <assert.h>
#include <device-config.h>
#include <device.h>
#include <lfs_init.h>
#include <nrf_nvmc.h>
#include <nrfx_nvmc.h>
#include <platform-config.h>
#include <stdio.h>

alignas(4096) uint8_t _lfs_begin[256 * 1024];
static unsigned mutations;

void nrf_nvmc_write_words(uintptr_t address, const uint32_t *data, uint32_t words) {
    assert(address % 4 == 0 && address >= (uintptr_t)_lfs_begin);
    assert(address + words * 4 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    for (size_t i = 0; i < words * 4; ++i) ((uint8_t *)address)[i] &= ((const uint8_t *)data)[i];
    ++mutations;
}

int nrfx_nvmc_page_erase(uintptr_t address) {
    assert(address % 4096 == 0 && address >= (uintptr_t)_lfs_begin);
    assert(address + 4096 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    memset((void *)address, 0xff, 4096);
    ++mutations;
    return NRFX_SUCCESS;
}

static void install(void) {
    init_apdu_buffer();
    device_init();
    assert(applets_install() == 0);
    assert(device_config_mark_initialized() == 0);
}

static void expect_refusal(void) {
    mutations = 0;
    assert(littlefs_init() < 0);
    assert(mutations == 0);
}

// Transport for the real provisioning utility. Each frame is prefixed by a
// little-endian 16-bit length, with SW1/SW2 at the end of each reply.
static void provision(void) {
    uint8_t cmd[261], header[2];
    while (fread(header, 1, 2, stdin) == 2) {
        size_t len = header[0] + (header[1] << 8);
        assert(len <= sizeof(cmd) && fread(cmd, 1, len, stdin) == len);
        CAPDU in = {.data = shared_io_buffer};
        RAPDU out = {.data = shared_io_buffer};
        assert(build_capdu(&in, cmd, len) == 0 && !in.extended);
        process_apdu_from(&in, &out, APDU_TRANSPORT_CCID);
        putchar((out.len + 2) & 255);
        putchar((out.len + 2) >> 8);
        fwrite(out.data, 1, out.len, stdout);
        putchar(out.sw >> 8);
        putchar(out.sw & 255);
        fflush(stdout);
    }
}

static int simulated_usage = -2;
int __real_get_fs_usage(void);
int __wrap_get_fs_usage(void) {
    return simulated_usage == -2 ? __real_get_fs_usage() : simulated_usage;
}

static void test_flash_usage(void) {
    uint8_t reply[2];
    CAPDU in = {.ins = ADMIN_INS_FLASH_USAGE, .le = sizeof(reply)};
    RAPDU out = {.data = reply};
    assert(get_fs_size() == 256);
    for (simulated_usage = 0; simulated_usage <= 256; ++simulated_usage) {
        admin_process_apdu(&in, &out);
        assert(out.sw == SW_NO_ERROR && out.len == 2);
        assert(reply[0] == (simulated_usage > 255 ? 255 : simulated_usage) && reply[1] == 255);
    }
    simulated_usage = -1;
    admin_process_apdu(&in, &out);
    assert(out.sw == SW_UNABLE_TO_PROCESS && out.len == 0);
    simulated_usage = -2;
}

int main(void) {
    memset(_lfs_begin, 0xff, sizeof(_lfs_begin));
    _lfs_begin[sizeof(_lfs_begin) - 1] = 0;
    expect_refusal(); // Unknown data, even outside the superblocks.
    memset(_lfs_begin, 0xff, sizeof(_lfs_begin));
    assert(littlefs_init() == 0);
    assert(!device_config_is_initialized());
    assert(write_file("legacy", "data", 0, 4, 1) == 0);
    expect_refusal(); // Mountable LittleFS without the current platform page.

    memset(_lfs_begin, 0xff, sizeof(_lfs_begin));
    assert(littlefs_init() == 0);
    install();
    test_flash_usage();
    const uint8_t serial[4] = {1, 2, 3, 4};
    uint8_t key[32], restored[32];
    // Core e8a919b3 requires both attestation objects. Before provisioning,
    // ctap_install(0) regenerates KH_KEY_ATTR (0x04) on every boot.
    assert(get_file_size("ctap_cert") == 0);
    assert(read_attr("ctap_cert", 4, key, sizeof(key)) == sizeof(key));
    assert(littlefs_init() == 0);
    install();
    assert(read_attr("ctap_cert", 4, restored, sizeof(restored)) == sizeof(restored));
    assert(memcmp(key, restored, sizeof(key)) != 0);

    provision();
    assert(get_file_size("ctap_cert") == 635);
    assert(read_attr("ctap_cert", 4, key, sizeof(key)) == sizeof(key));
    assert(littlefs_init() == 0);
    install();
    assert(admin_platform_serial_read(restored) == 0 && !memcmp(restored, serial, sizeof(serial)));
    assert(admin_platform_serial_write_once(serial) < 0);
    assert(read_attr("ctap_cert", 4, restored, sizeof(restored)) == sizeof(restored));
    assert(!memcmp(key, restored, sizeof(key)));

#ifdef CANOKEY_DAILY_TOUCHLESS
    void test_presence(void);
    test_presence();
#endif
    uint8_t page[PLATFORM_CONFIG_PAGE_SIZE];
    assert(platform_config_page_read(0, page, sizeof(page)) == 0);
    page[sizeof(page) - 1] ^= 1;
    assert(write_file("platform.cfg", page, 0, sizeof(page), 1) == 0);
    expect_refusal(); // Bad CRC.
    return 0;
}
