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
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

alignas(4096) uint8_t _lfs_begin[256 * 1024];
static unsigned mutations;
static unsigned erases[64];
static unsigned partial_erase_slices;
static uintptr_t partial_addr;
static uint32_t partial_duration, partial_elapsed;
static bool power_cut_armed;
static unsigned power_cut_at_slice;
static jmp_buf power_cut_jmp;
static const char *read_fault;
int __real_get_file_size(const char *path);
int __wrap_get_file_size(const char *path) {
    if (read_fault && !strcmp(path, read_fault)) return LFS_ERR_IO;
    return __real_get_file_size(path);
}

void nrf_nvmc_write_words(uintptr_t address, const uint32_t *data, uint32_t words) {
    assert(address % 4 == 0 && address >= (uintptr_t)_lfs_begin);
    assert(address + words * 4 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    for (size_t i = 0; i < words * 4; ++i) ((uint8_t *)address)[i] &= ((const uint8_t *)data)[i];
    ++mutations;
}

int nrfx_nvmc_page_erase(uintptr_t address) {
    assert(address % 4096 == 0 && address >= (uintptr_t)_lfs_begin);
    assert(address + 4096 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    ++erases[(address - (uintptr_t)_lfs_begin) / 4096];
    memset((void *)address, 0xff, 4096);
    ++mutations;
    return NRFX_SUCCESS;
}

int nrfx_nvmc_page_partial_erase_init(uintptr_t address, uint32_t duration_ms) {
    assert(address % 4096 == 0 && address >= (uintptr_t)_lfs_begin);
    assert(address + 4096 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    assert(duration_ms == 4u);
    partial_addr = address;
    partial_duration = duration_ms;
    partial_elapsed = 0;
    partial_erase_slices = 0;
    return NRFX_SUCCESS;
}

bool nrfx_nvmc_page_partial_erase_continue(void) {
    assert(partial_addr >= (uintptr_t)_lfs_begin && partial_addr + 4096 <= (uintptr_t)_lfs_begin + sizeof(_lfs_begin));
    ++partial_erase_slices;
    partial_elapsed += partial_duration;
    ++mutations;
    if (power_cut_armed && partial_erase_slices == power_cut_at_slice) {
        // Simulate abrupt power loss mid-partial-erase: part of the target page
        // has drifted toward 0xFF/indeterminate bits, leaving a half-erased block.
        uint8_t *page = (uint8_t *)partial_addr;
        for (size_t i = 0; i < 4096; ++i) {
            if ((i % 22u) < partial_erase_slices) page[i] |= 0xAAu;
            if ((i % 7u) == 0u) page[i] = 0xffu;
        }
        power_cut_armed = false;
        longjmp(power_cut_jmp, 1);
    }
    if (partial_elapsed < 85u) return false;
    ++erases[(partial_addr - (uintptr_t)_lfs_begin) / 4096];
    memset((void *)partial_addr, 0xff, 4096);
    partial_addr = 0;
    return true;
}

static void install(void) {
    init_apdu_buffer();
    device_init();
    assert(storage_start_applets() == 0);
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

static uint8_t snapshot[sizeof(_lfs_begin)];

static void expect_applet_refusal(void) {
    mutations = 0;
    assert(littlefs_init() == 0);
    init_apdu_buffer();
    device_init();
    assert(storage_start_applets() < 0);
    // Failed block I/O may leave a dirty LittleFS program cache. As on the
    // board, do not use the failed instance again before remounting.
    assert(mutations == 0);
    read_fault = NULL;
    memcpy(_lfs_begin, snapshot, sizeof(snapshot));
    assert(littlefs_init() == 0);
    install();
}

static void test_damaged_applets(void) {
    memcpy(snapshot, _lfs_begin, sizeof(snapshot));
    const char *files[] = {"pgp-data", "piv-pin", "oath", "ctap_dc", "admin-pin", "pass"};
    for (size_t i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        read_fault = files[i];
        expect_applet_refusal();
        assert(remove_file(files[i]) == 0);
        expect_applet_refusal();
    }
    assert(remove_attr("ctap_cert", 4) == 0); // Missing credential secret
    expect_applet_refusal();
    assert(remove_attr("ctap_cert", 0) == 0); // Certificate without attestation key
    expect_applet_refusal();
}

// Exercise more than one metadata relocation interval on a RAM-only image.
extern int increase_counter(uint32_t *counter);
static void test_counter_wear(void) {
    uint32_t counter, start;
    uint8_t before[32], after[32];
    assert(read_attr("ctap_cert", 4, before, sizeof(before)) == sizeof(before));
    assert(read_attr("ctap_cert", 1, &start, sizeof(start)) == sizeof(start));
    memset(erases, 0, sizeof(erases));
    for (unsigned i = 1; i <= 100000; ++i) {
        assert(increase_counter(&counter) == 0 && counter == start + i);
        if (i % 10000 == 0) {
            assert(littlefs_init() == 0);
            install();
        }
    }
    assert(read_attr("ctap_cert", 1, &counter, sizeof(counter)) == sizeof(counter));
    assert(counter == start + 100000);
    assert(read_attr("ctap_cert", 4, after, sizeof(after)) == sizeof(after));
    assert(!memcmp(before, after, sizeof(after)));
    unsigned pages = 0, peak = 0, total = 0;
    for (unsigned i = 0; i < 64; ++i) {
        pages += erases[i] != 0;
        total += erases[i];
        if (erases[i] > peak) peak = erases[i];
    }
    fprintf(stderr, "100k counter updates: %u erases, %u pages, peak %u\n", total, pages, peak);
    assert(pages > 2);
}

// Simulate sudden power loss at early, middle and late 4 ms partial-erase
// slices during LittleFS metadata compaction, then verify clean remount and
// zero credential/config loss.
static void test_partial_erase_power_loss(void) {
    uint8_t key_before[32], key_after[32], serial_before[4], serial_after[4];
    uint32_t start_counter = 0, counter = 0;
    assert(read_attr("ctap_cert", 4, key_before, sizeof(key_before)) == sizeof(key_before));
    assert(read_attr("ctap_cert", 1, &start_counter, sizeof(start_counter)) == sizeof(start_counter));
    assert(admin_platform_serial_read(serial_before) == 0);

    const unsigned cut_slices[] = {1u, 10u, 21u};
    for (size_t c = 0; c < sizeof(cut_slices) / sizeof(cut_slices[0]); ++c) {
        uint32_t before = 0;
        assert(read_attr("ctap_cert", 1, &before, sizeof(before)) == sizeof(before));
        power_cut_at_slice = cut_slices[c];
        power_cut_armed = true;

        bool cut_triggered = false;
        if (setjmp(power_cut_jmp) == 0) {
            // Drive updates until LittleFS triggers a metadata page erase.
            for (unsigned i = 0; i < 4000; ++i) {
                assert(increase_counter(&counter) == 0);
            }
        } else {
            cut_triggered = true;
        }
        assert(cut_triggered);

        // Reboot: existing volume must remount read-only with zero startup mutations.
        mutations = 0;
        assert(littlefs_init() == 0);
        install();
        assert(mutations == 0);

        assert(get_file_size("ctap_cert") == 635);
        assert(read_attr("ctap_cert", 4, key_after, sizeof(key_after)) == sizeof(key_after));
        assert(memcmp(key_before, key_after, sizeof(key_after)) == 0);
        assert(admin_platform_serial_read(serial_after) == 0);
        assert(memcmp(serial_before, serial_after, sizeof(serial_after)) == 0);
        assert(read_attr("ctap_cert", 1, &counter, sizeof(counter)) == sizeof(counter));
        assert(counter >= before && counter >= start_counter);

        // Subsequent writes must recover cleanly after the aborted erase.
        uint32_t next = 0;
        assert(increase_counter(&next) == 0 && next == counter + 1);
    }
}

int main(int argc, char **argv) {
    // Optional compatibility check against a provisioned simulator image from
    // the preceding release. Never write to the source image.
    if (argc == 2) {
        FILE *in = fopen(argv[1], "rb");
        assert(in && fread(_lfs_begin, 1, sizeof(_lfs_begin), in) == sizeof(_lfs_begin));
        assert(fgetc(in) == EOF);
        fclose(in);
        memcpy(snapshot, _lfs_begin, sizeof(snapshot));
        assert(littlefs_init() == 0);
        install();
        assert(mutations == 0 && !memcmp(snapshot, _lfs_begin, sizeof(snapshot)));
        assert(get_file_size("ctap_cert") > 0);
        test_damaged_applets();
        test_counter_wear();
        return 0;
    }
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
    // An empty attestation pair is normal before first provisioning.
    assert(get_file_size("ctap_cert") == 0);
    assert(read_attr("ctap_cert", 4, key, sizeof(key)) == sizeof(key));
    assert(littlefs_init() == 0);
    install();
    assert(read_attr("ctap_cert", 4, restored, sizeof(restored)) == sizeof(restored));
    assert(!memcmp(key, restored, sizeof(key)));

    provision();
    assert(get_file_size("ctap_cert") == 635);
    assert(read_attr("ctap_cert", 4, key, sizeof(key)) == sizeof(key));
    assert(littlefs_init() == 0);
    install();
    assert(admin_platform_serial_read(restored) == 0 && !memcmp(restored, serial, sizeof(serial)));
    assert(admin_platform_serial_write_once(serial) < 0);
    assert(read_attr("ctap_cert", 4, restored, sizeof(restored)) == sizeof(restored));
    assert(!memcmp(key, restored, sizeof(key)));
    test_damaged_applets();
    test_partial_erase_power_loss();
    if (getenv("CANOKEY_TEST_WEAR")) test_counter_wear();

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
