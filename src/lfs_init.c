// SPDX-License-Identifier: Apache-2.0
#include <nrf_nvmc.h>
#include <nrfx_nvmc.h>
#include <applets.h>
#include <device-config.h>
#include <fs.h>
#include <lfs_init.h>
#include <platform-config.h>
#include <stdalign.h>
#include <string.h>

extern uint8_t _lfs_begin[], _lfs_end[];
#define CONFIG_PATH "platform.cfg"

static struct lfs_config config;
// Existing volumes stay read-only until every applet accepts its state.
// Never infer permission to initialize from a missing applet file.
static enum { STORAGE_LOCKED, STORAGE_FRESH, STORAGE_CHECKING, STORAGE_READY } storage_state;

static bool writable(void) {
    if (storage_state == STORAGE_CHECKING) storage_state = STORAGE_LOCKED;
    return storage_state == STORAGE_FRESH || storage_state == STORAGE_READY;
}
static alignas(4) uint8_t read_buffer[LFS_CACHE_SIZE];
static alignas(4) uint8_t prog_buffer[LFS_CACHE_SIZE];
static alignas(4) uint8_t lookahead_buffer[16];
static uint8_t config_page[PLATFORM_CONFIG_PAGE_SIZE];

static bool valid_range(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, lfs_size_t size) {
    return block < c->block_count && off <= c->block_size && size <= c->block_size - off;
}

static int block_read(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, void *buf, lfs_size_t len) {
    if (!valid_range(c, block, off, len)) return LFS_ERR_IO;
    memcpy(buf, _lfs_begin + block * c->block_size + off, len);
    return 0;
}

static int block_prog(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, const void *buf, lfs_size_t len) {
    if (!writable() || !valid_range(c, block, off, len) || ((off | len) & 3u)) return LFS_ERR_IO;
    uint8_t *addr = _lfs_begin + block * c->block_size + off;
    nrf_nvmc_write_words((uintptr_t)addr, buf, len / 4);
    return memcmp(addr, buf, len) == 0 ? 0 : LFS_ERR_CORRUPT;
}

static int block_erase(const struct lfs_config *c, lfs_block_t block) {
    if (!writable() || block >= c->block_count) return LFS_ERR_IO;
    uintptr_t addr = (uintptr_t)_lfs_begin + block * c->block_size;
#if defined(NRF_NVMC_PARTIAL_ERASE_PRESENT)
    // Slice the 85 ms Flash page erase into 4 ms steps so USB and RTC IRQs stay responsive.
    if (nrfx_nvmc_page_partial_erase_init(addr, 4) != NRFX_SUCCESS) return LFS_ERR_IO;
    while (!nrfx_nvmc_page_partial_erase_continue()) {}
    return 0;
#else
    return nrfx_nvmc_page_erase(addr) == NRFX_SUCCESS ? 0 : LFS_ERR_IO;
#endif
}

static int block_sync(const struct lfs_config *c) {
    (void)c; // Both NVMC operations above are synchronous.
    return 0;
}

// USB descriptor requests can read configuration from IRQ context. Keep a
// snapshot in RAM; only publish a whole page after LittleFS commits it.
int platform_config_page_read(size_t off, void *buf, size_t len) {
    if (!buf || off > sizeof(config_page) || len > sizeof(config_page) - off) return -1;
    memcpy(buf, config_page + off, len);
    return 0;
}

int platform_config_page_write(const void *page, size_t len) {
    if (!page || len != sizeof(config_page) || __get_IPSR()) return -1;
    if (write_file(CONFIG_PATH, page, 0, len, 1) < 0) return -1;
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    memcpy(config_page, page, len);
    __set_PRIMASK(mask);
    return 0;
}

int littlefs_init(void) {
    storage_state = STORAGE_LOCKED;
    uint32_t page_size = nrfx_nvmc_flash_page_size_get();
    uint32_t length = (uintptr_t)_lfs_end - (uintptr_t)_lfs_begin;
    config = (struct lfs_config){
        .read = block_read, .prog = block_prog, .erase = block_erase, .sync = block_sync,
        .read_size = 1, .prog_size = 4, .block_size = page_size, .block_count = length / page_size,
        .block_cycles = 500, .cache_size = LFS_CACHE_SIZE, .lookahead_size = sizeof(lookahead_buffer),
        .read_buffer = read_buffer, .prog_buffer = prog_buffer, .lookahead_buffer = lookahead_buffer,
    };

    // Mount failure is not proof of a blank device. Never format non-erased
    // flash or let applet installation rebuild keys on a legacy filesystem.
    if (fs_mount(&config) < 0) {
        for (uint32_t i = 0; i < length; ++i) {
            if (_lfs_begin[i] != 0xff) return -1;
        }
        storage_state = STORAGE_FRESH;
        if (fs_format(&config) < 0 || fs_mount(&config) < 0) {
            storage_state = STORAGE_LOCKED;
            return -1;
        }
        memset(config_page, 0xff, sizeof(config_page));
        return 0;
    }
    if (get_file_size(CONFIG_PATH) != sizeof(config_page) ||
        read_file(CONFIG_PATH, config_page, 0, sizeof(config_page)) != sizeof(config_page)) return -1;
    if (!device_config_is_initialized()) return -1;
    storage_state = STORAGE_CHECKING;
    return 0;
}

int storage_start_applets(void) {
    if (storage_state != STORAGE_CHECKING && storage_state != STORAGE_FRESH) return -1;
    // Latch attempted writes even if an applet ignored the I/O error.
    if (applets_install() != 0 || storage_state == STORAGE_LOCKED ||
        (storage_state == STORAGE_FRESH && device_config_mark_initialized() != 0)) {
        storage_state = STORAGE_LOCKED;
        return -1;
    }
    storage_state = STORAGE_READY;
    return 0;
}
