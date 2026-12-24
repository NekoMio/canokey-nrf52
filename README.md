# CanoKey on nRF52840

**Experimental port. Do not use it as your only authenticator or for production secrets.** Physical access can expose private keys and the firmware is not hardened against side channels. For commercial hardware see [CanoKey](https://canokeys.org).

**升级警告：旧版凭据不能直接迁移。请先为账户添加备用登录方式，使用空白测试板验证。固件不会自动格式化非空分区。首次使用前必须写入 FIDO 证明密钥和证书，重新插拔并确认凭据可用。**

This port targets [canokey-core `e8a919b3`](https://github.com/canokeys/canokey-core/commit/e8a919b3ccc92316ea5bff0e29797d8593e7e032) (`dev`, not a tagged release). It uses Core's USB device stack on Nordic `nrfx_usbd`, not TinyUSB. The build includes CTAP2/WebAuthn, OpenPGP, PIV, OATH, keyboard HID and WebUSB. Legacy U2F is no longer supported by this Core; NFC and NDEF are disabled. Development version fields may be zero; use the Core revision to identify the build.

## Storage and upgrades

This **is not an in-place credential migration** from Core `7e4fcb2f`. Even if LittleFS mounts, CTAP metadata, PIV files and the platform configuration have changed. Establish alternative access to every account before experimenting. Keep the original token intact and enroll a new one.

| nRF52840 flash (end exclusive) | Use |
|---|---|
| `0x00000–0x01000` | MBR |
| `0x01000–0xA0000` | Application, no SoftDevice |
| `0xA0000–0xE0000` | LittleFS, including the 512-byte `platform.cfg` |
| `0xE0000–0x100000` | Reserved for bootloader and settings |

Only an entirely erased LittleFS region is automatically formatted. A nonblank mount failure, missing/invalid configuration, or interrupted first installation stops startup **before USB enumeration** and repeats a LED 0 error code (**2 flashes** for storage refusal, **3 flashes** for applet startup refusal; runtime faults detach USB and repeat **4 flashes** for HardFault or **5 flashes** for MPU/stack overflow). The application UF2 does not erase this region. Do not erase an existing key to resolve an enumeration failure. If testing with a disposable board, use a debugger to check the partition and bootloader layout first. Erasing storage destroys credentials.

For a healthy, provisioned `25667a9` volume, the partition and on-disk format are unchanged. The `block_cycles = 500` setting changes when LittleFS relocates metadata, not the block size. Flash page erases use nRF52840 partial erase (4 ms slices) so USB and RTC interrupts stay responsive during compaction. Existing volumes stay read-only during applet startup: an applet trying to recreate missing state blocks startup rather than silently replacing credentials. This is not a full integrity scan. An old volume requiring an applet migration or repair may also be refused. Do not erase, re-provision or force a factory reset to fix this. Keep alternative account access and verify the bootloader will not stage the update in LittleFS (including any second DFU bank).

## Hardware and bootloader

Use a 1 MiB flash / 256 KiB RAM nRF52840. Set `-DCANOKEY_BOARD=...` to match the pinout in `config/board_selection.h`:

| Board | CMake value |
|---|---|
| [Nordic nRF52840 Dongle](https://www.nordicsemi.com/Software-and-tools/Development-Kits/nRF52840-Dongle) (PCA10059, default) | `OPT_BOARD_NRF52840_DONGLE` |
| [Ebyte E104-BT5040U](https://www.ebyte.com/product/1030.html) (PCA10059 pinout) | `OPT_BOARD_E104_BT5040U` |
| [Makerdiary nRF52840 MDK USB Dongle](https://makerdiary.com/products/nrf52840-mdk-usb-dongle) | `OPT_BOARD_MAKERDIARY_NRF52840_USB_DONGLE` |
| Makerdiary nRF52840 M.2 Developer Kit | `OPT_BOARD_MAKERDIARY_M2_DOCK` |

Check variants against `config/boards/`. The Makerdiary USB dongle configuration expects P0.18 as a button. Firmware does not undo an existing UICR pin-reset assignment; check the bootloader and UICR if pressing the button resets the device.

Use a matching [Adafruit nRF52 UF2 bootloader](https://github.com/adafruit/Adafruit_nRF52_Bootloader) with MBR, **without SoftDevice**, and with the application starting at `0x1000`. Stock bootloaders are not necessarily compatible. If necessary, build the bootloader for your particular board and use its `flash-mbr` and `flash` targets with a supported debugger. Bootloader board names differ from the CMake values above.

## Build and flash

Install Git, CMake 3.18+, Make, Python 3 and the GNU Arm Embedded toolchain (`arm-none-eabi-gcc` with newlib). Extract [Nordic nRF5 SDK 17.1.0](https://www.nordicsemi.com/Products/Development-software/nRF5-SDK/Download) so that `nrf_sdk/nRF5_SDK_17.1.0_ddde560/license.txt` exists.

From the repository root, use a fresh build directory rather than reusing an old Core build:

```sh
git submodule update --init --recursive canokey-core utils/uf2
cmake -S . -B build/nrf-dev -DCMAKE_TOOLCHAIN_FILE=toolchain.cmake \
  -DCMAKE_BUILD_TYPE=Release -DCANOKEY_BOARD=OPT_BOARD_NRF52840_DONGLE
cmake --build build/nrf-dev --target canokey_flash.uf2 -j4
```

If the compiler is not on `PATH`, pass `-DCROSS_COMPILE=/path/to/bin/arm-none-eabi-` when configuring. The pinned `canokey-crypto` automatically applies its Ed25519 patch to the nested `tf-psa-crypto` checkout during configuration, so that checkout may show local modifications. No separate TinyUSB or Mbed TLS checkout is needed.

Enter DFU mode and copy `build/nrf-dev/canokey_flash.uf2` to the UF2 volume **only after checking board, layout and storage**. Do not disconnect power during first initialization. `canokey.hex` and the ELF `canokey` are also available in that build directory.

## CryptoCell CC310 and platform runtime

Hardware acceleration is enabled by default. Use `-DENABLE_CC310=OFF` for a software-only comparison build. Both builds require GNU `patch` for `cmake/checked-ecc.patch`, applied to build-directory copies only. `-DENABLE_DEBUG_OUTPUT=ON` enables UARTE0, `NRF_LOG` and port diagnostics without upstream Core's private-key dumps; Release builds leave UART and `NRF_LOG` disabled to reduce idle power and RAM usage. Keep diagnostics off for real credentials.

`board_init()` enables the nRF52840 Flash instruction cache (`ICACHECNF`) and a 1 KiB MPU no-access stack guard at `__StackLimit`. System ticks and 10 ms touch polling run on `RTC0` (8192 Hz from internal RC LFCLK) so both the main loop and `device_delay()` sleep with `__WFE()` while keeping USB and RTC interrupts active. On-chip DC/DC (`DCDCEN`/`DCDCEN0`) is intentionally left off so boards without external inductors stay safe.

PSA entropy comes directly from the bias-corrected Nordic RNG. A timeout returns an entropy error to PSA; if Core's void random-byte API exhausts both sources, the device resets rather than returning partial data.

SHA-1 and SHA-256 use CC310 only when the full message fits in the caller's context, so a failed hardware operation can be replayed in software. Longer messages switch to software streaming. For AES-128 ECB/CBC, a hardware failure resumes in software at the first uncommitted block; AES-192 and AES-256 use single-schedule software `mbedtls_aes` with ROM tables (`MBEDTLS_AES_ROM_TABLES`). RSA-2048/3072/4096 private operations run the half-size CRT modexps in CC310 and always verify `M^e mod N == C` independently in CPU software; RSA-3072/4096 key generation uses a deterministic base-2 Miller-Rabin pre-check before the random rounds. Only CTAP, PIV and OpenPGP use the X-only ECDH shortcut; the public short-Weierstrass `ecdh()` still returns both coordinates.

## E104-BT5040U: optional automatic FIDO confirmation

The function button is P1.06, not the reset switch. The board alias alone keeps normal physical confirmation. For the experimental **daily touchless** profile install GNU `patch` and build separately:

```sh
cmake -S . -B build/e104 -DCMAKE_TOOLCHAIN_FILE=toolchain.cmake \
  -DCMAKE_BUILD_TYPE=Release -DCANOKEY_BOARD=OPT_BOARD_E104_BT5040U \
  -DCANOKEY_DAILY_TOUCHLESS=ON
cmake --build build/e104 --target canokey_flash.uf2 -j4
```

- `build/e104/canokey_flash.uf2` identifies itself as `CanoKey Auto-UP`. **This is not normal WebAuthn user presence.** Registration, authentication and selection automatically satisfy the presence check on both HID and FIDO APDUs. A host can use the connected key without your knowledge when PIN/UV is not required. Unplug it when not in use; do not use it for sensitive accounts.
- PIN/UV checks and explicit OpenPGP, PIV and OATH per-key touch policies remain in force. Default signing keys do not require touch. PASS and the keyboard HID interface are disabled.
- For FIDO reset, request reset within 10 seconds of power-on, then press the function button when prompted (hold for over 500 ms if long-touch reset is enabled). A previous or held press is not sufficient. Admin applet resets, PIV reset and OpenPGP reactivation require a fresh press. Factory reset still requires Core's five short-press prompts and its normal prerequisites. This is not a guard against individual credential deletion or flashing different firmware.
- `cmake/Presence.cmake` applies `cmake/daily-touchless.patch` to build-directory copies only. Never combine this profile with `ENABLE_BYPASS_USER_PRESENCE` or `ENABLE_DUMB_DONGLE`: those also disable reset confirmation. To restore normal presence, build with `-DCANOKEY_DAILY_TOUCHLESS=OFF`.

## Provision a fresh test device

Install PC/SC (`pcscd`, `pcsc_scan`), OpenSSL and Python 3 with `pyscard` and `cryptography`. Close other smart-card clients and use `pcsc_scan` to get the exact reader name, then stop the scan. Work in `utils/`:

```sh
cd utils
# Run only once, if no CA files exist. Protect ca.key and keep a backup.
(umask 077; ./gen_attestation_ca.sh)
GEN_CERT=1 ./device-config-init.sh 'exact PC/SC reader name'
```

The script uses the factory Admin PIN `123456`, writes a **write-once** serial (Unix timestamp by default, or set `CANOKEY_SERIAL` to eight nonzero-as-a-group hex digits), and installs a P-256 attestation key and certificate via chained short APDUs. If interrupted, do not blindly retry. For disposable demos only, `./device-config-init.sh --demo 'exact PC/SC reader name'` uses a **publicly known private key** instead. Never rely on it for attestation.

**Provision before registering any credentials.** The nRF52 build accepts a completely absent attestation pair on an otherwise intact new installation so a reboot before provisioning does not rotate credential secrets. A partially written pair can prevent startup. Replug the device, verify the serial, change the default PINs and test with a disposable WebAuthn registration. Replug again and verify that the same credential still works.

## Verification

To exercise the nRF storage adapter with simulated flash, the real Core applets and the provisioning utility on a Linux host (native GCC/GNU ld, Python 3, no PC/SC reader required):

```sh
cmake -S tests -B build/storage
cmake --build build/storage -j4
ctest --test-dir build/storage --output-on-failure
```

This checks blank initialization, refusal of unknown/legacy storage and bad configuration CRC, provisioning, serial write protection and persistence of the CTAP key-handle key across remount. It also checks that missing files and injected I/O failures cannot trigger persistent applet reinitialization. It does **not** simulate Nordic USB, timing or hardware entropy.

For an optional 100,000-update wear test, run `CANOKEY_TEST_WEAR=1 ctest --test-dir build/storage -R '^storage$' -V`. To check an older provisioned **test-only** 256 KiB simulator image, run `build/storage/storage path/to/simulator.img`; the harness requires byte-for-byte unchanged startup, then runs destructive checks on a RAM copy only. Never use production credential dumps.

With the Nordic SDK headers installed, CTest also runs `cc310`: simulated hardware failures for SHA/HMAC and in-place AES, abandoned hash contexts, SM2 allocation accounting and the two ECDH output conventions. This test links the real software crypto backend, not the ARM hardware library.

For simulated automatic registration, signing, UV enforcement, reset timeouts and fresh short/long press checks, repeat the host build with `cmake -S tests -B build/test-e104 -DCANOKEY_DAILY_TOUCHLESS=ON`, then build and run CTest in `build/test-e104`. The button events and clock are simulated.

### Standalone RSA-4096 hardware test (disposable E104 only)

```sh
cmake -S . -B build/e104-rsa-kat -DCMAKE_TOOLCHAIN_FILE=toolchain.cmake \
  -DCMAKE_BUILD_TYPE=Release -DCANOKEY_BOARD=OPT_BOARD_E104_BT5040U -DCC310_RSA4096_KAT=ON
cmake --build build/e104-rsa-kat --target canokey.hex -j4
```

This **replaces the authenticator** with a diagnostic image. It does not start USB or mount LittleFS. After the test, LED 0 repeats **one flash for pass** or **three for fail**. No repeating pattern is inconclusive. Restore normal firmware via the bootloader afterwards.

The public test fixture uses a dedicated 4096-bit test key and a 512-byte input. A pass requires two successful CC310 private operations, no software fallback, successful CRT verification and an exact in-place result match. Host CTest emulates the two primitives and checks rejection of a corrupt result and a second-call failure. Neither test establishes side-channel resistance or tests hardware key generation.

Hardware validation is still required: verify CCID with `pcsc_scan` and `gpg --card-status`, WebUSB with [CanoKey Console](https://console.canokeys.org/), HID reports and physical touch, and CTAP2 registration/signing across power cycles. Exercise immediate OUT after enumeration, reset during bulk transfers, and suspend/resume while an APDU is running. This port keeps the USB peripheral active during suspend to preserve queued transfers; low-power suspend is not implemented.

## Documentation and license

See the [official documentation](https://doc.canokeys.org). Unless otherwise noted, software is licensed under Apache 2.0. Contributions submitted for inclusion are under the same terms unless explicitly stated otherwise. Hardware is dual licensed under CERN 1.2 and CC-BY-SA 4.0; documentation is licensed under CC-BY-SA 4.0 unless otherwise noted.
