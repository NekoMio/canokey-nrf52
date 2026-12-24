cmake_minimum_required(VERSION 3.18)

option(ENABLE_DEBUG_OUTPUT "Print debug messages" OFF)
option(ENABLE_CC310 "Use ARM CryptoCell CC310 hardware acceleration" ON)

project(canokey-nrf52 C ASM)
set(TARGET canokey)

# Board selection, see config/board_selection.h for available boards.
set(CANOKEY_BOARD OPT_BOARD_NRF52840_DONGLE CACHE STRING "Board from config/board_selection.h")

set(BASE_DIR ${CMAKE_CURRENT_LIST_DIR}/)
set(NRF5_SDK_DIR ${BASE_DIR}/nrf_sdk/nRF5_SDK_17.1.0_ddde560)

set(LINKER_SCRIPT "${BASE_DIR}/nrf52840.ld")

add_definitions(-DNRF52840_XXAA)
add_definitions(-DMBR_PRESENT)
add_definitions(-DCFG_BOARD=${CANOKEY_BOARD})
add_compile_definitions(__STACK_SIZE=98304 __HEAP_SIZE=98304)
set(TF_PSA_CRYPTO_USER_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/config/psa_config.h" CACHE FILEPATH "nRF52 PSA configuration")

# nrf5 sdk configs
add_definitions(-DCUSTOM_BOARD_INC=board_selection)
add_definitions(-DBSP_DEFINES_ONLY)
# The Makerdiary USB dongle uses P0.18 for user presence, not nRESET.
if(NOT CANOKEY_BOARD STREQUAL "OPT_BOARD_MAKERDIARY_NRF52840_USB_DONGLE")
    add_definitions(-DCONFIG_GPIO_AS_PINRESET)
endif()
add_definitions(-DFLOAT_ABI_HARD)

set(CMAKE_C_STANDARD 11)
set(COMMON_COMPILE_FLAGS "-mcpu=cortex-m4 -mthumb -mabi=aapcs -mfloat-abi=hard -mfpu=fpv4-sp-d16")
set(EXTRA_COMPILE_FLAGS "-ffunction-sections -fdata-sections -fno-strict-aliasing -fno-builtin -fshort-enums -fstack-usage")

set(WARNING_FLAGS "-Wall")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${COMMON_COMPILE_FLAGS} ${WARNING_FLAGS} ${EXTRA_COMPILE_FLAGS} ${DEFINITIONS}")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${COMMON_COMPILE_FLAGS} ${WARNING_FLAGS} ${EXTRA_COMPILE_FLAGS} ${DEFINITIONS}")
set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} ${COMMON_COMPILE_FLAGS}")

set(CMAKE_C_FLAGS_DEBUG "-g3 -Og")
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")

set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -L${NRF5_SDK_DIR}/modules/nrfx/mdk -T ${LINKER_SCRIPT} -Wl,--gc-sections -Wl,-Map=${TARGET}.map --specs=nano.specs")

# Enable export of compile_commands.json
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(${BASE_DIR}/nrf_sdk/nRF5_SDK.cmake)

file(GLOB SRCS CONFIGURE_DEPENDS
    "${BASE_DIR}/src/*.c"
)
# cc310.c also supplies checked software ECC hooks when acceleration is off.

set(SOURCES
    ${NRF5_SDK_SOURCES}
    ${SRCS}
)

option(CC310_RSA4096_KAT "Build standalone RSA-4096 self-test instead of authenticator firmware" OFF)
if(CC310_RSA4096_KAT)
    if(NOT ENABLE_CC310)
        message(FATAL_ERROR "RSA-4096 hardware self-test requires ENABLE_CC310")
    endif()
    message(WARNING "Self-test ONLY: no USB or authenticator functionality")
    list(FILTER SOURCES EXCLUDE REGEX "/src/main\\.c$")
    list(APPEND SOURCES tests/rsa4096_main.c)
endif()
add_executable(${TARGET} ${SOURCES})
if(CC310_RSA4096_KAT)
    target_compile_definitions(${TARGET} PRIVATE CC310_RSA4096_KAT=1)
endif()

# Include dirs
target_include_directories(${TARGET} PRIVATE ${NRF5_SDK_INCLUDES})
target_include_directories(${TARGET} PRIVATE ${BASE_DIR}/include)
target_include_directories(${TARGET} PRIVATE ${BASE_DIR}/config)
if(ENABLE_DEBUG_OUTPUT)
    target_compile_definitions(${TARGET} PRIVATE PORT_DEBUG_OUTPUT=1 NRF_LOG_ENABLED=1)
    set_property(SOURCE src/main.c APPEND PROPERTY COMPILE_DEFINITIONS DEBUG_OUTPUT)
    if(ENABLE_CC310)
        set_property(SOURCE src/cc310.c APPEND PROPERTY COMPILE_DEFINITIONS DEBUG_OUTPUT)
    endif()
endif()
if(ENABLE_CC310)
    target_compile_definitions(${TARGET} PRIVATE ENABLE_CC310=1 DX_CC_TEE)
endif()

# nrf sdk binary libraries
target_link_libraries(${TARGET} PRIVATE ${NRF5_SDK_LIBRARIES})

# Use Core's USB stack with the SDK's nrfx USBD driver. No external NFC chip.
set(ENABLE_NFC 0)
set(ENABLE_APPLET_NDEF 0)
add_compile_definitions(LFS_NO_DEBUG LFS_NO_WARN LFS_NO_ERROR LFS_NO_ASSERT)
include(cmake/Presence.cmake)
# Upstream DEBUG_OUTPUT prints private keys. Only enable port diagnostics.
set(ENABLE_DEBUG_OUTPUT OFF)
add_subdirectory(canokey-core)
unset(ENABLE_DEBUG_OUTPUT)
apply_applet_policies()
include(cmake/AdminFlash.cmake)
include(cmake/CheckedEcc.cmake)
apply_checked_ecc()
if(ENABLE_CC310)
    # These three applets consume only the shared X coordinate. Do not replace
    # canokey-crypto's public ecdh(), which also returns Y. Match the actual
    # sources after the optional presence overlay has replaced PIV/OpenPGP.
    get_target_property(ecdh_callers canokey-core SOURCES)
    list(FILTER ecdh_callers INCLUDE REGEX "/(ctap/secret|openpgp|piv)\\.c$")
    list(LENGTH ecdh_callers caller_count)
    if(NOT caller_count EQUAL 3)
        message(FATAL_ERROR "Review the X-only ECDH call sites for this Core revision")
    endif()
    set_property(SOURCE ${ecdh_callers} TARGET_DIRECTORY canokey-core APPEND PROPERTY
        COMPILE_DEFINITIONS ecdh=cc310_ecdh_x)
endif()
target_compile_definitions(canokey-core PUBLIC DEVICE_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/config/usb_config.h")
target_link_libraries(${TARGET} PRIVATE
    -Wl,--whole-archive
    canokey-core
    -Wl,--no-whole-archive
)
target_link_libraries(${TARGET} PRIVATE c m nosys)

# Generate Git version header
add_dependencies(${TARGET} gitrev)
set(gitrev_in include/git-rev.h.in)
set(gitrev include/git-rev.h)
add_custom_target(gitrev
    ${CMAKE_COMMAND} -E remove -f ${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_SOURCE_DIR}/${gitrev_in} ${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}
    COMMAND git -C ${CMAKE_CURRENT_SOURCE_DIR} describe --always --tags --long --abbrev=8 --dirty >> ${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}
)

# Create a binary from the elf
add_custom_target(${TARGET}.bin
    DEPENDS ${TARGET}
    COMMAND "${CROSS_COMPILE}objcopy" -O binary -S ${TARGET} ${TARGET}.bin
)

add_custom_target(${TARGET}.hex
    DEPENDS ${TARGET}
    COMMAND "${CROSS_COMPILE}objcopy" -O ihex -S ${TARGET} ${TARGET}.hex
)

# Print size of the elf
add_custom_command(TARGET ${TARGET} POST_BUILD
    COMMAND ${CROSS_COMPILE}size ${TARGET}
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)

# Generate UF2 package for Adafruit bootloader
add_custom_target(${TARGET}_flash.uf2
    DEPENDS ${TARGET}.hex
    COMMAND ${PYTHON_EXE} ${BASE_DIR}/utils/uf2/utils/uf2conv.py --convert --family 0xADA52840 -o ${TARGET}_flash.uf2 ${TARGET}.hex
)

# NRF sdk config tool
set(NRF5_SDK_CONFIG_FILE ${BASE_DIR}/config/sdk_config.h)
set(CMSIS_CONFIG_TOOL ${NRF5_SDK_DIR}/external_tools/cmsisconfig/CMSIS_Configuration_Wizard.jar)

add_custom_target(sdk_config
    COMMAND java -jar ${CMSIS_CONFIG_TOOL} ${NRF5_SDK_CONFIG_FILE}
)

# auto-ignore build directory
if(NOT EXISTS ${PROJECT_BINARY_DIR}/.gitignore)
  file(WRITE ${PROJECT_BINARY_DIR}/.gitignore "*")
endif()


# vim: set ts=4 sw=4 sts=4 et smarttab :
