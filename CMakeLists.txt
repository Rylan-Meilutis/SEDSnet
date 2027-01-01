cmake_minimum_required(VERSION 3.22)
project(sedsnet_cmake NONE)

# --- Find Python interpreter ---
find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(PYTHON_EXECUTABLE "${Python3_EXECUTABLE}")

set(SEDSNET_DIR_DEFAULT "${CMAKE_CURRENT_LIST_DIR}/")
set(SEDSNET_DIR "${SEDSNET_DIR_DEFAULT}" CACHE PATH "Path to sedsnet crate root")
get_filename_component(RUST_DIR "${SEDSNET_DIR}" REALPATH)

# ============================================================
# Config overrides forwarded into the Rust build (via build.py)
# ============================================================

# Device identifier override for Rust (passed to build.py)
set(SEDSNET_DEVICE_IDENTIFIER "" CACHE STRING
    "Override DEVICE_IDENTIFIER passed to build.py (empty = use default)")

# New: proc-macro env var (define_stack_payload!(env = \"MAX_STACK_PAYLOAD\", default = ...))
set(SEDSNET_MAX_STACK_PAYLOAD "" CACHE STRING
    "Override MAX_STACK_PAYLOAD used by define_stack_payload! (empty = use macro default)")

set(SEDSNET_MAX_QUEUE_BUDGET "" CACHE STRING
    "Override MAX_QUEUE_BUDGET shared queue budget in bytes (empty = use Rust default)")

set(SEDSNET_MAX_QUEUE_SIZE "" CACHE STRING
    "Legacy alias for SEDSNET_MAX_QUEUE_BUDGET (empty = ignored)")

set(SEDSNET_MAX_RECENT_RX_IDS "" CACHE STRING
    "Override MAX_RECENT_RX_IDS preallocated recent packet ID entries (empty = use Rust default)")

# Schema JSON path override (forwarded as SEDSNET_SCHEMA_PATH)
set(SEDSNET_SCHEMA_PATH "" CACHE STRING
    "Override telemetry_config.json path (empty = use default)")

# For each env var you want to set, define a CMake var named:
#   SEDSNET_ENV_<ENVKEY>
# Example:
#   set(SEDSNET_ENV_QUEUE_GROW_STEP "2.0" CACHE STRING "" FORCE)
# Prefer the dedicated cache variables above for MAX_QUEUE_BUDGET and MAX_RECENT_RX_IDS.
#
# These will be forwarded as build.py args: --env ENVKEY=VALUE

# ============================================================
# Detect embedded build
# ============================================================
option(SEDSNET_EMBEDDED_BUILD "Build sedsnet for embedded" OFF)
option(SEDSNET_PREFER_DYNAMIC "Prefer dynamic linking for host builds when supported" ON)
option(SEDSNET_FORCE_RELEASE "Build sedsnet in release profile even when the parent CMake build is Debug" OFF)
option(SEDSNET_ENABLE_C_WRAPPER
    "Build the optional native C wrapper target sedsnet::c_wrapper"
    OFF)
option(SEDSNET_ENABLE_CPP_WRAPPER
    "Expose the optional header-only C++ convenience target sedsnet::cpp_wrapper"
    OFF)
option(SEDSNET_INGRESS_TARGET_FILTER "Avoid owning overheard frames addressed only behind ingress" OFF)
option(SEDSNET_LATEST_VALUE_EGRESS "Build opt-in canonical latest-value egress APIs" OFF)
option(SEDSNET_COMPACT_BUNDLE "Embedded: build negotiated compact-bundle radio framing (host builds always have it)" OFF)
option(SEDSNET_BATCH_DELTA "Router-owned delta batching per side (lz-lite outer codec)" OFF)
option(SEDSNET_BATCH_ZSTD "Delta batching with the zstd outer codec too (implies SEDSNET_BATCH_DELTA)" OFF)
option(SEDSNET_ZSTD_WORKSPACE "zstd contexts from SEDSnet's allocator, sized by seds_init_zstd_workspace" OFF)
option(SEDSNET_HONEST_CODEC_CAPS
    "Advertise zstd decoding only where seds_set_zstd_decode_capable says so (always on for embedded builds and with batching or the zstd workspace)"
    OFF)
option(SEDSNET_FEC "Embedded: build packet FEC (Reed-Solomon repairs; host builds always have it)" OFF)
option(SEDSNET_FEC_XOR "Build packet FEC limited to one XOR repair per block (smaller; radio-relay boards)" OFF)
option(SEDSNET_FEC_DECODE_XOR
    "Embedded: receive-only packet FEC (rebuild one lost frame per block, never send; smallest)"
    OFF)
option(SEDSNET_FAIR_ADMISSION "Reclaim competing bulk traffic on embedded memory refusal" OFF)
# Post-quantum crypto back ends (docs/design/pq-crypto.md); all off: 0 B when unused.
option(SEDSNET_PQ_SYMMETRIC "HKDF/HMAC/SHA-256, ChaCha20-Poly1305 and the health-checked RNG" OFF)
option(SEDSNET_PQ_KEM "ML-KEM-768 (vendored mlkem-native)" OFF)
option(SEDSNET_PQ_DSA "ML-DSA-44 sign and verify (vendored mldsa-native)" OFF)
option(SEDSNET_PQ_DSA_VERIFY "ML-DSA-44 verify only" OFF)
option(SEDSNET_PQ_SLH_VERIFY "SLH-DSA-SHA2-128s verify (vendored slhdsa-c)" OFF)
option(SEDSNET_CRYPTO_HW_HASH "SHA-256 through the firmware's HASH peripheral callbacks" OFF)
option(SEDSNET_CRYPTO_HW_AES "AES-256-GCM through the firmware's AES/SAES/CRYP callbacks" OFF)
option(SEDSNET_ENABLE_CRYPTOGRAPHY "Embedded: build router end-to-end sealing and opening (host builds always have it)" OFF)
option(SEDSNET_TRANSIT_REFRESH
    "Embedded: pass a late joiner's network variable refresh through this router (boards that forward between sides; host builds always have it)"
    OFF)
option(SEDSNET_COMPACT_PACKET_STORE "Enable private compactable packet arena" OFF)
option(SEDSNET_COMPACT_PACKET_COMPRESSION "Enable indexed Zstd arena buffers" OFF)
option(SEDSNET_PATH_ESTIMATION
    "Opt-in (embedded): measured latency, drain rate, loss and liveness for multipath scheduling (implied by std)"
    OFF)
option(SEDSNET_ZSTD_LEAN
    "Opt-in: omit zstd long-distance matching and target-block-size code SEDSnet never uses (frames unchanged)"
    OFF)
option(SEDSNET_ZSTD_LTO
    "Opt-in (embedded GCC): build zstd as fat LTO objects with CMAKE_C_COMPILER for an -flto firmware link"
    OFF)
option(SEDSNET_EMBEDDED_BUILD_STD
    "Opt-in: rebuild core/alloc for size with nightly + rust-src on embedded release builds"
    OFF)

# Auto-detect embedded if user hasn't forced it
if (NOT SEDSNET_EMBEDDED_BUILD)
    if (CMAKE_C_COMPILER MATCHES "arm-none-eabi"
            OR CMAKE_TOOLCHAIN_FILE MATCHES "stm32"
            OR CMAKE_TOOLCHAIN_FILE MATCHES "gcc-arm-none-eabi"
            OR DEFINED ENV{STM32CUBEIDE_DIR}
    )
        set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "Build sedsnet for embedded" FORCE)
    endif ()
endif ()

# Rust library output selector. This CMake target links only the C static
# archive. Embedded builds default to staticlib: asking Cargo for an rlib too
# makes rustc drop the profile's `lto = "fat"` for every output, which leaves
# core/alloc unoptimised in the archive. Host builds keep the normal output
# set. Set it to empty to emit the normal outputs on an embedded build.
if (SEDSNET_EMBEDDED_BUILD)
    set(_sedsnet_crate_type_default "staticlib")
else ()
    set(_sedsnet_crate_type_default "")
endif ()
set(SEDSNET_CRATE_TYPE "${_sedsnet_crate_type_default}" CACHE STRING
    "Rust library output selector (empty = normal outputs; staticlib = C archive only; embedded default staticlib)")
unset(_sedsnet_crate_type_default)
set_property(CACHE SEDSNET_CRATE_TYPE PROPERTY STRINGS "" "staticlib")
if (NOT SEDSNET_CRATE_TYPE STREQUAL "" AND NOT SEDSNET_CRATE_TYPE STREQUAL "staticlib")
    message(FATAL_ERROR "SEDSNET_CRATE_TYPE must be empty or staticlib")
endif ()

# ============================================================
# Rust target triple selection
# ============================================================
if (NOT DEFINED SEDSNET_TARGET)
    if (SEDSNET_EMBEDDED_BUILD)
        set(SEDSNET_TARGET "thumbv7em-none-eabihf" CACHE STRING "Rust target triple for sedsnet (empty = host default)")
    else ()
        set(SEDSNET_TARGET "" CACHE STRING "Rust target triple for sedsnet (empty = host default)")
    endif ()
endif ()

set(RUST_TRIPLE "${SEDSNET_TARGET}")

# ============================================================
# Compute Rust output paths
# ============================================================
set(RELEASE_PROFILE_DIR "release")
if (SEDSNET_EMBEDDED_BUILD)
    set(RELEASE_PROFILE_DIR "release-embedded")
endif ()

if (SEDSNET_FORCE_RELEASE)
    set(SEDSNET_ACTIVE_PROFILE "${RELEASE_PROFILE_DIR}")
else ()
    set(SEDSNET_ACTIVE_PROFILE "$<IF:$<CONFIG:Debug>,debug,${RELEASE_PROFILE_DIR}>")
endif ()

# Cargo owns target-dir resolution, including .cargo/config.toml and relative
# CARGO_TARGET_DIR values. Resolve under the same crate working directory.
set(_RS_METADATA_ENV ${CMAKE_COMMAND} -E env)
if (DEFINED SEDSNET_ENV_CARGO_TARGET_DIR AND NOT SEDSNET_ENV_CARGO_TARGET_DIR STREQUAL "")
    list(APPEND _RS_METADATA_ENV "CARGO_TARGET_DIR=${SEDSNET_ENV_CARGO_TARGET_DIR}")
endif ()
execute_process(
    COMMAND ${_RS_METADATA_ENV} "${PYTHON_EXECUTABLE}" "${RUST_DIR}/cargo_paths.py" "${RUST_DIR}"
    WORKING_DIRECTORY "${RUST_DIR}"
    OUTPUT_VARIABLE RS_TARGET_DIR
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
)

if (RUST_TRIPLE STREQUAL "")
    set(RS_STATIC_LIB_DBG "${RS_TARGET_DIR}/debug/libsedsnet.a")
    set(RS_STATIC_LIB_REL "${RS_TARGET_DIR}/release/libsedsnet.a")
else ()
    set(RS_STATIC_LIB_DBG "${RS_TARGET_DIR}/${RUST_TRIPLE}/debug/libsedsnet.a")
    set(RS_STATIC_LIB_REL "${RS_TARGET_DIR}/${RUST_TRIPLE}/${RELEASE_PROFILE_DIR}/libsedsnet.a")
endif ()

set(RS_LIB_DBG "${RS_STATIC_LIB_DBG}")
set(RS_LIB_REL "${RS_STATIC_LIB_REL}")
if (SEDSNET_FORCE_RELEASE)
    set(RS_LIB_DBG "${RS_LIB_REL}")
endif ()
set(RS_IMPORTED_KIND STATIC)
set(SEDSNET_LINK_DYNAMIC OFF)
set(RS_SHARED_LIB_DBG "")
set(RS_SHARED_LIB_REL "")

set(RS_INCLUDE "${RUST_DIR}/C-Headers")
set(RS_HEADER "${RS_INCLUDE}/sedsnet.h")
if (NOT EXISTS "${RS_HEADER}")
    message(FATAL_ERROR "Static sedsnet C header is missing: ${RS_HEADER}")
endif ()

# ============================================================
# Shared queue budget; retain the old CMake cache name as an input alias.
# ============================================================
set(_SEDSNET_EFFECTIVE_MAX_QUEUE_BUDGET "${SEDSNET_MAX_QUEUE_BUDGET}")
if (_SEDSNET_EFFECTIVE_MAX_QUEUE_BUDGET STREQUAL "" AND NOT SEDSNET_MAX_QUEUE_SIZE STREQUAL "")
    set(_SEDSNET_EFFECTIVE_MAX_QUEUE_BUDGET "${SEDSNET_MAX_QUEUE_SIZE}")
endif ()

# ============================================================
# Configure-time args passed to build.py (list form)
# ============================================================
set(RS_ARGS_BOOTSTRAP "build")
if (NOT SEDSNET_CRATE_TYPE STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--crate-type" "${SEDSNET_CRATE_TYPE}")
endif ()

if (SEDSNET_EMBEDDED_BUILD)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "embedded")
endif ()

if (NOT RUST_TRIPLE STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--target=${RUST_TRIPLE}")
endif ()

# NOTE: When using multi-config generators (VS/Xcode), CMAKE_BUILD_TYPE is empty.
# We rely on the build step to rebuild as needed anyway; default to Debug.
if (SEDSNET_FORCE_RELEASE OR CMAKE_BUILD_TYPE STREQUAL "Release")
    list(APPEND RS_ARGS_BOOTSTRAP "--release")
endif ()

if (NOT SEDSNET_DEVICE_IDENTIFIER STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--device-id=${SEDSNET_DEVICE_IDENTIFIER}")
endif ()

# New: forward proc-macro env var
if (NOT SEDSNET_MAX_STACK_PAYLOAD STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--max-stack-payload=${SEDSNET_MAX_STACK_PAYLOAD}")
endif ()
if (NOT _SEDSNET_EFFECTIVE_MAX_QUEUE_BUDGET STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--max-queue-budget=${_SEDSNET_EFFECTIVE_MAX_QUEUE_BUDGET}")
endif ()
if (NOT SEDSNET_MAX_RECENT_RX_IDS STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--max-recent-rx-ids=${SEDSNET_MAX_RECENT_RX_IDS}")
endif ()
if (NOT SEDSNET_SCHEMA_PATH STREQUAL "")
    list(APPEND RS_ARGS_BOOTSTRAP "--static-schema-path=${SEDSNET_SCHEMA_PATH}")
endif ()
if (SEDSNET_COMPACT_PACKET_COMPRESSION)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "compact-packet-compression")
elseif (SEDSNET_COMPACT_PACKET_STORE)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "compact-packet-store")
endif ()
if (SEDSNET_INGRESS_TARGET_FILTER)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "ingress-target-filter")
endif ()
if (SEDSNET_LATEST_VALUE_EGRESS)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "latest-value-egress")
endif ()
if (SEDSNET_COMPACT_BUNDLE)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "compact-bundle")
endif ()
if (SEDSNET_BATCH_ZSTD)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "batch-zstd")
elseif (SEDSNET_BATCH_DELTA)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "batch-delta")
endif ()
if (SEDSNET_ZSTD_WORKSPACE)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "zstd-workspace")
endif ()
if (SEDSNET_HONEST_CODEC_CAPS)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "honest-codec-caps")
endif ()
if (SEDSNET_FEC_XOR)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "fec-xor")
elseif (SEDSNET_FEC)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "fec")
elseif (SEDSNET_FEC_DECODE_XOR)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "fec-decode-xor")
endif ()
if (SEDSNET_FAIR_ADMISSION)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "fair-admission")
endif ()
foreach (pq_option pq_feature IN ZIP_LISTS
        "SEDSNET_PQ_SYMMETRIC;SEDSNET_PQ_KEM;SEDSNET_PQ_DSA;SEDSNET_PQ_DSA_VERIFY;SEDSNET_PQ_SLH_VERIFY;SEDSNET_CRYPTO_HW_HASH;SEDSNET_CRYPTO_HW_AES"
        "pq-symmetric;pq-kem;pq-dsa;pq-dsa-verify;pq-slh-verify;crypto-hw-hash;crypto-hw-aes")
    if (${pq_option})
        list(APPEND RS_ARGS_BOOTSTRAP "--features" "${pq_feature}")
    endif ()
endforeach ()
if (SEDSNET_TRANSIT_REFRESH)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "transit-refresh")
endif ()
if (SEDSNET_ENABLE_CRYPTOGRAPHY)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "cryptography")
endif ()
if (SEDSNET_EMBEDDED_BUILD_STD)
    list(APPEND RS_ARGS_BOOTSTRAP "--env" "SEDSNET_EMBEDDED_BUILD_STD=1")
endif ()
if (SEDSNET_ZSTD_LEAN)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "zstd-lean")
endif ()
if (SEDSNET_PATH_ESTIMATION)
    list(APPEND RS_ARGS_BOOTSTRAP "--features" "path-estimation")
endif ()
if (SEDSNET_ZSTD_LTO AND SEDSNET_EMBEDDED_BUILD AND NOT RUST_TRIPLE STREQUAL "")
    # LTO bytecode only links with the GCC that wrote it: compile zstd with
    # the firmware's compiler. A SEDSNET_ENV_CC_<target> cache entry still wins.
    string(REGEX REPLACE "[^A-Za-z0-9_]" "_" _RS_TARGET_KEY "${RUST_TRIPLE}")
    list(APPEND RS_ARGS_BOOTSTRAP "--env" "SEDSNET_EMBEDDED_ZSTD_LTO=1"
         "--env" "CC_${_RS_TARGET_KEY}=${CMAKE_C_COMPILER}")
endif ()

# New: forward arbitrary option_env config vars: SEDSNET_ENV_<KEY> => --env KEY=VALUE
get_cmake_property(_all_cache_vars CACHE_VARIABLES)
foreach (_v ${_all_cache_vars})
    if (_v MATCHES "^SEDSNET_ENV_(.+)$")
        string(REGEX REPLACE "^SEDSNET_ENV_" "" _env_key "${_v}")
        # Value comes from the cache variable
        set(_env_val "${${_v}}")
        if (NOT _env_val STREQUAL "")
            list(APPEND RS_ARGS_BOOTSTRAP "--env" "${_env_key}=${_env_val}")
        endif ()
    endif ()
endforeach ()

string(JOIN " " RS_ARGS_STR ${RS_ARGS_BOOTSTRAP})

# Keep Rust staticlib object deployment target aligned with C/C++ link target on macOS.
set(_RS_ENV_CMD ${CMAKE_COMMAND} -E env)
if (APPLE AND CMAKE_OSX_DEPLOYMENT_TARGET)
    list(APPEND _RS_ENV_CMD "MACOSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}")
endif ()

# ============================================================
# Track Rust source inputs
# ============================================================
file(GLOB_RECURSE RS_SRC CONFIGURE_DEPENDS
    "${RUST_DIR}/src/*.rs"
    "${RUST_DIR}/build.py"
    "${RUST_DIR}/cargo_paths.py"
    "${RUST_DIR}/scripts/*.py"
    "${RUST_DIR}/build.rs"
    "${RUST_DIR}/Cargo.toml"
    "${RUST_DIR}/Cargo.lock"
    "${RS_HEADER}"
    "${RUST_DIR}/c-wrapper/*.c"
    "${RUST_DIR}/c-wrapper/*.h"
    "${RUST_DIR}/c-wrapper/*.hpp"
)

# JSON catalogs and proc-macro sources affect generated identities and shapes
# just as much as src/*.rs. Cargo's own rerun directives are insufficient if
# Ninja never invokes Cargo after these files change.
file(GLOB _RS_DEFAULT_SCHEMA CONFIGURE_DEPENDS "${RUST_DIR}/telemetry_config.json")
file(GLOB_RECURSE _RS_MACRO_INPUTS CONFIGURE_DEPENDS "${RUST_DIR}/sedsnet_macros/src/*.rs")
list(APPEND RS_SRC ${_RS_DEFAULT_SCHEMA} ${_RS_MACRO_INPUTS})
if(NOT SEDSNET_SCHEMA_PATH STREQUAL "")
    get_filename_component(_RS_SELECTED_SCHEMA "${SEDSNET_SCHEMA_PATH}" ABSOLUTE BASE_DIR "${RUST_DIR}")
    if(NOT EXISTS "${_RS_SELECTED_SCHEMA}")
        message(FATAL_ERROR "SEDSNET_SCHEMA_PATH does not exist: ${_RS_SELECTED_SCHEMA}")
    endif()
    list(APPEND RS_SRC "${_RS_SELECTED_SCHEMA}")
endif()

if (SEDSNET_FORCE_RELEASE)
    set(RS_BUILD_OUTPUTS "${RS_LIB_REL}")
else ()
    set(RS_BUILD_OUTPUTS "${RS_LIB_DBG}" "${RS_LIB_REL}")
endif ()

# ============================================================
# Main build rule
# ============================================================
add_custom_command(
    OUTPUT ${RS_BUILD_OUTPUTS}
    COMMAND ${_RS_ENV_CMD} "${PYTHON_EXECUTABLE}" build.py ${RS_ARGS_BOOTSTRAP}
    WORKING_DIRECTORY "${RUST_DIR}"
    DEPENDS ${RS_SRC}
    COMMENT "Building sedsnet (${SEDSNET_ACTIVE_PROFILE}) ${RS_ARGS_STR}"
    USES_TERMINAL
    VERBATIM
)

add_custom_target(sedsnet_build
    DEPENDS ${RS_BUILD_OUTPUTS}
)

# ============================================================
# Import library for C/C++
# ============================================================
add_library(sedsnet ${RS_IMPORTED_KIND} IMPORTED GLOBAL)
set_target_properties(sedsnet PROPERTIES
    IMPORTED_LOCATION "${RS_LIB_DBG}"
    IMPORTED_LOCATION_DEBUG "${RS_LIB_DBG}"
    IMPORTED_LOCATION_RELEASE "${RS_LIB_REL}"
    INTERFACE_INCLUDE_DIRECTORIES "${RS_INCLUDE}"
)
if (SEDSNET_COMPACT_PACKET_STORE OR SEDSNET_COMPACT_PACKET_COMPRESSION)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_COMPACT_PACKET_STORE=1)
endif ()

if (SEDSNET_LATEST_VALUE_EGRESS)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_LATEST_VALUE_EGRESS=1)
endif ()
# Host builds use the default Cargo features, which include `compact-bundle`.
if (SEDSNET_COMPACT_BUNDLE OR NOT SEDSNET_EMBEDDED_BUILD)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_COMPACT_BUNDLE=1)
endif ()
if (SEDSNET_BATCH_DELTA OR SEDSNET_BATCH_ZSTD)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_BATCH_DELTA=1)
endif ()
if (SEDSNET_ZSTD_WORKSPACE)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_ZSTD_WORKSPACE=1)
endif ()
# Cargo features `embedded`, `batch-delta` and `zstd-workspace` imply
# `honest-codec-caps`.
if (SEDSNET_HONEST_CODEC_CAPS OR SEDSNET_EMBEDDED_BUILD OR SEDSNET_ZSTD_WORKSPACE
        OR SEDSNET_BATCH_DELTA OR SEDSNET_BATCH_ZSTD)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_HONEST_CODEC_CAPS=1)
endif ()
if (SEDSNET_PQ_SYMMETRIC OR SEDSNET_PQ_KEM OR SEDSNET_PQ_DSA OR SEDSNET_PQ_DSA_VERIFY
        OR SEDSNET_PQ_SLH_VERIFY OR SEDSNET_CRYPTO_HW_HASH OR SEDSNET_CRYPTO_HW_AES)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_PQ=1)
endif ()
if (SEDSNET_CRYPTO_HW_HASH)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_CRYPTO_HW_HASH=1)
endif ()
if (SEDSNET_CRYPTO_HW_AES)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_CRYPTO_HW_AES=1)
endif ()
# Host builds use the default Cargo features, which include `fec`.
if (SEDSNET_FEC OR SEDSNET_FEC_XOR OR NOT SEDSNET_EMBEDDED_BUILD)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_FEC=1 SEDS_ENABLE_FEC_DECODE=1)
elseif (SEDSNET_FEC_DECODE_XOR)
    target_compile_definitions(sedsnet INTERFACE SEDS_ENABLE_FEC_DECODE=1)
endif ()

add_dependencies(sedsnet sedsnet_build)

# Security flags for embedded
# Rust-only standalone builds have no enabled C compiler to probe.
if (CMAKE_C_COMPILER_LOADED)
    include(CheckLinkerFlag)
    include(CheckCCompilerFlag)
    check_linker_flag(C "-Wl,-z,noexecstack" HAVE_LD_NOEXECSTACK)
    check_c_compiler_flag("-Wa,--noexecstack" HAVE_AS_NOEXECSTACK)
endif ()

if (SEDSNET_EMBEDDED_BUILD)
    # Assembler flags in C/C++ LTO metadata trigger lto-wrapper warnings.
    target_compile_options(sedsnet INTERFACE "$<$<COMPILE_LANGUAGE:ASM>:-Wa,--noexecstack>")
    target_link_options(sedsnet INTERFACE -Wl,-z,noexecstack)
endif ()

# Optimize
add_compile_options(-ffunction-sections -fdata-sections -Os)
add_link_options(-Wl,--gc-sections -Wl,--icf=all)

add_library(sedsnet::sedsnet ALIAS sedsnet)

if (SEDSNET_ENABLE_C_WRAPPER)
    add_library(sedsnet_c_wrapper STATIC
        "${RUST_DIR}/c-wrapper/sedsnet_c_wrapper.c"
    )
    target_include_directories(sedsnet_c_wrapper PUBLIC
        "${RUST_DIR}/c-wrapper"
    )
    target_link_libraries(sedsnet_c_wrapper PUBLIC sedsnet)
    add_dependencies(sedsnet_c_wrapper sedsnet_build)
    add_library(sedsnet::c_wrapper ALIAS sedsnet_c_wrapper)
endif ()

if (SEDSNET_ENABLE_CPP_WRAPPER)
    add_library(sedsnet_cpp_wrapper INTERFACE)
    target_include_directories(sedsnet_cpp_wrapper INTERFACE
        "${RUST_DIR}/c-wrapper"
    )
    target_link_libraries(sedsnet_cpp_wrapper INTERFACE sedsnet)
    add_dependencies(sedsnet_cpp_wrapper sedsnet_build)
    add_library(sedsnet::cpp_wrapper ALIAS sedsnet_cpp_wrapper)
endif ()

if (NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(SEDSNET_LIB_DEBUG "${RS_LIB_DBG}" PARENT_SCOPE)
    set(SEDSNET_LIB_RELEASE "${RS_LIB_REL}" PARENT_SCOPE)
    set(SEDSNET_STATIC_LIB_DEBUG "${RS_STATIC_LIB_DBG}" PARENT_SCOPE)
    set(SEDSNET_STATIC_LIB_RELEASE "${RS_STATIC_LIB_REL}" PARENT_SCOPE)
    set(SEDSNET_SHARED_LIB_DEBUG "${RS_SHARED_LIB_DBG}" PARENT_SCOPE)
    set(SEDSNET_SHARED_LIB_RELEASE "${RS_SHARED_LIB_REL}" PARENT_SCOPE)
    set(SEDSNET_INCLUDE_DIR "${RS_INCLUDE}" PARENT_SCOPE)
    set(SEDSNET_C_WRAPPER_INCLUDE_DIR "${RUST_DIR}/c-wrapper" PARENT_SCOPE)
endif ()

message(STATUS "sedsnet include dir: ${RS_INCLUDE}")
message(STATUS "sedsnet debug lib:  ${RS_LIB_DBG}")
message(STATUS "sedsnet release lib:${RS_LIB_REL}")
if (SEDSNET_LINK_DYNAMIC)
    set(_SEDSNET_LINK_MODE "dynamic")
else ()
    set(_SEDSNET_LINK_MODE "static")
endif ()
message(STATUS "sedsnet link mode: ${_SEDSNET_LINK_MODE}")
message(STATUS "sedsnet C wrapper target: ${SEDSNET_ENABLE_C_WRAPPER}")
message(STATUS "sedsnet C++ wrapper target: ${SEDSNET_ENABLE_CPP_WRAPPER}")
message(STATUS "sedsnet build args: ${RS_ARGS_STR}")
