cmake_minimum_required(VERSION 3.22)
project(c_system_test C)

set(CMAKE_C_STANDARD 11)

if (APPLE AND DEFINED ENV{MACOSX_DEPLOYMENT_TARGET} AND NOT "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    # Keep CMake and Rust on the same deployment target when one is explicitly provided.
    set(CMAKE_OSX_DEPLOYMENT_TARGET "$ENV{MACOSX_DEPLOYMENT_TARGET}" CACHE STRING "" FORCE)
endif ()

# 1) Define the target first
add_executable(c_system_test
        src/main.c
        src/telemetry_sim.c
)

add_executable(c_system_timesync_test
        src/timesync_multinode_test.c
        src/telemetry_sim.c
)

add_executable(c_system_board_topology_timesync_test
        src/board_topology_timesync_test.c
        src/telemetry_sim.c
)

add_executable(c_system_multi_endpoint_topology_test
        src/multi_endpoint_topology_test.c
)

add_executable(c_system_runtime_schema_test
        src/runtime_schema_test.c
)

add_executable(c_system_cross_binding_test
        src/cross_binding_test.c
)

# 2) Local includes (your own headers)
target_include_directories(c_system_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_include_directories(c_system_timesync_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_include_directories(c_system_board_topology_timesync_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_include_directories(c_system_multi_endpoint_topology_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_include_directories(c_system_runtime_schema_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

# 3) Bring in the Rust crate (parent dir) with an explicit build dir
get_filename_component(SEDSNET_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." REALPATH)
set(SEDSNET_DEVICE_IDENTIFIER "SYSTEM_TEST" CACHE STRING "" FORCE)
set(SEDSNET_ENABLE_C_WRAPPER ON CACHE BOOL "" FORCE)
add_subdirectory(
        "${SEDSNET_ROOT}"
        "${CMAKE_CURRENT_BINARY_DIR}/sedsnet-build"
        EXCLUDE_FROM_ALL
)

# 4) Link + add the crate's public headers
target_link_libraries(c_system_test PRIVATE sedsnet::c_wrapper)
target_include_directories(c_system_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
target_link_libraries(c_system_timesync_test PRIVATE sedsnet::c_wrapper)
target_include_directories(c_system_timesync_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
target_link_libraries(c_system_board_topology_timesync_test PRIVATE sedsnet::c_wrapper)
target_include_directories(c_system_board_topology_timesync_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
target_link_libraries(c_system_multi_endpoint_topology_test PRIVATE sedsnet)
target_include_directories(c_system_multi_endpoint_topology_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
target_link_libraries(c_system_runtime_schema_test PRIVATE sedsnet::c_wrapper)
target_include_directories(c_system_runtime_schema_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
target_link_libraries(c_system_cross_binding_test PRIVATE sedsnet)
target_include_directories(c_system_cross_binding_test PRIVATE "${SEDSNET_INCLUDE_DIR}")
# The vectors file is shared with the Rust and Python cross-binding tests.
target_compile_definitions(c_system_cross_binding_test PRIVATE
    SEDSNET_XB_VECTORS="${SEDSNET_ROOT}/tests/fixtures/cross_binding_vectors.txt")

# These are test programs: NDEBUG must never remove their checks or setup calls.
set(_SEDSNET_C_TEST_TARGETS
    c_system_test
    c_system_timesync_test
    c_system_board_topology_timesync_test
    c_system_multi_endpoint_topology_test
    c_system_runtime_schema_test
    c_system_cross_binding_test
)
include(CTest)
foreach(_test IN LISTS _SEDSNET_C_TEST_TARGETS)
    target_include_directories(${_test} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    if(MSVC)
        target_compile_options(${_test} PRIVATE /UNDEBUG)
    else()
        target_compile_options(${_test} PRIVATE -UNDEBUG)
    endif()
    if(BUILD_TESTING)
        add_test(NAME ${_test} COMMAND ${_test})
        set_tests_properties(${_test} PROPERTIES TIMEOUT 180)
    endif()
endforeach()
