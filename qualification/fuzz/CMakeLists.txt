cmake_minimum_required(VERSION 4.0)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
  message(FATAL_ERROR "Choose a build directory, for example: cmake -S qualification/fuzz -B qualification/build/fuzz")
endif()

# A standalone build cannot inherit the root presets, so their toolchain and vcpkg settings are repeated here.
# Every value is a cache default, so -D on the command line replaces it.
get_filename_component(nexora_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(overlay_ports "$ENV{HOME}/.local/trunkszi/vcpkg")
if(NOT "$ENV{VCPKG_OVERLAY_PORTS}" STREQUAL "")
  set(overlay_ports "$ENV{VCPKG_OVERLAY_PORTS}")
endif()
set(NEXORA_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "Compiler SDK, which must provide libFuzzer")
set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "")
# The sanitizer triplets build only the release configuration.
set(CMAKE_MAP_IMPORTED_CONFIG_DEBUG "Release;None;" CACHE STRING "")
set(CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO "Release;None;" CACHE STRING "")
set(CMAKE_CXX_SCAN_FOR_MODULES OFF CACHE BOOL "")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL "")
set(CMAKE_TOOLCHAIN_FILE "$ENV{HOME}/.vcpkg/scripts/buildsystems/vcpkg.cmake" CACHE FILEPATH "")
set(VCPKG_CHAINLOAD_TOOLCHAIN_FILE "${nexora_root}/cmake/toolchain/${NEXORA_TOOLCHAIN_NAME}.cmake" CACHE FILEPATH "")
set(VCPKG_TARGET_TRIPLET "x64-linux-${NEXORA_TOOLCHAIN_NAME}-asan" CACHE STRING "")
set(VCPKG_HOST_TRIPLET "x64-linux-gcc-glibc" CACHE STRING "")
set(VCPKG_MANIFEST_DIR "${nexora_root}" CACHE PATH "")
set(VCPKG_INSTALLED_DIR "${CMAKE_BINARY_DIR}/vcpkg_installed" CACHE PATH "")
set(VCPKG_INSTALL_OPTIONS "--no-print-usage" CACHE STRING "")
set(VCPKG_OVERLAY_PORTS "${overlay_ports}" CACHE STRING "")
set(VCPKG_OVERLAY_TRIPLETS "${nexora_root}/cmake/triplets" CACHE STRING "")
# The ports need the CMake on PATH, because the copy bundled with vcpkg is too old for them.
set(ENV{VCPKG_FORCE_SYSTEM_BINARIES} 1)
if("$ENV{VCPKG_MAX_CONCURRENCY}" STREQUAL "")
  set(ENV{VCPKG_MAX_CONCURRENCY} 3)
endif()

project(nexora_qualification_fuzz DESCRIPTION "libFuzzer targets for the nexora decoders" LANGUAGES CXX)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "libFuzzer targets require Clang")
endif()

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
find_program(NEXORA_CCACHE ccache)
if(NEXORA_CCACHE)
  set(CMAKE_CXX_COMPILER_LAUNCHER "${NEXORA_CCACHE}")
endif()

# Every target links AddressSanitizer and UndefinedBehaviorSanitizer with -fno-sanitize-recover=all.
set(NEXORA_ENABLE_SANITIZERS ON CACHE BOOL "" FORCE)
foreach(option IN ITEMS NEXORA_BUILD_TESTS NEXORA_BUILD_EXAMPLES NEXORA_BUILD_BENCHES NEXORA_BUILD_TOOLS NEXORA_INSTALL_PACKAGE)
  set(${option} OFF CACHE BOOL "" FORCE)
endforeach()
# The parent imports its packages in its own directory scope, which targets here cannot see.
set(CMAKE_FIND_PACKAGE_TARGETS_GLOBAL ON)
add_subdirectory(../.. nexora_core EXCLUDE_FROM_ALL)

foreach(target IN ITEMS fuzz_http1 fuzz_hpack fuzz_h2_connection fuzz_ws_codec fuzz_tls_session fuzz_uri_headers)
  add_executable(${target} ${target}.cc)
  nexora_configure_internal(${target})
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../bins")
  target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
endforeach()
