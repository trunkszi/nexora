cmake_minimum_required(VERSION 4.0)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
  message(FATAL_ERROR "Choose a build directory, for example: cmake -S qualification -B qualification/build/clang-release")
endif()

# A standalone build cannot inherit the root presets, so their toolchain and vcpkg settings are repeated here.
# Every value is a cache default, so -D on the command line replaces it.
set(NEXORA_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "Compiler SDK: clang-glibc or gcc-glibc")
option(NEXORA_ENABLE_SANITIZERS "Enable ASan and UBSan" OFF)
option(NEXORA_QUALIFICATION_ENABLE_TSAN "Enable ThreadSanitizer" OFF)
if(NOT NEXORA_TOOLCHAIN_NAME MATCHES "^(clang|gcc)-glibc$")
  message(FATAL_ERROR "Unsupported NEXORA_TOOLCHAIN_NAME: ${NEXORA_TOOLCHAIN_NAME}")
endif()
if(NEXORA_ENABLE_SANITIZERS AND NEXORA_QUALIFICATION_ENABLE_TSAN)
  message(FATAL_ERROR "ThreadSanitizer cannot be combined with AddressSanitizer")
endif()

set(triplet "x64-linux-${NEXORA_TOOLCHAIN_NAME}")
if(NEXORA_ENABLE_SANITIZERS)
  string(APPEND triplet "-asan")
  # The sanitizer triplets build only the release configuration.
  set(CMAKE_MAP_IMPORTED_CONFIG_DEBUG "Release;None;" CACHE STRING "")
  set(CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO "Release;None;" CACHE STRING "")
endif()
set(overlay_ports "$ENV{HOME}/.local/trunkszi/vcpkg")
if(NOT "$ENV{VCPKG_OVERLAY_PORTS}" STREQUAL "")
  set(overlay_ports "$ENV{VCPKG_OVERLAY_PORTS}")
endif()
set(CMAKE_BUILD_TYPE "Release" CACHE STRING "")
set(CMAKE_CXX_SCAN_FOR_MODULES OFF CACHE BOOL "")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL "")
set(CMAKE_TOOLCHAIN_FILE "$ENV{HOME}/.vcpkg/scripts/buildsystems/vcpkg.cmake" CACHE FILEPATH "")
set(VCPKG_CHAINLOAD_TOOLCHAIN_FILE
  "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/toolchain/${NEXORA_TOOLCHAIN_NAME}.cmake" CACHE FILEPATH "")
set(VCPKG_TARGET_TRIPLET "${triplet}" CACHE STRING "")
set(VCPKG_HOST_TRIPLET "x64-linux-gcc-glibc" CACHE STRING "")
set(VCPKG_MANIFEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "")
set(VCPKG_INSTALLED_DIR "${CMAKE_BINARY_DIR}/vcpkg_installed" CACHE PATH "")
set(VCPKG_INSTALL_OPTIONS "--no-print-usage" CACHE STRING "")
set(VCPKG_OVERLAY_PORTS "${overlay_ports}" CACHE STRING "")
set(VCPKG_OVERLAY_TRIPLETS "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/triplets" CACHE STRING "")
# The ports need the CMake on PATH, because the copy bundled with vcpkg is too old for them.
set(ENV{VCPKG_FORCE_SYSTEM_BINARIES} 1)
if("$ENV{VCPKG_MAX_CONCURRENCY}" STREQUAL "")
  set(ENV{VCPKG_MAX_CONCURRENCY} 3)
endif()

project(nexora_qualification DESCRIPTION "Qualification programs for nexora" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
find_program(NEXORA_CCACHE ccache)
if(NEXORA_CCACHE)
  set(CMAKE_CXX_COMPILER_LAUNCHER "${NEXORA_CCACHE}")
endif()

if(NEXORA_QUALIFICATION_ENABLE_TSAN)
  # These options also cover the code that comes from headers. The vcpkg libraries stay uninstrumented.
  add_compile_options(-fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
endif()

foreach(option IN ITEMS NEXORA_BUILD_TESTS NEXORA_BUILD_EXAMPLES NEXORA_BUILD_BENCHES NEXORA_INSTALL_PACKAGE)
  set(${option} OFF CACHE BOOL "" FORCE)
endforeach()
# This provides nexora_probes for the inspection of generated code.
set(NEXORA_BUILD_TOOLS ON CACHE BOOL "" FORCE)
# The parent imports its packages in its own directory scope, which targets here cannot see.
set(CMAKE_FIND_PACKAGE_TARGETS_GLOBAL ON)
add_subdirectory(.. nexora_core EXCLUDE_FROM_ALL)
find_package(Threads REQUIRED)

# This glob only makes a build configure again after a driver appears.
file(GLOB_RECURSE driver_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/bins/*.cc")

function(nexora_configure_driver target)
  nexora_configure_internal(${target})
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/bins")
  target_link_libraries(${target} PRIVATE Threads::Threads)
endfunction()

foreach(driver IN ITEMS h2_server ws_server ws_client hpack_driver http1_garden_driver tls_driver)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bins/proto_tls_detail/${driver}.cc")
    add_executable(${driver} "bins/proto_tls_detail/${driver}.cc")
    nexora_configure_driver(${driver})
  endif()
endforeach()
foreach(driver IN ITEMS proactor_chaos_driver equiv_oom_driver gateway_resilience_driver bench_soak_driver)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bins/${driver}.cc")
    add_executable(${driver} "bins/${driver}.cc")
    nexora_configure_driver(${driver})
  endif()
endforeach()
