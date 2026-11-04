cmake_minimum_required(VERSION 3.16)
project(FybObfuscation VERSION 2.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(fyb_lib STATIC
    src/core/mem_guard.cpp
    src/core/anti_debug.cpp
    src/core/peb_import.cpp
    src/crypto/stream_cipher.cpp
    src/crypto/key_ratchet.cpp
    src/crypto/entropy_shaper.cpp
    src/vault/secret_store.cpp
    src/vault/asset_pack.cpp
    src/pe/pe_hardener.cpp
)

target_include_directories(fyb_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
set_target_properties(fyb_lib PROPERTIES OUTPUT_NAME "fyb")

add_executable(fyb_cli src/cli/main.cpp)
target_link_libraries(fyb_cli PRIVATE fyb_lib)
set_target_properties(fyb_cli PROPERTIES OUTPUT_NAME "fyb")

add_executable(sdk_demo examples/sdk_demo.cpp)
target_link_libraries(sdk_demo PRIVATE fyb_lib)

add_executable(license_guard_demo examples/license_guard_demo.cpp)
target_link_libraries(license_guard_demo PRIVATE fyb_lib)

