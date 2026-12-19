cmake_minimum_required(VERSION 3.20)
project(kerlico LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

add_compile_options(-Wall -Wextra -Wno-unused-parameter)

enable_testing()

string(REPLACE "-DNDEBUG" "" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
string(REPLACE "-DNDEBUG" "" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

include(cmake/BuildBoringSSL.cmake)
kerlico_build_boringssl()

include(cmake/BuildLsquic.cmake)
kerlico_build_lsquic()

add_subdirectory(third_party/blake3)

add_subdirectory(src)
add_subdirectory(src/protocols/ss2022)
add_subdirectory(src/protocols/anytls)
add_subdirectory(src/protocols/mieru)
add_subdirectory(src/protocols/hy2)
add_subdirectory(src/protocols/vless)
add_subdirectory(src/protocols/ip_stack)
add_subdirectory(src/protocols/wg)
add_subdirectory(src/protocols/openvpn)
