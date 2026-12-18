add_library(kerlico-wg STATIC
  wg.cpp
)
target_include_directories(kerlico-wg PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(kerlico-wg PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
target_link_libraries(kerlico-wg PRIVATE kerlico-crypto)

add_executable(wg_tests tests/wg.cpp)
target_link_libraries(wg_tests PRIVATE kerlico-wg kerlico-crypto)
add_test(NAME wg COMMAND wg_tests)
