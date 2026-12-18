add_library(kerlico-openvpn STATIC
  openvpn.cpp
)
target_include_directories(kerlico-openvpn PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(openvpn_tests tests/openvpn.cpp)
target_link_libraries(openvpn_tests PRIVATE kerlico-openvpn)
add_test(NAME openvpn COMMAND openvpn_tests)
