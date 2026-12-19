add_library(kerlico-openvpn STATIC
  openvpn.cpp
  inbound.cpp
)
target_include_directories(kerlico-openvpn PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(kerlico-openvpn PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
target_link_libraries(kerlico-openvpn PUBLIC kerlico-outbound kerlico-ipstack PRIVATE kerlico-ssl kerlico-crypto)

add_executable(openvpn_tests tests/openvpn.cpp)
target_link_libraries(openvpn_tests PRIVATE kerlico-openvpn kerlico-ssl kerlico-crypto)
add_test(NAME openvpn COMMAND openvpn_tests)

add_executable(openvpn_inbound_tests tests/inbound.cpp)
target_link_libraries(openvpn_inbound_tests PRIVATE kerlico-openvpn kerlico-ssl kerlico-crypto)
add_test(NAME openvpn_inbound COMMAND openvpn_inbound_tests)
