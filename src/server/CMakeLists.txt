add_library(kerlico-server STATIC
  api.cpp
  config.cpp
  server.cpp
)
target_link_libraries(kerlico-server PUBLIC kerlico-dns kerlico-outbound kerlico-inbound
  PRIVATE kerlico-ss2022 kerlico-anytls kerlico-mieru kerlico-hy2 kerlico-vless kerlico-wg kerlico-openvpn kerlico-quic kerlico-ssl kerlico-crypto)
target_include_directories(kerlico-server
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party
  PRIVATE ${CMAKE_SOURCE_DIR}/third_party/lsquic/src/lshpack)

add_executable(kerlico-server-bin main.cpp)
set_target_properties(kerlico-server-bin PROPERTIES OUTPUT_NAME kerlico-server)
target_link_libraries(kerlico-server-bin PRIVATE kerlico-server)

add_executable(config_tests tests/config.cpp)
target_link_libraries(config_tests PRIVATE kerlico-server)
add_test(NAME config COMMAND config_tests)

add_executable(server_tests tests/server.cpp)
target_link_libraries(server_tests PRIVATE kerlico-server kerlico-inbound)
add_test(NAME server COMMAND server_tests)

add_executable(api_tests tests/api.cpp)
target_include_directories(api_tests PRIVATE ${CMAKE_SOURCE_DIR}/third_party/lsquic/src/lshpack)
target_link_libraries(api_tests PRIVATE kerlico-server)
add_test(NAME api COMMAND api_tests)
