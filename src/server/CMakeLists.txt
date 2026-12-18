add_library(kerlico-server STATIC
  config.cpp
  server.cpp
  dns.cpp
)
target_link_libraries(kerlico-server PUBLIC kerlico-core kerlico-outbound kerlico-inbound
  PRIVATE kerlico-ss2022 kerlico-anytls kerlico-mieru kerlico-hy2 kerlico-vless)
target_include_directories(kerlico-server PUBLIC ${CMAKE_SOURCE_DIR}/third_party)

add_executable(config_tests tests/config.cpp)
target_link_libraries(config_tests PRIVATE kerlico-server)
add_test(NAME config COMMAND config_tests)

add_executable(server_tests tests/server.cpp)
target_link_libraries(server_tests PRIVATE kerlico-server kerlico-inbound)
add_test(NAME server COMMAND server_tests)

add_executable(dns_tests tests/dns.cpp)
target_link_libraries(dns_tests PRIVATE kerlico-server)
add_test(NAME dns COMMAND dns_tests)
