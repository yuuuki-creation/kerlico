add_library(kerlico-server STATIC
  config.cpp
)
target_link_libraries(kerlico-server PUBLIC kerlico-core kerlico-outbound)
target_include_directories(kerlico-server PUBLIC ${CMAKE_SOURCE_DIR}/third_party)

add_executable(config_tests tests/config.cpp)
target_link_libraries(config_tests PRIVATE kerlico-server)
add_test(NAME config COMMAND config_tests)
