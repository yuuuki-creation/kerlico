add_library(kerlico-ipstack STATIC
  ip_stack.cpp
)
target_include_directories(kerlico-ipstack PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(kerlico-ipstack PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
target_link_libraries(kerlico-ipstack PUBLIC kerlico-outbound PRIVATE kerlico-crypto)
