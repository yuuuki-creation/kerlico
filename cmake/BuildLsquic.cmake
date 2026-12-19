# Builds vendored lsquic (plus ls-qpack/ls-hpack) once into the build tree
# against our BoringSSL, exposing liblsquic.a as the imported target
# kerlico-quic.
function(kerlico_build_lsquic)
    set(LSQ_SRC "${CMAKE_SOURCE_DIR}/third_party/lsquic")
    set(LSQ_OUT "${CMAKE_BINARY_DIR}/third_party/lsquic")
    set(BSSL "${CMAKE_BINARY_DIR}/third_party/boringssl")
    if(NOT EXISTS "${LSQ_OUT}/src/liblsquic/liblsquic.a")
        execute_process(COMMAND ${CMAKE_COMMAND} -E make_directory "${LSQ_OUT}")
        set(KERLICO_LSQ_ARGS
            -DCMAKE_BUILD_TYPE=Release
            -DBORINGSSL_INCLUDE=${CMAKE_SOURCE_DIR}/third_party/boringssl/include
            -DBORINGSSL_DIR=${BSSL}
            -DBORINGSSL_LIB=${BSSL}
            -DLIBSSL_LIB_ssl=${BSSL}/libssl.a
            -DLIBSSL_LIB_crypto=${BSSL}/libcrypto.a
            -DLSQUIC_LIBSSL=BORINGSSL
            -DLSQUIC_BIN=OFF
            -DCMAKE_C_FLAGS=-Wno-unused-command-line-argument)
        if(CMAKE_TOOLCHAIN_FILE)
            list(APPEND KERLICO_LSQ_ARGS "-DCMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
        endif()
        execute_process(
            COMMAND ${CMAKE_COMMAND} ${LSQ_SRC} ${KERLICO_LSQ_ARGS}
            WORKING_DIRECTORY "${LSQ_OUT}"
            RESULT_VARIABLE configured)
        if(NOT configured EQUAL 0)
            message(FATAL_ERROR "lsquic configure failed")
        endif()
        execute_process(
            COMMAND ${CMAKE_COMMAND} --build "${LSQ_OUT}" -j8
            RESULT_VARIABLE built)
        if(NOT built EQUAL 0)
            message(FATAL_ERROR "lsquic build failed")
        endif()
    endif()
    add_library(kerlico-quic STATIC IMPORTED)
    set_target_properties(kerlico-quic PROPERTIES
        IMPORTED_LOCATION "${LSQ_OUT}/src/liblsquic/liblsquic.a"
        INTERFACE_LINK_LIBRARIES "kerlico-ssl;kerlico-crypto;z")
endfunction()
