# Official BLAKE3 C reference implementation (Apache-2.0, vendored verbatim
# from BLAKE3-team/BLAKE3 c/). x86 assembly variants are omitted on non-x86.
set(BLAKE3_SOURCES c/blake3.c c/blake3_dispatch.c c/blake3_portable.c)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    list(APPEND BLAKE3_SOURCES c/blake3_neon.c)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "(x86_64|AMD64)")
    enable_language(ASM)
    list(APPEND BLAKE3_SOURCES
        c/blake3_sse2_x86-64_unix.S c/blake3_sse41_x86-64_unix.S
        c/blake3_avx2_x86-64_unix.S c/blake3_avx512_x86-64_unix.S)
endif()

add_library(kerlico-blake3 STATIC ${BLAKE3_SOURCES})
target_include_directories(kerlico-blake3 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/c)
set_source_files_properties(${BLAKE3_SOURCES} PROPERTIES LANGUAGE C)
