# ---------------------------------------------------------------------------
# sphincsplus_rewrite
#
# A CLion-friendly rewrite of the SPHINCS+ reference implementation that
# routes ALL Keccak / SHAKE work through the user-supplied Keccak engine
# (`src/shake_engine.c`, ported from
# sphincsplus_acc/src/main/resources/shake.c).
#
# Parameter set is fixed to `sphincs-shake-128f` and the thash variant is
# `simple` (the variant standardized as FIPS-205 / SLH-DSA). To switch sets,
# change include/params.h and (if needed) swap thash_shake_simple.c for
# thash_shake_robust.c in the SOURCES list below.
# ---------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.16)
project(sphincsplus_rewrite C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Sensible defaults; mirror ref/Makefile but drop -Wconversion (the ref code
# has a handful of intentional narrowing casts that would otherwise spam).
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(
    -Wall -Wextra -Wpedantic
    -Wmissing-prototypes
)

# ---------------------------------------------------------------------------
# Library: everything except the demo entry points
# ---------------------------------------------------------------------------

set(SPX_SOURCES
    # User-supplied Keccak engine + FIPS-202 shim
    src/shake_engine.c
    src/shake_fips202.c

    # SPHINCS+ ref sources, used unmodified
    src/address.c
    src/utils.c
    src/utilsx1.c
    src/wots.c
    src/wotsx1.c
    src/fors.c
    src/merkle.c
    src/sign.c
    src/hash_shake.c
    src/thash_shake_simple.c
    src/randombytes.c
)

add_library(sphincsplus STATIC ${SPX_SOURCES})
target_include_directories(sphincsplus PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# ---------------------------------------------------------------------------
# Demo executable
# ---------------------------------------------------------------------------

add_executable(spx_demo apps/demo.c)
target_link_libraries(spx_demo PRIVATE sphincsplus)
