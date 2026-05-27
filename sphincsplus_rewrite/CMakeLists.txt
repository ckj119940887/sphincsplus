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

# ---------------------------------------------------------------------------
# Monolithic FORS rewrite: 11 helpers (copy_keypair_addr / set_type /
# set_tree_height / set_tree_index / prf_addr / thash / message_to_indices /
# fors_gen_sk / fors_gen_leafx1 / treehashx1 / fors_sign) all inlined into
# ONE big function `mono_fors_sign`, with no spx_ctx / leaf_info structs.
#
# The file fors_monolithic.c includes its own test main() that runs three
# cases against the original fors_sign and verifies byte-for-byte equality.
# ---------------------------------------------------------------------------

add_executable(test_fors_monolithic
    standalone_fors/fors_monolithic.c
)
target_include_directories(test_fors_monolithic PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/standalone_fors
)
target_link_libraries(test_fors_monolithic PRIVATE sphincsplus)

# ---------------------------------------------------------------------------
# Monolithic Hypertree rewrite: the 22-layer for-loop from sign.c, along with
# merkle_sign / chain_lengths / wots_gen_leafx1 / treehashx1 / prf_addr / thash /
# all the address.c setters, ALL inlined into one big function
# `mono_hypertree_sign`. No spx_ctx, no struct leaf_info_x1.
#
# The file standalone_hypertree/hypertree_monolithic.c includes both the
# monolithic function and a reference implementation (using merkle_sign etc.)
# in its own test main(), so byte-for-byte equivalence can be verified directly.
# ---------------------------------------------------------------------------

add_executable(test_hypertree_monolithic
    standalone_hypertree/hypertree_monolithic.c
)
target_include_directories(test_hypertree_monolithic PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/standalone_hypertree
)
target_link_libraries(test_hypertree_monolithic PRIVATE sphincsplus)

# ---------------------------------------------------------------------------
# SIMD version of FORS: 4-way parallel SHAKE256 via AVX2 Keccak4x.
#
# Builds the 4-way Keccak permutation from the sibling shake-avx2/ directory
# (../shake-avx2/keccak4x/) into a small helper library, then links the test
# binary against it. Requires AVX2 + BMI1/2 (most x86_64 CPUs since 2013).
# ---------------------------------------------------------------------------

set(KECCAK4X_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../shake-avx2/keccak4x)

if(EXISTS ${KECCAK4X_DIR}/KeccakP-1600-times4-SIMD256.c)
    add_library(keccak4x STATIC
        ${KECCAK4X_DIR}/KeccakP-1600-times4-SIMD256.c
    )
    target_include_directories(keccak4x PUBLIC ${KECCAK4X_DIR})
    target_compile_options(keccak4x PRIVATE -mavx2 -mbmi -mbmi2)

    add_executable(test_fors_simd
        standalone_fors/fors_simd.c
    )
    target_compile_options(test_fors_simd PRIVATE -mavx2 -mbmi -mbmi2)
    target_link_libraries(test_fors_simd PRIVATE sphincsplus keccak4x)
else()
    message(STATUS "shake-avx2/keccak4x not found, skipping test_fors_simd")
endif()
