/*
 * shake_fips202.c
 *
 * SHAKE256 API surface required by SPHINCS+ shake-128f, built on top of
 * the user's keccak_f1600() permutation. Equivalent to the corresponding
 * pieces of ref/fips202.c, but rewritten so the only primitive it touches
 * is `keccak_f1600` (and the trivial uint64_t cast into the user's
 * `keccak_absorb_block_t`).
 *
 * Conventions:
 *   - The Keccak state is a plain `uint64_t s[25]` in little-endian lane order.
 *   - The incremental state adds one extra word `s[25]` used as a position
 *     counter; this mirrors the API expected by hash_shake.c so we don't have
 *     to touch any of the SPHINCS+ source files.
 */

#include "fips202.h"
#include "shake_engine.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Internal helper: run keccak-f[1600] on a raw 25-lane state.        */
/* The user's `keccak_absorb_block_t` is a one-field struct holding   */
/* exactly `uint64_t words[25]`, so casting a `uint64_t *` into a     */
/* pointer-to-struct is layout-compatible and safe.                   */
/* ------------------------------------------------------------------ */
static void permute(uint64_t s[25])
{
    keccak_f1600((keccak_absorb_block_t *)s);
}

/* ================================================================== */
/* SHAKE256 -- incremental                                            */
/* ================================================================== */

static void keccak_inc_init(uint64_t *s_inc)
{
    for (size_t i = 0; i < 25; ++i) {
        s_inc[i] = 0;
    }
    s_inc[25] = 0;
}

/*
 * Incremental absorb. `s_inc[25]` tracks how many bytes of the current
 * rate-block have already been XORed in. Once it would reach `r`, we
 * permute and reset the counter to 0.
 */
static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r,
                              const uint8_t *m, size_t mlen)
{
    /* Drain whole blocks first. */
    while (mlen + s_inc[25] >= r) {
        for (size_t i = 0; i < r - s_inc[25]; i++) {
            s_inc[(s_inc[25] + i) >> 3] ^=
                (uint64_t)m[i] << (8 * ((s_inc[25] + i) & 0x07));
        }
        mlen -= (size_t)(r - s_inc[25]);
        m   += r - s_inc[25];
        s_inc[25] = 0;
        permute(s_inc);
    }

    /* Absorb whatever's left into the current block; do NOT permute. */
    for (size_t i = 0; i < mlen; i++) {
        s_inc[(s_inc[25] + i) >> 3] ^=
            (uint64_t)m[i] << (8 * ((s_inc[25] + i) & 0x07));
    }
    s_inc[25] += mlen;
}

/*
 * Finalize: write the SHAKE domain-separator byte (0x1F) at the current
 * absorb position, set the high bit of the last rate-byte (0x80), and
 * reset the counter so the next call repurposes it as a squeeze cursor.
 */
static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)
{
    s_inc[s_inc[25] >> 3]  ^= (uint64_t)p << (8 * (s_inc[25] & 0x07));
    s_inc[(r - 1) >> 3]    ^= (uint64_t)128 << (8 * ((r - 1) & 0x07));
    s_inc[25] = 0;
}

/*
 * Incremental squeeze. After finalize, `s_inc[25] == 0` so the very first
 * call permutes once and then emits up to `r` bytes; subsequent calls reuse
 * any leftover bytes in the current block before permuting again.
 */
static void keccak_inc_squeeze(uint8_t *h, size_t outlen,
                               uint64_t *s_inc, uint32_t r)
{
    size_t i;

    /* Consume bytes still sitting in the current block. */
    for (i = 0; i < outlen && i < s_inc[25]; i++) {
        h[i] = (uint8_t)(s_inc[(r - s_inc[25] + i) >> 3]
                         >> (8 * ((r - s_inc[25] + i) & 0x07)));
    }
    h        += i;
    outlen   -= i;
    s_inc[25] -= i;

    /* Permute as many times as needed for the remaining output. */
    while (outlen > 0) {
        permute(s_inc);
        for (i = 0; i < outlen && i < r; i++) {
            h[i] = (uint8_t)(s_inc[i >> 3] >> (8 * (i & 0x07)));
        }
        h        += i;
        outlen   -= i;
        s_inc[25] = r - i;
    }
}

void shake256_inc_init(uint64_t *s_inc)
{
    keccak_inc_init(s_inc);
}

void shake256_inc_absorb(uint64_t *s_inc, const uint8_t *input, size_t inlen)
{
    keccak_inc_absorb(s_inc, SHAKE256_RATE, input, inlen);
}

void shake256_inc_finalize(uint64_t *s_inc)
{
    keccak_inc_finalize(s_inc, SHAKE256_RATE, 0x1F);
}

void shake256_inc_squeeze(uint8_t *output, size_t outlen, uint64_t *s_inc)
{
    keccak_inc_squeeze(output, outlen, s_inc, SHAKE256_RATE);
}

/* ================================================================== */
/* SHAKE256 -- one-shot                                               */
/* ================================================================== */

/*
 * One-shot SHAKE256. Implemented as the obvious composition
 *   init -> absorb -> finalize -> squeeze
 * on top of the incremental API above, so there is exactly one place
 * that handles padding/domain separation.
 */
void shake256(uint8_t *output, size_t outlen,
              const uint8_t *input, size_t inlen)
{
    uint64_t s_inc[26];

    shake256_inc_init(s_inc);
    shake256_inc_absorb(s_inc, input, inlen);
    shake256_inc_finalize(s_inc);
    shake256_inc_squeeze(output, outlen, s_inc);
}
