/*
 * shake_engine.c
 *
 * Port of the user-supplied Keccak/SHAKE engine from
 *   sphincsplus_acc/src/main/resources/shake.c
 *
 * The original file contained a `main()` driver that exercised the engine
 * via perf_event_open + clock_gettime. That scaffolding was useful for
 * stand-alone benchmarking but is irrelevant to SPHINCS+, so it has been
 * stripped. The mathematical core -- padding, block prep, per-round
 * theta / rho / pi / chi / iota and the keccak_f1600 wrapper -- is byte-for-byte
 * the same code the user wrote, with `static` removed from the small handful
 * of functions that need to be called from the FIPS-202 shim.
 */

#include "shake_engine.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Padding + block prep (FIPS 202 byte-aligned SHAKE padding)         */
/* ------------------------------------------------------------------ */

size_t shake_rate_bytes(my_shake_alg_t alg)
{
    return (alg == MY_SHAKE128) ? 168 : 136;
}

uint8_t *shake_pad_message(my_shake_alg_t alg,
                           const uint8_t *msg, size_t msg_len,
                           size_t *padded_len)
{
    size_t rate;
    size_t rem;
    size_t q;
    uint8_t *out;

    if (msg == NULL || padded_len == NULL) {
        return NULL;
    }

    rate = shake_rate_bytes(alg);
    rem = msg_len % rate;
    q = rate - rem;

    *padded_len = msg_len + q;

    out = (uint8_t *)malloc(*padded_len);
    if (out == NULL) {
        return NULL;
    }

    memset(out, 0, *padded_len);
    memcpy(out, msg, msg_len);

    /* SHAKE domain-separation byte = 0x1F, ending bit = 0x80 */
    if (q == 1) {
        out[msg_len] = 0x9F; /* 0x1F | 0x80, collapsed into the same byte */
    } else {
        out[msg_len] = 0x1F;
        out[*padded_len - 1] = 0x80;
    }

    return out;
}

static uint64_t load64_le(const uint8_t *src)
{
    return ((uint64_t)src[0]      ) |
           ((uint64_t)src[1] <<  8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static void prepare_one_absorb_block(const uint8_t *block,
                                     size_t rate_bytes,
                                     keccak_absorb_block_t *out)
{
    size_t i;
    size_t used_words = rate_bytes / 8;

    memset(out, 0, sizeof(*out));
    for (i = 0; i < used_words; i++) {
        out->words[i] = load64_le(block + i * 8);
    }
}

int shake_split_and_prepare_blocks(my_shake_alg_t alg,
                                   const uint8_t *padded, size_t padded_len,
                                   keccak_absorb_blocks_t *out)
{
    size_t rate;
    size_t block_count;
    size_t i;

    if (padded == NULL || out == NULL) {
        return -1;
    }

    rate = shake_rate_bytes(alg);
    if (padded_len % rate != 0) {
        return -2;
    }

    block_count = padded_len / rate;

    out->rate_bytes = rate;
    out->block_count = block_count;
    out->blocks = (keccak_absorb_block_t *)calloc(block_count, sizeof(keccak_absorb_block_t));
    if (out->blocks == NULL) {
        out->rate_bytes = 0;
        out->block_count = 0;
        return -3;
    }

    for (i = 0; i < block_count; i++) {
        const uint8_t *block_ptr = padded + i * rate;
        prepare_one_absorb_block(block_ptr, rate, &out->blocks[i]);
    }

    return 0;
}

void shake_free_prepared_blocks(keccak_absorb_blocks_t *x)
{
    if (x == NULL) {
        return;
    }
    free(x->blocks);
    x->blocks = NULL;
    x->rate_bytes = 0;
    x->block_count = 0;
}

void keccak_absorb_prepared_block(uint64_t state[25],
                                  const keccak_absorb_block_t *blk)
{
    size_t i;
    for (i = 0; i < 25; i++) {
        state[i] ^= blk->words[i];
    }
}

/* ------------------------------------------------------------------ */
/* Keccak-f[1600] round functions                                     */
/* ------------------------------------------------------------------ */

static uint64_t ROTL(uint64_t x, uint8_t shift)
{
    return (x << shift) | (x >> (64 - shift));
}

static void theta(keccak_absorb_block_t *state)
{
    uint64_t C[5], D[5];

    C[0] = state->words[0] ^ state->words[5] ^ state->words[10] ^ state->words[15] ^ state->words[20];
    C[1] = state->words[1] ^ state->words[6] ^ state->words[11] ^ state->words[16] ^ state->words[21];
    C[2] = state->words[2] ^ state->words[7] ^ state->words[12] ^ state->words[17] ^ state->words[22];
    C[3] = state->words[3] ^ state->words[8] ^ state->words[13] ^ state->words[18] ^ state->words[23];
    C[4] = state->words[4] ^ state->words[9] ^ state->words[14] ^ state->words[19] ^ state->words[24];

    D[0] = C[4] ^ ROTL(C[1], 1);
    D[1] = C[0] ^ ROTL(C[2], 1);
    D[2] = C[1] ^ ROTL(C[3], 1);
    D[3] = C[2] ^ ROTL(C[4], 1);
    D[4] = C[3] ^ ROTL(C[0], 1);

    state->words[ 0] ^= D[0]; state->words[ 1] ^= D[1]; state->words[ 2] ^= D[2]; state->words[ 3] ^= D[3]; state->words[ 4] ^= D[4];
    state->words[ 5] ^= D[0]; state->words[ 6] ^= D[1]; state->words[ 7] ^= D[2]; state->words[ 8] ^= D[3]; state->words[ 9] ^= D[4];
    state->words[10] ^= D[0]; state->words[11] ^= D[1]; state->words[12] ^= D[2]; state->words[13] ^= D[3]; state->words[14] ^= D[4];
    state->words[15] ^= D[0]; state->words[16] ^= D[1]; state->words[17] ^= D[2]; state->words[18] ^= D[3]; state->words[19] ^= D[4];
    state->words[20] ^= D[0]; state->words[21] ^= D[1]; state->words[22] ^= D[2]; state->words[23] ^= D[3]; state->words[24] ^= D[4];
}

static void rho(keccak_absorb_block_t *state)
{
    state->words[ 1] = ROTL(state->words[ 1],  1);
    state->words[10] = ROTL(state->words[10],  3);
    state->words[ 7] = ROTL(state->words[ 7],  6);
    state->words[11] = ROTL(state->words[11], 10);
    state->words[17] = ROTL(state->words[17], 15);
    state->words[18] = ROTL(state->words[18], 21);
    state->words[ 3] = ROTL(state->words[ 3], 28);
    state->words[ 5] = ROTL(state->words[ 5], 36);
    state->words[16] = ROTL(state->words[16], 45);
    state->words[ 8] = ROTL(state->words[ 8], 55);
    state->words[21] = ROTL(state->words[21],  2);
    state->words[24] = ROTL(state->words[24], 14);
    state->words[ 4] = ROTL(state->words[ 4], 27);
    state->words[15] = ROTL(state->words[15], 41);
    state->words[23] = ROTL(state->words[23], 56);
    state->words[19] = ROTL(state->words[19],  8);
    state->words[13] = ROTL(state->words[13], 25);
    state->words[12] = ROTL(state->words[12], 43);
    state->words[ 2] = ROTL(state->words[ 2], 62);
    state->words[20] = ROTL(state->words[20], 18);
    state->words[14] = ROTL(state->words[14], 39);
    state->words[22] = ROTL(state->words[22], 61);
    state->words[ 9] = ROTL(state->words[ 9], 20);
    state->words[ 6] = ROTL(state->words[ 6], 44);
}

static void pi(keccak_absorb_block_t *state)
{
    uint64_t temp[25];

    temp[ 0] = state->words[ 0];
    temp[ 1] = state->words[ 6];
    temp[ 2] = state->words[12];
    temp[ 3] = state->words[18];
    temp[ 4] = state->words[24];
    temp[ 5] = state->words[ 3];
    temp[ 6] = state->words[ 9];
    temp[ 7] = state->words[10];
    temp[ 8] = state->words[16];
    temp[ 9] = state->words[22];
    temp[10] = state->words[ 1];
    temp[11] = state->words[ 7];
    temp[12] = state->words[13];
    temp[13] = state->words[19];
    temp[14] = state->words[20];
    temp[15] = state->words[ 4];
    temp[16] = state->words[ 5];
    temp[17] = state->words[11];
    temp[18] = state->words[17];
    temp[19] = state->words[23];
    temp[20] = state->words[ 2];
    temp[21] = state->words[ 8];
    temp[22] = state->words[14];
    temp[23] = state->words[15];
    temp[24] = state->words[21];

    for (int i = 0; i < 25; i++) {
        state->words[i] = temp[i];
    }
}

static void chi(keccak_absorb_block_t *state)
{
    uint64_t temp[25];

    temp[ 0] = state->words[ 0] ^ (~state->words[ 1] & state->words[ 2]);
    temp[ 1] = state->words[ 1] ^ (~state->words[ 2] & state->words[ 3]);
    temp[ 2] = state->words[ 2] ^ (~state->words[ 3] & state->words[ 4]);
    temp[ 3] = state->words[ 3] ^ (~state->words[ 4] & state->words[ 0]);
    temp[ 4] = state->words[ 4] ^ (~state->words[ 0] & state->words[ 1]);
    temp[ 5] = state->words[ 5] ^ (~state->words[ 6] & state->words[ 7]);
    temp[ 6] = state->words[ 6] ^ (~state->words[ 7] & state->words[ 8]);
    temp[ 7] = state->words[ 7] ^ (~state->words[ 8] & state->words[ 9]);
    temp[ 8] = state->words[ 8] ^ (~state->words[ 9] & state->words[ 5]);
    temp[ 9] = state->words[ 9] ^ (~state->words[ 5] & state->words[ 6]);
    temp[10] = state->words[10] ^ (~state->words[11] & state->words[12]);
    temp[11] = state->words[11] ^ (~state->words[12] & state->words[13]);
    temp[12] = state->words[12] ^ (~state->words[13] & state->words[14]);
    temp[13] = state->words[13] ^ (~state->words[14] & state->words[10]);
    temp[14] = state->words[14] ^ (~state->words[10] & state->words[11]);
    temp[15] = state->words[15] ^ (~state->words[16] & state->words[17]);
    temp[16] = state->words[16] ^ (~state->words[17] & state->words[18]);
    temp[17] = state->words[17] ^ (~state->words[18] & state->words[19]);
    temp[18] = state->words[18] ^ (~state->words[19] & state->words[15]);
    temp[19] = state->words[19] ^ (~state->words[15] & state->words[16]);
    temp[20] = state->words[20] ^ (~state->words[21] & state->words[22]);
    temp[21] = state->words[21] ^ (~state->words[22] & state->words[23]);
    temp[22] = state->words[22] ^ (~state->words[23] & state->words[24]);
    temp[23] = state->words[23] ^ (~state->words[24] & state->words[20]);
    temp[24] = state->words[24] ^ (~state->words[20] & state->words[21]);

    for (int i = 0; i < 25; i++) {
        state->words[i] = temp[i];
    }
}

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static void iota(keccak_absorb_block_t *state, uint32_t i)
{
    state->words[0] ^= RC[i];
}

void keccak_f1600(keccak_absorb_block_t *state)
{
    for (uint32_t i = 0; i < 24; i++) {
        theta(state);
        rho(state);
        pi(state);
        chi(state);
        iota(state, i);
    }
}
