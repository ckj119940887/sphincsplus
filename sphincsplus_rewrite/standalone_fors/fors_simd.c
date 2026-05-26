/* =====================================================================
 * fors_simd.c —— FORS 签名的 AVX2 SIMD 版本 (4-way 并行)
 *
 * 基于 fors_monolithic.c, 把 FORS 最热点的"叶子生成"用 4 路并行
 * SHAKE256 加速:
 *
 *   每棵 FORS 树有 64 个叶子, 每个叶子需要 2 次 SHAKE256:
 *     ① prf_addr(SK_SEED, ADRS_FORSPRF) → sk        (64 字节输入)
 *     ② thash(sk, 1, ADRS_FORSTREE)     → leaf      (64 字节输入)
 *
 *   原本 64 × 2 = 128 次标量 SHAKE256, 现在每次 Keccak-f[1600] 同时
 *   算 4 组 → 16 × 2 = 32 次"x4"置换, 理论 ~4× 提速。
 *
 *   33 棵树合计:
 *     原:  33 × 128 = 4224 次标量 SHAKE256
 *     SIMD: 33 × 32 = 1056 次 KeccakP1600times4 置换
 *
 * Merkle 内部节点 (63 个/树) 保留标量, 因为它们前后有数据依赖,
 * 4-way 化收益小于 leaf 生成。
 *
 * 依赖:
 *   - shake-avx2/keccak4x/KeccakP-1600-times4-SIMD256.c (在 CMake 里链接)
 *     提供 KeccakP1600times4_PermuteAll_24rounds
 *   - sphincsplus 库的 shake256 (标量, 用于 Merkle 内部节点)
 *
 * 编译要求: AVX2 + BMI1/2 (gcc -mavx2 -mbmi -mbmi2)
 *
 * 测试: main() 用同 3 组输入跟原版 fors_sign 字节对比。
 * ===================================================================== */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <immintrin.h>     /* AVX2 intrinsics */

/* 4 路 SHAKE 置换 (实现在 shake-avx2/keccak4x/KeccakP-1600-times4-SIMD256.c) */
extern void KeccakP1600times4_PermuteAll_24rounds(__m256i *states);

/* 标量 SHAKE256 (用 sphincsplus 库的, 给 Merkle 内部节点 + 最终压 pk 用) */
extern void shake256(uint8_t *output, size_t outlen,
                     const uint8_t *input, size_t inlen);

/* 原版 fors_sign 用于对比 */
#include "context.h"
#include "address.h"
#include "fors.h"
#include "params.h"

/* shake-128f 局部常量 (跟 params-sphincs-shake-128f.h 一致) */
#define MY_N                16
#define MY_FORS_HEIGHT       6     /* 每棵树高度 */
#define MY_FORS_TREES       33
#define MY_FORS_MSG_BYTES   25

/* ADRS 字段偏移 */
#define OFF_TYPE        19
#define OFF_KP_ADDR     20
#define OFF_TREE_HGT    27
#define OFF_TREE_INDEX  28

/* ADRS.type 取值 */
#define TY_FORSTREE  3
#define TY_FORSPK    4
#define TY_FORSPRF   6

/* ╔═══════════════════════════════════════════════════════════════════╗
 * ║ x4_set_tree_index_4 —— 给 4 个 ADRS 各自写 tree_index (4-way)      ║
 * ╚═══════════════════════════════════════════════════════════════════╝ */
static inline void x4_set_tree_index(uint32_t *addrx4_slot, uint32_t idx)
{
    /* addrx4_slot 指向其中一个 ADRS (uint32_t[8]) 的开头 */
    uint8_t *a = (uint8_t *)addrx4_slot;
    a[OFF_TREE_INDEX + 0] = (uint8_t)(idx >> 24);
    a[OFF_TREE_INDEX + 1] = (uint8_t)(idx >> 16);
    a[OFF_TREE_INDEX + 2] = (uint8_t)(idx >>  8);
    a[OFF_TREE_INDEX + 3] = (uint8_t)(idx      );
}

/* ╔═══════════════════════════════════════════════════════════════════╗
 * ║ shakex4_short64 —— 4 路并行 SHAKE256, 输入 64 字节 → 输出 16 字节   ║
 * ║                                                                    ║
 * ║   输入布局: PUB_SEED (16) ‖ ADRS (32) ‖ tail (16) = 64 字节         ║
 * ║   对 prf_addr  : tail = SK_SEED (4 路相同, 但接口允许不同)           ║
 * ║   对 thash(in,1): tail = in (4 路各自的 16 字节)                    ║
 * ║                                                                    ║
 * ║   两种用法的 SHAKE 状态布局完全一致, 唯一差别是 ADRS 里的 type 字段。 ║
 * ╚═══════════════════════════════════════════════════════════════════╝ */
static void shakex4_short64(uint8_t out0[MY_N], uint8_t out1[MY_N],
                            uint8_t out2[MY_N], uint8_t out3[MY_N],
                            const uint8_t pub_seed[MY_N],
                            const uint32_t addrx4[4*8],
                            const uint8_t tail0[MY_N],
                            const uint8_t tail1[MY_N],
                            const uint8_t tail2[MY_N],
                            const uint8_t tail3[MY_N])
{
    __m256i state[25];

    /* ── 字节 0..15: PUB_SEED, 4 路相同 (broadcast) ────────────────── */
    /* SPX_N=16 ⇒ 占 2 个 lane */
    state[0] = _mm256_set1_epi64x(((const int64_t *)pub_seed)[0]);
    state[1] = _mm256_set1_epi64x(((const int64_t *)pub_seed)[1]);

    /* ── 字节 16..47: ADRS, 4 路各自不同 ────────────────────────────── */
    /* 占 4 个 lane (32 字节). 每个 lane 在 4 个 batch 槽位放各自 ADRS
     * 的 8 字节. _mm256_set_epi32 从高到低写, 所以参数顺序是
     * ADRS3 high, ADRS3 low, ADRS2 high, ADRS2 low, … */
    for (int i = 0; i < 4; i++) {
        state[2+i] = _mm256_set_epi32(
            (int)addrx4[3*8 + 1 + 2*i], (int)addrx4[3*8 + 2*i],   /* slot 3 */
            (int)addrx4[2*8 + 1 + 2*i], (int)addrx4[2*8 + 2*i],   /* slot 2 */
            (int)addrx4[1*8 + 1 + 2*i], (int)addrx4[1*8 + 2*i],   /* slot 1 */
            (int)addrx4[0*8 + 1 + 2*i], (int)addrx4[0*8 + 2*i]    /* slot 0 */
        );
    }

    /* ── 字节 48..63: tail (16 字节, 4 路各自不同) ─────────────────── */
    /* 占 2 个 lane */
    state[6] = _mm256_set_epi64x(
        ((const int64_t *)tail3)[0],
        ((const int64_t *)tail2)[0],
        ((const int64_t *)tail1)[0],
        ((const int64_t *)tail0)[0]
    );
    state[7] = _mm256_set_epi64x(
        ((const int64_t *)tail3)[1],
        ((const int64_t *)tail2)[1],
        ((const int64_t *)tail1)[1],
        ((const int64_t *)tail0)[1]
    );

    /* ── 字节 64: SHAKE 域分离 byte 0x1F (lane 8, byte 0 = 低字节) ── */
    state[8] = _mm256_set1_epi64x(0x1F);

    /* ── 字节 65..127: 0 (lane 9..15) ──────────────────────────────── */
    for (int i = 9; i < 16; i++) state[i] = _mm256_set1_epi64x(0);

    /* ── 字节 135 (rate-1): 0x80 (lane 16, byte 7 = 高字节) ────────── */
    /* SHAKE256 rate = 136 字节 = 17 lane, padding 的 0x80 写在 rate-1 字节 */
    state[16] = _mm256_set1_epi64x((long long)((uint64_t)0x80 << 56));

    /* ── capacity 区: 0 (lane 17..24) ──────────────────────────────── */
    for (int i = 17; i < 25; i++) state[i] = _mm256_set1_epi64x(0);

    /* ── 跑 4 路 Keccak-f[1600] ────────────────────────────────────── */
    KeccakP1600times4_PermuteAll_24rounds(state);

    /* ── 提取输出: 4 个 16 字节, 来自 lane 0..1 ────────────────────── */
    ((int64_t *)out0)[0] = _mm256_extract_epi64(state[0], 0);
    ((int64_t *)out1)[0] = _mm256_extract_epi64(state[0], 1);
    ((int64_t *)out2)[0] = _mm256_extract_epi64(state[0], 2);
    ((int64_t *)out3)[0] = _mm256_extract_epi64(state[0], 3);
    ((int64_t *)out0)[1] = _mm256_extract_epi64(state[1], 0);
    ((int64_t *)out1)[1] = _mm256_extract_epi64(state[1], 1);
    ((int64_t *)out2)[1] = _mm256_extract_epi64(state[1], 2);
    ((int64_t *)out3)[1] = _mm256_extract_epi64(state[1], 3);
}

/* ╔═══════════════════════════════════════════════════════════════════╗
 * ║ scalar_thash_2blocks —— 标量 thash, inblocks=2, 用于 Merkle 内部节点 ║
 * ║   输入 80 字节: PUB_SEED ‖ ADRS ‖ 32-byte (L ‖ R)                    ║
 * ║   用 sphincsplus 自带的 shake256 即可                                ║
 * ╚═══════════════════════════════════════════════════════════════════╝ */
static void scalar_thash_2blocks(uint8_t out[MY_N],
                                 const uint8_t in_LR[2*MY_N],
                                 const uint8_t pub_seed[MY_N],
                                 const uint32_t addr[8])
{
    uint8_t buf[MY_N + 32 + 2*MY_N];        /* 80 字节 */
    memcpy(buf,             pub_seed,  MY_N);
    memcpy(buf + MY_N,      addr,      32);
    memcpy(buf + MY_N + 32, in_LR,     2*MY_N);
    shake256(out, MY_N, buf, sizeof(buf));
}

/* ╔═══════════════════════════════════════════════════════════════════╗
 * ║ scalar_thash_kblocks —— 标量 thash 通用版 (用于最终压 pk_FORS, k=33) ║
 * ╚═══════════════════════════════════════════════════════════════════╝ */
static void scalar_thash_kblocks(uint8_t out[MY_N],
                                 const uint8_t *in, unsigned k,
                                 const uint8_t pub_seed[MY_N],
                                 const uint32_t addr[8])
{
    /* 最坏情况 k=33 ⇒ 缓冲 = 16 + 32 + 33·16 = 576 */
    uint8_t buf[MY_N + 32 + MY_FORS_TREES*MY_N];
    size_t  inlen = (size_t)MY_N + 32 + (size_t)k * MY_N;
    memcpy(buf,             pub_seed,  MY_N);
    memcpy(buf + MY_N,      addr,      32);
    memcpy(buf + MY_N + 32, in,        (size_t)k * MY_N);
    shake256(out, MY_N, buf, inlen);
}

/* ╔═══════════════════════════════════════════════════════════════════╗
 * ║ simd_fors_sign —— SIMD 版 FORS 签名                                ║
 * ║                                                                   ║
 * ║   接口跟 fors_monolithic.c::mono_fors_sign 完全一致, 内部 leaf 生成 ║
 * ║   用 4 路 AVX2 Keccak; Merkle 爬树用标量 shake256。                  ║
 * ╚═══════════════════════════════════════════════════════════════════╝ */
static void simd_fors_sign(uint8_t *sig, uint8_t *pk,
                           const uint8_t *m,
                           const uint8_t pub_seed[MY_N],
                           const uint8_t sk_seed[MY_N],
                           const uint32_t fors_addr[8])
{
    /* ── (1) 切 33 个 6-bit indices ─────────────────────────────── */
    uint32_t indices[MY_FORS_TREES];
    {
        unsigned int offset = 0;
        for (unsigned int i = 0; i < MY_FORS_TREES; i++) {
            indices[i] = 0;
            for (unsigned int j = 0; j < MY_FORS_HEIGHT; j++) {
                indices[i] ^= ((m[offset >> 3] >> (offset & 0x7)) & 1u) << j;
                offset++;
            }
        }
    }

    /* ── (2) 3 个基础 ADRS, 各从 fors_addr 继承 (layer/tree/kp) ──── */
    uint32_t fors_tree_addr[8] = {0};
    uint32_t fors_pk_addr  [8] = {0};
    /* 4-way ADRS 用一块 uint32_t[32]: 每 8 个一个 slot, 用于 SIMD 叶子生成 */
    uint32_t addrx4[4*8] = {0};
    {
        const uint8_t *src = (const uint8_t *)fors_addr;
        memcpy((uint8_t *)fors_tree_addr,            src, 16);
        memcpy((uint8_t *)fors_tree_addr + OFF_KP_ADDR, src + OFF_KP_ADDR, 4);
        memcpy((uint8_t *)fors_pk_addr,              src, 16);
        memcpy((uint8_t *)fors_pk_addr + OFF_KP_ADDR,  src + OFF_KP_ADDR, 4);
        ((uint8_t *)fors_pk_addr)[OFF_TYPE] = TY_FORSPK;

        /* 4 路 ADRS 都拷一份基础模板 */
        for (int slot = 0; slot < 4; slot++) {
            memcpy((uint8_t *)&addrx4[slot*8],                 src, 16);
            memcpy((uint8_t *)&addrx4[slot*8] + OFF_KP_ADDR,    src + OFF_KP_ADDR, 4);
        }
    }

    uint8_t roots[MY_FORS_TREES * MY_N];

    /* ── (3) 主循环: 33 棵树 ─────────────────────────────────────── */
    for (uint32_t i = 0; i < MY_FORS_TREES; i++) {
        uint32_t idx_offset = i * (1u << MY_FORS_HEIGHT);     /* = i × 64 */

        /* (3a) 披露 sk_{i, indices[i]} — 单个 prf_addr, 用标量
         *     (4-way 化只值 1 次, 不划算; 直接调一次 shake256) */
        ((uint8_t *)fors_tree_addr)[OFF_TREE_HGT] = 0;
        {
            uint32_t v = indices[i] + idx_offset;
            uint8_t *a = (uint8_t *)fors_tree_addr;
            a[OFF_TREE_INDEX + 0] = (uint8_t)(v >> 24);
            a[OFF_TREE_INDEX + 1] = (uint8_t)(v >> 16);
            a[OFF_TREE_INDEX + 2] = (uint8_t)(v >>  8);
            a[OFF_TREE_INDEX + 3] = (uint8_t)(v      );
        }
        ((uint8_t *)fors_tree_addr)[OFF_TYPE] = TY_FORSPRF;
        {
            uint8_t buf[2*MY_N + 32];
            memcpy(buf,             pub_seed,        MY_N);
            memcpy(buf + MY_N,      fors_tree_addr,  32);
            memcpy(buf + MY_N + 32, sk_seed,         MY_N);
            shake256(sig, MY_N, buf, sizeof(buf));
        }
        sig += MY_N;       /* sig 指针跳过 sk 段, 接下来写 auth_path */

        /* (3b) **SIMD 阶段**: 一次 4 个叶子, 共 16 批生出全部 64 个叶子
         *      每批: 4 个 prf_addr (x4) → 4 个 sk; 然后 4 个 thash (x4) → 4 个 leaf */
        uint8_t leaves[64 * MY_N];

        /* 4 路 ADRS 把 type=FORSPRF 全部设好, 后面循环只改 tree_index */
        for (int slot = 0; slot < 4; slot++) {
            ((uint8_t *)&addrx4[slot*8])[OFF_TREE_HGT] = 0;
        }

        for (uint32_t batch = 0; batch < 16; batch++) {
            uint8_t sk[4][MY_N];

            /* === Step 1: x4 prf_addr → 4 个 sk === */
            for (int slot = 0; slot < 4; slot++) {
                uint32_t leaf_idx = batch * 4 + slot;
                x4_set_tree_index(&addrx4[slot*8], idx_offset + leaf_idx);
                ((uint8_t *)&addrx4[slot*8])[OFF_TYPE] = TY_FORSPRF;
            }
            /* prf_addr 的 tail 4 路相同, 都是 SK_SEED */
            shakex4_short64(sk[0], sk[1], sk[2], sk[3],
                            pub_seed, addrx4,
                            sk_seed, sk_seed, sk_seed, sk_seed);

            /* === Step 2: x4 thash inblocks=1 → 4 个 leaf === */
            for (int slot = 0; slot < 4; slot++) {
                ((uint8_t *)&addrx4[slot*8])[OFF_TYPE] = TY_FORSTREE;
            }
            shakex4_short64(&leaves[(batch*4 + 0) * MY_N],
                            &leaves[(batch*4 + 1) * MY_N],
                            &leaves[(batch*4 + 2) * MY_N],
                            &leaves[(batch*4 + 3) * MY_N],
                            pub_seed, addrx4,
                            sk[0], sk[1], sk[2], sk[3]);
        }

        /* (3c) 标量 Merkle 爬树: 64 个叶子 → root_i, 沿路记 auth_path
         *      因为 64 个叶子已全部就位, 直接迭代合并即可。 */
        uint8_t nodes[64 * MY_N];
        memcpy(nodes, leaves, sizeof(nodes));
        uint32_t count = 64;

        /* ADRS 切回 FORSTREE 给 Merkle 节点用 */
        ((uint8_t *)fors_tree_addr)[OFF_TYPE] = TY_FORSTREE;

        for (uint32_t h = 0; h < MY_FORS_HEIGHT; h++) {
            /* 当前层 indices[i] 那个叶子(或往上爬后的位置) 的兄弟 = auth_path[h] */
            uint32_t target_pos  = indices[i] >> h;
            uint32_t sibling_pos = target_pos ^ 1u;
            memcpy(&sig[h * MY_N], &nodes[sibling_pos * MY_N], MY_N);

            /* 把 count 个节点两两合并成 count/2 个 parent */
            ((uint8_t *)fors_tree_addr)[OFF_TREE_HGT] = (uint8_t)(h + 1);
            for (uint32_t j = 0; j < count / 2; j++) {
                /* parent 的全局编号: idx_offset >> (h+1) + j */
                uint32_t v = (idx_offset >> (h + 1)) + j;
                uint8_t *a = (uint8_t *)fors_tree_addr;
                a[OFF_TREE_INDEX + 0] = (uint8_t)(v >> 24);
                a[OFF_TREE_INDEX + 1] = (uint8_t)(v >> 16);
                a[OFF_TREE_INDEX + 2] = (uint8_t)(v >>  8);
                a[OFF_TREE_INDEX + 3] = (uint8_t)(v      );

                scalar_thash_2blocks(&nodes[j * MY_N],
                                     &nodes[2*j * MY_N],
                                     pub_seed, fors_tree_addr);
            }
            count /= 2;
        }

        /* count == 1, nodes[0..16) 就是 root_i */
        memcpy(&roots[i * MY_N], &nodes[0], MY_N);

        sig += MY_N * MY_FORS_HEIGHT;     /* 跳过 6 个 auth_path 节点 */
    }

    /* ── (4) 标量 thash 把 33 个 root 压成 pk_FORS ─────────────────── */
    scalar_thash_kblocks(pk, roots, MY_FORS_TREES, pub_seed, fors_pk_addr);
}


/* =====================================================================
 * 测试 main: SIMD 版 vs 原版 fors_sign 字节对比
 * ===================================================================== */

static void hexdump(const char *label, const uint8_t *buf, size_t n, size_t max)
{
    printf("  %s [%zu B]: ", label, n);
    for (size_t i = 0; i < n && i < max; i++) printf("%02x", buf[i]);
    if (n > max) printf("...");
    printf("\n");
}

static int run_one_case(const char *case_name,
                        const uint8_t pub_seed[16],
                        const uint8_t sk_seed[16],
                        const uint8_t mhash[SPX_FORS_MSG_BYTES],
                        uint32_t layer, uint64_t tree, uint32_t kp)
{
    uint32_t fors_addr[8] = {0};
    set_layer_addr  (fors_addr, layer);
    set_tree_addr   (fors_addr, tree);
    set_type        (fors_addr, SPX_ADDR_TYPE_WOTS);
    set_keypair_addr(fors_addr, kp);

    /* 原版 */
    spx_ctx ctx_ref;
    memcpy(ctx_ref.pub_seed, pub_seed, 16);
    memcpy(ctx_ref.sk_seed,  sk_seed,  16);
    uint8_t sig_ref[SPX_FORS_BYTES], pk_ref[SPX_N];
    fors_sign(sig_ref, pk_ref, mhash, &ctx_ref, fors_addr);

    /* SIMD 版 */
    uint8_t sig_simd[SPX_FORS_BYTES], pk_simd[SPX_N];
    simd_fors_sign(sig_simd, pk_simd, mhash, pub_seed, sk_seed, fors_addr);

    int sig_diff = memcmp(sig_ref, sig_simd, SPX_FORS_BYTES);
    int pk_diff  = memcmp(pk_ref,  pk_simd,  SPX_N);

    printf("Case: %s\n", case_name);
    hexdump("pk_ref  ", pk_ref,  SPX_N, 16);
    hexdump("pk_simd ", pk_simd, SPX_N, 16);
    hexdump("sig_ref (head 32)", sig_ref,                        32, 32);
    hexdump("sig_simd(head 32)", sig_simd,                       32, 32);
    hexdump("sig_ref (tail 32)", sig_ref  + SPX_FORS_BYTES - 32, 32, 32);
    hexdump("sig_simd(tail 32)", sig_simd + SPX_FORS_BYTES - 32, 32, 32);

    if (sig_diff != 0 || pk_diff != 0) {
        printf("  FAIL: sig_diff=%d, pk_diff=%d\n", sig_diff, pk_diff);
        for (size_t k = 0; k < SPX_FORS_BYTES; k++) {
            if (sig_ref[k] != sig_simd[k]) {
                printf("  first sig diff at byte %zu: ref=%02x simd=%02x\n",
                       k, sig_ref[k], sig_simd[k]);
                break;
            }
        }
        printf("\n");
        return 1;
    }
    printf("  PASS: %u B sig + %u B pk match byte-for-byte\n\n",
           (unsigned)SPX_FORS_BYTES, (unsigned)SPX_N);
    return 0;
}

int main(void)
{
    printf("=== simd_fors_sign (AVX2 4-way) vs original fors_sign ===\n\n");
    int total_fail = 0;

    /* Case 1: 文档 §4.2 demo */
    {
        uint8_t pub_seed[16], sk_seed[16];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)(0xB0 + i);
            sk_seed [i] = (uint8_t)(0xA0 + i);
        }
        uint8_t mhash[SPX_FORS_MSG_BYTES];
        memcpy(mhash, "FORSdemo_for_SPHINCS_plus", SPX_FORS_MSG_BYTES);
        total_fail += run_one_case("doc demo (layer=0, tree=1, kp=0)",
                                   pub_seed, sk_seed, mhash, 0, 1, 0);
    }

    /* Case 2: 随机 */
    {
        uint8_t pub_seed[16], sk_seed[16], mhash[SPX_FORS_MSG_BYTES];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)(0xC0 + i);
            sk_seed [i] = (uint8_t)(0x10 + i);
        }
        for (int i = 0; i < SPX_FORS_MSG_BYTES; i++) mhash[i] = (uint8_t)(0x55 ^ i);
        total_fail += run_one_case("rand (layer=5, tree=0x12345678, kp=3)",
                                   pub_seed, sk_seed, mhash,
                                   5, 0x12345678ull, 3);
    }

    /* Case 3: 边界值 */
    {
        uint8_t pub_seed[16], sk_seed[16], mhash[SPX_FORS_MSG_BYTES];
        memset(pub_seed, 0xFF, 16);
        memset(sk_seed,  0xEE, 16);
        memset(mhash,    0x00, SPX_FORS_MSG_BYTES);
        total_fail += run_one_case("edge (mhash=0, seed=0xFF/0xEE, tree max)",
                                   pub_seed, sk_seed, mhash,
                                   21, 0x7FFFFFFFFFFFFFFFull, 7);
    }

    /* Case 4: 边界 mhash 全 0xFF (所有 indices = 63, 全右子链) */
    {
        uint8_t pub_seed[16], sk_seed[16], mhash[SPX_FORS_MSG_BYTES];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)i;
            sk_seed [i] = (uint8_t)(i + 0x80);
        }
        memset(mhash, 0xFF, SPX_FORS_MSG_BYTES);
        total_fail += run_one_case("edge (mhash=0xFF, all idx=63)",
                                   pub_seed, sk_seed, mhash, 0, 0, 0);
    }

    if (total_fail == 0) {
        printf("=== all 4 cases match byte-for-byte (SIMD AVX2 version) ===\n");
        return 0;
    }
    printf("=== %d case(s) FAILED ===\n", total_fail);
    return 1;
}
