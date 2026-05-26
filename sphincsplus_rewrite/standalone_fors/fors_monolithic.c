/* =====================================================================
 * fors_monolithic.c —— 单函数版 FORS 签名
 *
 * 把 fors_standalone.c 里 11 个辅助函数 (my_copy_keypair_addr /
 * my_set_type / my_set_tree_height / my_set_tree_index / my_prf_addr /
 * my_thash / my_message_to_indices / my_fors_gen_sk / my_fors_gen_leaf
 * / my_treehashx1 / my_fors_sign) **全部 inline 到一个函数**
 * `mono_fors_sign` 里。
 *
 * 目的: 让"FORS 签名的完整流程"暴露在同一段代码里, 方便:
 *   - 一眼看清楚"33 棵树 / 每棵 64 叶子 / 6 层 Merkle"是怎么交织的
 *   - 想做 SIMD / 优化时, 所有寄存器/缓冲都在同一作用域可见
 *   - 不再需要"翻 7 个文件"才能跟完一次签名
 *
 * 唯一保留的外部依赖: SHAKE256 (shake256() 来自 src/shake_fips202.c)。
 *
 * 测试: main() 用 3 组输入跟原版 fors_sign byte-for-byte 对比, 全过就
 * 证明 inline 改造完全等价。
 * ===================================================================== */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* SHAKE256 借用现成实现 */
extern void shake256(uint8_t *output, size_t outlen,
                     const uint8_t *input, size_t inlen);

/* 原版 fors_sign 供对比用 */
#include "context.h"
#include "address.h"
#include "fors.h"
#include "params.h"

/* shake-128f 局部常量 (跟 params-sphincs-shake-128f.h 一致) */
#define MY_N                16
#define MY_FORS_HEIGHT       6     /* 每棵 FORS 树高度 */
#define MY_FORS_TREES       33     /* FORS 树的棵数 */
#define MY_FORS_MSG_BYTES   25     /* mhash 长度 */

/* ADRS 字段在 32 字节里的偏移 (跟 include/shake_offsets.h 一致) */
#define OFF_TYPE        19
#define OFF_KP_ADDR     20
#define OFF_TREE_HGT    27
#define OFF_TREE_INDEX  28

/* ADRS.type 取值, FORS 只用这三个 */
#define TY_FORSTREE  3
#define TY_FORSPK    4
#define TY_FORSPRF   6

/* =====================================================================
 * mono_fors_sign —— 单个大函数, 把 fors_standalone.c 全部内容 inline
 *
 * 跟 my_fors_sign 接口完全一致:
 *   sig         输出, MY_FORS_BYTES = 3696 字节签名
 *   pk          输出, 16 字节 pk_FORS
 *   m           输入, 25 字节 mhash
 *   pub_seed    16 字节 PUB_SEED
 *   sk_seed     16 字节 SK_SEED
 *   fors_addr   32 字节 ADRS 模板 (layer/tree/kp)
 *
 * 内部结构用注释块 [inlined: …] 标出每一段对应原来哪个函数。
 * ===================================================================== */
static void mono_fors_sign(uint8_t *sig, uint8_t *pk,
                           const uint8_t *m,
                           const uint8_t pub_seed[MY_N],
                           const uint8_t sk_seed[MY_N],
                           const uint32_t fors_addr[8])
{
    /* ╔═════════════════════════════════════════════════════════════════╗
     * ║ [inlined: my_message_to_indices]                                ║
     * ║   把 mhash 25 字节按 LSB-优先切成 33 个 6-bit 索引                ║
     * ╚═════════════════════════════════════════════════════════════════╝ */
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

    /* ╔═════════════════════════════════════════════════════════════════╗
     * ║ [inlined: 3 × my_copy_keypair_addr + 1 × my_set_type]            ║
     * ║   3 个 ADRS 都从 fors_addr 继承 (layer, tree, kp)                 ║
     * ║   pk_addr 直接定到 type=FORSPK                                    ║
     * ╚═════════════════════════════════════════════════════════════════╝ */
    uint32_t fors_tree_addr[8] = {0};
    uint32_t fors_leaf_addr[8] = {0};
    uint32_t fors_pk_addr  [8] = {0};
    {
        const uint8_t *src    = (const uint8_t *)fors_addr;
        uint8_t       *dst_t  = (uint8_t *)fors_tree_addr;
        uint8_t       *dst_l  = (uint8_t *)fors_leaf_addr;
        uint8_t       *dst_pk = (uint8_t *)fors_pk_addr;

        /* layer (offset 3) + tree (offset 8..15), 共 16 字节 */
        memcpy(dst_t,  src, 16);
        memcpy(dst_l,  src, 16);
        memcpy(dst_pk, src, 16);

        /* kp_addr (offset 20..23), 4 字节 */
        memcpy(dst_t  + OFF_KP_ADDR, src + OFF_KP_ADDR, 4);
        memcpy(dst_l  + OFF_KP_ADDR, src + OFF_KP_ADDR, 4);
        memcpy(dst_pk + OFF_KP_ADDR, src + OFF_KP_ADDR, 4);

        /* pk_addr.type = FORSPK */
        dst_pk[OFF_TYPE] = TY_FORSPK;
    }

    /* 暂存 33 个 root, 给最后一次 thash 用 */
    uint8_t roots[MY_FORS_TREES * MY_N];

    /* ╔═════════════════════════════════════════════════════════════════╗
     * ║ 主循环: 33 棵 FORS 树, 每棵贡献"披露 sk + auth_path" 一段        ║
     * ╚═════════════════════════════════════════════════════════════════╝ */
    for (uint32_t i = 0; i < MY_FORS_TREES; i++) {
        uint32_t idx_offset = i * (1u << MY_FORS_HEIGHT);   /* = i × 64 */

        /* ── (a) [inlined: my_set_tree_height + index + type] ──
         * 把 fors_tree_addr 设到 "type=FORSPRF, h=0, tree_index=全局" */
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

        /* ── (b) [inlined: my_fors_gen_sk = my_prf_addr] ──
         * sig 段开头 16 B = sk_{i, indices[i]}
         *   sk = SHAKE256( PUB_SEED ‖ ADRS ‖ SK_SEED, 16 ) */
        {
            uint8_t buf[2*MY_N + 32];                  /* 64 字节 */
            memcpy(buf,             pub_seed,        MY_N);
            memcpy(buf + MY_N,      fors_tree_addr,  32);
            memcpy(buf + MY_N + 32, sk_seed,         MY_N);
            shake256(sig, MY_N, buf, sizeof(buf));
        }

        /* sig 指针跳过 sk 段; 切回 FORSTREE 给 treehashx1 用 */
        ((uint8_t *)fors_tree_addr)[OFF_TYPE] = TY_FORSTREE;
        sig += MY_N;

        /* ╔═══════════════════════════════════════════════════════════╗
         * ║ ── (c) [inlined: my_treehashx1] ───────────────────────── ║
         * ║   遍历该树 64 个叶子, 算 root_i + indices[i] 的 auth_path  ║
         * ║   叶子生成 = inlined my_fors_gen_leaf                       ║
         * ║              = inlined my_prf_addr + inlined my_thash       ║
         * ║   Merkle 节点 = inlined my_thash(inblocks=2)                 ║
         * ╚═══════════════════════════════════════════════════════════╝ */
        {
            uint8_t stack[MY_FORS_HEIGHT * MY_N];         /* 96 字节 */
            uint32_t max_idx = (uint32_t)((1u << MY_FORS_HEIGHT) - 1);
            int done = 0;

            for (uint32_t idx = 0; ; idx++) {
                /* current[0..N): "左节点"占位, current[N..2N): "右节点" */
                uint8_t current[2 * MY_N];

                /* ── 生成第 idx 个叶子 (inlined: my_fors_gen_leaf) ── */
                {
                    uint32_t addr_idx = idx + idx_offset;     /* 全局编号 */
                    uint8_t *a = (uint8_t *)fors_leaf_addr;

                    /* set_tree_index(fors_leaf_addr, addr_idx) */
                    a[OFF_TREE_INDEX + 0] = (uint8_t)(addr_idx >> 24);
                    a[OFF_TREE_INDEX + 1] = (uint8_t)(addr_idx >> 16);
                    a[OFF_TREE_INDEX + 2] = (uint8_t)(addr_idx >>  8);
                    a[OFF_TREE_INDEX + 3] = (uint8_t)(addr_idx      );

                    /* set_type = FORSPRF, prf_addr 派生 sk */
                    a[OFF_TYPE] = TY_FORSPRF;
                    uint8_t sk[MY_N];
                    {
                        uint8_t buf[2*MY_N + 32];               /* 64 字节 */
                        memcpy(buf,             pub_seed,       MY_N);
                        memcpy(buf + MY_N,      fors_leaf_addr, 32);
                        memcpy(buf + MY_N + 32, sk_seed,        MY_N);
                        shake256(sk, MY_N, buf, sizeof(buf));
                    }

                    /* set_type = FORSTREE, thash(sk, 1) → leaf */
                    a[OFF_TYPE] = TY_FORSTREE;
                    {
                        uint8_t buf[MY_N + 32 + MY_N];          /* 64 字节 */
                        memcpy(buf,             pub_seed,       MY_N);
                        memcpy(buf + MY_N,      fors_leaf_addr, 32);
                        memcpy(buf + MY_N + 32, sk,             MY_N);
                        shake256(&current[MY_N], MY_N, buf, sizeof(buf));
                    }
                }

                /* ── 沿高度向上看能不能合并 ── */
                uint32_t internal_idx_offset = idx_offset;
                uint32_t internal_idx        = idx;
                uint32_t internal_leaf       = indices[i];
                uint32_t h                   = 0;

                while (1) {
                    /* (b1) 到顶 → 写 root_i, 准备退出整个 idx 循环 */
                    if (h == MY_FORS_HEIGHT) {
                        memcpy(&roots[i * MY_N], &current[MY_N], MY_N);
                        done = 1;
                        break;
                    }

                    /* (b2) 当前节点是 leaf_idx 的"兄弟"? → 抄进 auth_path
                     *   "异或 = 1" 表示在第 h 层只差最低位 */
                    if ((internal_idx ^ internal_leaf) == 0x01) {
                        memcpy(&sig[h * MY_N], &current[MY_N], MY_N);
                    }

                    /* (b3) 当前是左子且不是末尾 → 入栈等右伴 */
                    if ((internal_idx & 1) == 0 && idx < max_idx) {
                        break;
                    }

                    /* (b4) 是右子: 合并 stack[h] (左) + current (右) → parent */
                    internal_idx_offset >>= 1;
                    ((uint8_t *)fors_tree_addr)[OFF_TREE_HGT] = (uint8_t)(h + 1);
                    {
                        uint32_t v = internal_idx/2 + internal_idx_offset;
                        uint8_t *a = (uint8_t *)fors_tree_addr;
                        a[OFF_TREE_INDEX + 0] = (uint8_t)(v >> 24);
                        a[OFF_TREE_INDEX + 1] = (uint8_t)(v >> 16);
                        a[OFF_TREE_INDEX + 2] = (uint8_t)(v >>  8);
                        a[OFF_TREE_INDEX + 3] = (uint8_t)(v      );
                    }

                    /* inlined: my_thash(out=&current[N], in=&current[0..2N), 2)
                     * 输入 SHAKE256 = 16 + 32 + 32 = 80 字节 */
                    {
                        uint8_t *left = &stack[h * MY_N];
                        memcpy(&current[0], left, MY_N);

                        uint8_t buf[MY_N + 32 + 2*MY_N];         /* 80 字节 */
                        memcpy(buf,             pub_seed,        MY_N);
                        memcpy(buf + MY_N,      fors_tree_addr,  32);
                        memcpy(buf + MY_N + 32, &current[0],     2*MY_N);
                        shake256(&current[MY_N], MY_N, buf, sizeof(buf));
                    }

                    /* 等价于 for 头里的 h++, internal_idx>>=1, internal_leaf>>=1 */
                    h++;
                    internal_idx  >>= 1;
                    internal_leaf >>= 1;
                }

                /* 到顶了 → 整个 idx 循环结束 */
                if (done) break;

                /* 没到顶, 当前是左节点没等到右伴 → 入栈 */
                memcpy(&stack[h * MY_N], &current[MY_N], MY_N);
            }
        }

        /* sig 指针跳过 6 个 auth_path 节点 */
        sig += MY_N * MY_FORS_HEIGHT;
    }

    /* ╔═════════════════════════════════════════════════════════════════╗
     * ║ [inlined: my_thash for final pk_FORS]                            ║
     * ║   pk_FORS = SHAKE256( PUB_SEED ‖ ADRS_FORSPK ‖ 33 个 root, 16 ) ║
     * ║   输入 = 16 + 32 + 33·16 = 576 字节                              ║
     * ╚═════════════════════════════════════════════════════════════════╝ */
    {
        uint8_t buf[MY_N + 32 + MY_FORS_TREES * MY_N];   /* 576 字节 */
        memcpy(buf,             pub_seed,                MY_N);
        memcpy(buf + MY_N,      fors_pk_addr,            32);
        memcpy(buf + MY_N + 32, roots,                   MY_FORS_TREES * MY_N);
        shake256(pk, MY_N, buf, sizeof(buf));
    }
}

/* =====================================================================
 * 测试 main() —— 单函数版 vs 原版 fors_sign 字节对比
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
    /* 构造 fors_addr (跟 sign.c::crypto_sign_signature 一致) */
    uint32_t fors_addr[8] = {0};
    set_layer_addr  (fors_addr, layer);
    set_tree_addr   (fors_addr, tree);
    set_type        (fors_addr, SPX_ADDR_TYPE_WOTS);
    set_keypair_addr(fors_addr, kp);

    /* 原版 */
    spx_ctx ctx_ref;
    memcpy(ctx_ref.pub_seed, pub_seed, 16);
    memcpy(ctx_ref.sk_seed,  sk_seed,  16);
    uint8_t sig_ref[SPX_FORS_BYTES];
    uint8_t pk_ref [SPX_N];
    fors_sign(sig_ref, pk_ref, mhash, &ctx_ref, fors_addr);

    /* 单函数版 */
    uint8_t sig_mono[SPX_FORS_BYTES];
    uint8_t pk_mono [SPX_N];
    mono_fors_sign(sig_mono, pk_mono, mhash, pub_seed, sk_seed, fors_addr);

    /* 对比 */
    int sig_diff = memcmp(sig_ref, sig_mono, SPX_FORS_BYTES);
    int pk_diff  = memcmp(pk_ref,  pk_mono,  SPX_N);

    printf("Case: %s\n", case_name);
    hexdump("pk_ref  ", pk_ref,   SPX_N, 16);
    hexdump("pk_mono ", pk_mono,  SPX_N, 16);
    hexdump("sig_ref (head 32)",  sig_ref,                       32, 32);
    hexdump("sig_mono(head 32)",  sig_mono,                      32, 32);
    hexdump("sig_ref (tail 32)",  sig_ref  + SPX_FORS_BYTES - 32, 32, 32);
    hexdump("sig_mono(tail 32)",  sig_mono + SPX_FORS_BYTES - 32, 32, 32);

    if (sig_diff != 0 || pk_diff != 0) {
        printf("  FAIL: sig_diff=%d, pk_diff=%d\n", sig_diff, pk_diff);
        for (size_t i = 0; i < SPX_FORS_BYTES; i++) {
            if (sig_ref[i] != sig_mono[i]) {
                printf("  first diff in sig at byte %zu: ref=%02x mono=%02x\n",
                       i, sig_ref[i], sig_mono[i]);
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
    printf("=== mono_fors_sign (single function) vs original fors_sign ===\n\n");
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

    /* Case 3: 边界 */
    {
        uint8_t pub_seed[16], sk_seed[16], mhash[SPX_FORS_MSG_BYTES];
        memset(pub_seed, 0xFF, 16);
        memset(sk_seed,  0xEE, 16);
        memset(mhash,    0x00, SPX_FORS_MSG_BYTES);
        total_fail += run_one_case("edge (mhash=0, seed=0xFF/0xEE, tree max)",
                                   pub_seed, sk_seed, mhash,
                                   21, 0x7FFFFFFFFFFFFFFFull, 7);
    }

    if (total_fail == 0) {
        printf("=== all 3 cases match byte-for-byte (single-function version) ===\n");
        return 0;
    }
    printf("=== %d case(s) FAILED ===\n", total_fail);
    return 1;
}
