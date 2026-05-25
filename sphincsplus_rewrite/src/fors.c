/* =====================================================================
 * fors.c —— FORS (Forest Of Random Subsets) 少次签名 (PDF §2.3)
 *
 * FORS 是 SPHINCS+ 真正去签 mhash 的部分。结构上它**不是一棵树**, 而是
 * **33 棵独立的 Merkle 树 + 1 次平坦 thash 压缩** (PDF §2.3 §2.5)。
 *
 * 本文件提供 4 个静态辅助 + 2 个对外 API:
 *
 *   静态:
 *     fors_gen_sk()         —— prf_addr 派生 FORS 叶子私钥 sk_{i,j}
 *     fors_sk_to_leaf()     —— thash(sk, 1, …) 把 sk 压成 leaf
 *     fors_gen_leafx1()     —— "派生 sk 再压成 leaf"的合并版,
 *                              treehashx1 的回调
 *     message_to_indices()  —— 把 25 字节 mhash 切成 33 个 6-bit
 *                              "叶子选择器" (PDF §2.3 step ①)
 *
 *   API:
 *     fors_sign()           —— 完整签 mhash: 33 棵树各披露 1 片叶子的
 *                              sk + 6 节点 auth_path; 同时输出 pk_FORS
 *                              (PDF §2.3 step ②④, §4.3)
 *     fors_pk_from_sig()    —— 验证用: 从 FORS_sig 重算 pk_FORS
 *                              (PDF §2.3 step ⑤)
 *
 * 关键数字 (shake-128f):
 *      SPX_N            = 16
 *      SPX_FORS_TREES   = k = 33
 *      SPX_FORS_HEIGHT  = a = 6     ⇒ 每棵 64 个叶子
 *      SPX_FORS_BYTES   = k·(a+1)·N = 33·7·16 = 3696 字节
 * ===================================================================== */

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "fors.h"
#include "utils.h"
#include "utilsx1.h"
#include "hash.h"
#include "thash.h"
#include "address.h"

/* ---------------------------------------------------------------------
 * fors_gen_sk —— 派生一个 FORS 叶子私钥 (PDF §2.3 ②a)
 * ---------------------------------------------------------------------
 * 注意调用者必须先把 fors_leaf_addr 的 type 设为 SPX_ADDR_TYPE_FORSPRF (6),
 * tree_height = 0, tree_index = i·64 + j (i.e. 全局编号)。
 *
 * 公式: sk_{i,j} = SHAKE256( PUB_SEED ‖ ADRS ‖ SK_SEED, 16 字节 )
 */
static void fors_gen_sk(unsigned char *sk, const spx_ctx *ctx,
                        uint32_t fors_leaf_addr[8])
{
    prf_addr(sk, ctx, fors_leaf_addr);
}

/* ---------------------------------------------------------------------
 * fors_sk_to_leaf —— 把 sk 压成对应叶子 (PDF §2.3 ②b)
 * ---------------------------------------------------------------------
 * 注意调用者必须先把 fors_leaf_addr 的 type 切到 SPX_ADDR_TYPE_FORSTREE (3),
 * tree_height = 0, tree_index 不变。
 *
 * 公式: l_{i,j} = thash(sk_{i,j}, 1, ctx, ADRS_{type=3, h=0, idx=i·64+j})
 *               = SHAKE256( PUB_SEED ‖ ADRS ‖ sk_{i,j}, 16 字节 )
 *
 * 这个 thash 把"秘密 sk"当作 16 字节公开数据传进去——这就是 PDF §2.3
 * ②b 里说的"sk 进了 thash 后就被视为公开输入"那一条。
 */
static void fors_sk_to_leaf(unsigned char *leaf, const unsigned char *sk,
                            const spx_ctx *ctx,
                            uint32_t fors_leaf_addr[8])
{
    thash(leaf, sk, 1, ctx, fors_leaf_addr);
}

/*
 * fors_gen_leaf_info —— 给 treehashx1 回调用的"上下文"。
 * 只需要一个可写的 32 字节 ADRS, treehashx1 会在调用回调前把
 * tree_index 改成"全局下标"。
 */
struct fors_gen_leaf_info {
    uint32_t leaf_addrx[8];
};

/* ---------------------------------------------------------------------
 * fors_gen_leafx1 —— "派生 sk + 压成 leaf" 一次完成 (treehashx1 回调)
 * ---------------------------------------------------------------------
 * 这是 treehashx1() 在每个叶子位置调用的回调。treehashx1 已经把
 * addr_idx 算成"全局叶子编号 = i·64 + j", 这里只需要:
 *   1) 把 addr 的 tree_index 设成 addr_idx
 *   2) type = FORSPRF → prf_addr 派生 sk
 *   3) type = FORSTREE → thash 压成 leaf
 * 这两步对应 PDF §2.3 ②a / ②b。
 */
static void fors_gen_leafx1(unsigned char *leaf,
                            const spx_ctx *ctx,
                            uint32_t addr_idx, void *info)
{
    struct fors_gen_leaf_info *fors_info = info;
    uint32_t *fors_leaf_addr = fors_info->leaf_addrx;

    /* (1) tree_index 用全局编号 */
    set_tree_index(fors_leaf_addr, addr_idx);

    /* (2) 派生 sk_{i,j} —— type=FORSPRF=6 */
    set_type(fors_leaf_addr, SPX_ADDR_TYPE_FORSPRF);
    fors_gen_sk(leaf, ctx, fors_leaf_addr);

    /* (3) 把 sk 压成 leaf —— type=FORSTREE=3, tree_height 仍为 0 */
    set_type(fors_leaf_addr, SPX_ADDR_TYPE_FORSTREE);
    fors_sk_to_leaf(leaf, leaf, ctx, fors_leaf_addr);
}

/* ---------------------------------------------------------------------
 * message_to_indices —— 把 mhash 切成 33 个 6-bit 索引 (PDF §2.3 step ①)
 * ---------------------------------------------------------------------
 * 取位规则: **每字节按 LSB 优先**, 每 6 个连续 bit 拼成一个 index_i;
 * index 内部也是 LSB 在前。
 *
 *      bit n in stream = ( m[n>>3] >> (n & 7) ) & 1
 *      index_i bit j   = bit (6i+j) in stream
 *
 * 这跟 PDF §2.3 step ① 手算 demo (index_0 = m[0] & 0x3F = 6,
 * index_1 = 61) 一字不差。注意它跟 WOTS+ 的 base_w (MSB 优先) 方向**正
 * 好相反**——这是 SPHINCS+ 里最容易踩的坑之一。
 */
static void message_to_indices(uint32_t *indices, const unsigned char *m)
{
    unsigned int i, j;
    unsigned int offset = 0;

    for (i = 0; i < SPX_FORS_TREES; i++) {
        indices[i] = 0;
        for (j = 0; j < SPX_FORS_HEIGHT; j++) {
            /* 把比特流的第 offset 个 bit 写入 indices[i] 的第 j 位 */
            indices[i] ^= ((m[offset >> 3] >> (offset & 0x7)) & 1u) << j;
            offset++;
        }
    }
}

/* ---------------------------------------------------------------------
 * fors_sign —— FORS 完整签名 (PDF §2.3 step ②④, §4.3)
 * ---------------------------------------------------------------------
 * 输入:
 *   m          25 字节 mhash (PDF §4.2 给出, 含 198 bit)
 *   ctx        PUB_SEED / SK_SEED 上下文
 *   fors_addr  ADRS 模板, 已含 layer/tree/kp (来自 hypertree 位置)
 * 输出:
 *   sig 3696 字节: 33 段 (sk_{i, idx_i} ‖ auth_path_i)
 *                  每段 1 + 6 = 7 个 N 字节 = 112 字节
 *   pk  16 字节: pk_FORS = thash(33 个 root, 33, …)
 *
 * 流程 (PDF §2.3):
 *   ① message_to_indices(m) → 33 个 idx_i ∈ [0, 64)
 *   ② 对每棵树 i:
 *        idx_offset = i · 64                     ← 全局编号偏移
 *        a) 写 sig 段开头的 sk_{i, idx_i}        (1 个 N 字节)
 *           ADRS: type=FORSPRF, h=0, tree_index=全局
 *        b) 调 treehashx1(...) 顺手生成
 *             - 第 i 棵树的 root, 写到 roots[i*N..]
 *             - 第 idx_i 个叶子的 auth_path (6 节点 = 6N B),
 *               写到 sig 当前位置之后
 *   ③ pk_FORS = thash(roots, 33, ctx, ADRS_{type=FORSPK})  (PDF §2.3 ③)
 */
void fors_sign(unsigned char *sig, unsigned char *pk,
               const unsigned char *m,
               const spx_ctx *ctx,
               const uint32_t fors_addr[8])
{
    uint32_t indices[SPX_FORS_TREES];          /* 33 个 6-bit 索引 */
    unsigned char roots[SPX_FORS_TREES * SPX_N];  /* 33 × 16 = 528 字节, 装 33 棵 root */
    uint32_t fors_tree_addr[8] = {0};          /* "外层"ADRS, 主要给 sig 段那 sk 用 */
    struct fors_gen_leaf_info fors_info = {0}; /* 回调用的"内层"ADRS 上下文 */
    uint32_t *fors_leaf_addr = fors_info.leaf_addrx;
    uint32_t fors_pk_addr[8] = {0};            /* 最后一次"压 pk_FORS"的 ADRS */
    uint32_t idx_offset;
    unsigned int i;

    /* 3 个 ADRS 都从 fors_addr 继承 layer / tree / kp 三个字段 */
    copy_keypair_addr(fors_tree_addr, fors_addr);
    copy_keypair_addr(fors_leaf_addr, fors_addr);
    copy_keypair_addr(fors_pk_addr,   fors_addr);
    set_type(fors_pk_addr, SPX_ADDR_TYPE_FORSPK);   /* type=4, 压公钥 */

    /* PDF §2.3 step ①: 从 mhash 切 33 个 indices */
    message_to_indices(indices, m);

    /* 主循环: 33 棵 FORS 树, 每棵贡献 sig 的一段 + 1 个 root */
    for (i = 0; i < SPX_FORS_TREES; i++) {
        /* 全局编号偏移: 树 i 的叶子在 ADRS.tree_index 里
         * 占据 [i·64, (i+1)·64) (PDF §2.3 ②a) */
        idx_offset = i * (1 << SPX_FORS_HEIGHT);

        /* (a) 把"被披露的 sk_{i, indices[i]}" 写入签名段
         *     ADRS: type=FORSPRF, h=0, tree_index=全局 */
        set_tree_height(fors_tree_addr, 0);
        set_tree_index (fors_tree_addr, indices[i] + idx_offset);
        set_type       (fors_tree_addr, SPX_ADDR_TYPE_FORSPRF);

        fors_gen_sk(sig, ctx, fors_tree_addr);          /* 写 1 个 N 字节 sk */

        /* 走完 sk 段, 切回 FORSTREE 给 treehashx1 用 */
        set_type(fors_tree_addr, SPX_ADDR_TYPE_FORSTREE);
        sig += SPX_N;

        /* (b) 跑 treehashx1: 同时输出 root_i 和 indices[i] 的 auth_path
         *     - 第 1 个参数: root 输出位置
         *     - 第 2 个参数: auth_path 输出位置 (= sig 当前位置)
         *     - leaf_idx = indices[i]: 标明"哪片叶子要被披露"
         *     - idx_offset: 全局编号在 ADRS.tree_index 里的偏移
         *     - 高度 = SPX_FORS_HEIGHT = 6
         *     - 叶子生成回调 = fors_gen_leafx1 */
        treehashx1(roots + i*SPX_N, sig, ctx,
                 indices[i], idx_offset, SPX_FORS_HEIGHT, fors_gen_leafx1,
                 fors_tree_addr, &fors_info);

        sig += SPX_N * SPX_FORS_HEIGHT;                 /* 跳过 6 个 auth 节点 */
    }

    /* (③) 把 33 个 root 一次 thash 压成 pk_FORS (PDF §2.3 step ③):
     *     pk_FORS = thash(roots, 33, ctx, ADRS_{type=FORSPK}) */
    thash(pk, roots, SPX_FORS_TREES, ctx, fors_pk_addr);
}

/* ---------------------------------------------------------------------
 * fors_pk_from_sig —— 验证用: 从 (FORS_sig, mhash) 重算 pk_FORS (PDF §2.3 step ⑤)
 * ---------------------------------------------------------------------
 * 与 fors_sign 的"逆"版本:
 *   1) message_to_indices(m) → 33 个 idx_i (验证者也算得到, 因为 mhash 公开)
 *   2) 对每棵树 i:
 *        a) sig 当前 N 字节 = sk_{i, idx_i}, 重算 leaf:
 *               leaf = thash(sk, 1, ADRS_{FORSTREE, h=0, idx=全局})
 *        b) compute_root(leaf, idx_i, idx_offset, auth_path 6N B, …)
 *           沿 6 层 Merkle 爬到 root_i', 写入 roots[i*N..]
 *   3) pk_FORS = thash(roots, 33, ADRS_{FORSPK})
 *
 * 验证者**不会**直接拿 pk_FORS' 跟某个公开值比对——它会被喂到
 * hypertree 第 0 层的 wots_pk_from_sig, 任何不一致都会让最终 pk.root
 * 对不上 (sign.c::crypto_sign_verify)。
 */
void fors_pk_from_sig(unsigned char *pk,
                      const unsigned char *sig, const unsigned char *m,
                      const spx_ctx* ctx,
                      const uint32_t fors_addr[8])
{
    uint32_t indices[SPX_FORS_TREES];
    unsigned char roots[SPX_FORS_TREES * SPX_N];
    unsigned char leaf[SPX_N];
    uint32_t fors_tree_addr[8] = {0};
    uint32_t fors_pk_addr[8] = {0};
    uint32_t idx_offset;
    unsigned int i;

    /* ADRS 继承 layer/tree/kp; type 直接设为 FORSTREE / FORSPK */
    copy_keypair_addr(fors_tree_addr, fors_addr);
    copy_keypair_addr(fors_pk_addr,   fors_addr);
    set_type(fors_tree_addr, SPX_ADDR_TYPE_FORSTREE);
    set_type(fors_pk_addr,   SPX_ADDR_TYPE_FORSPK);

    /* 把 mhash 切成 33 个 idx_i (跟签名端用同一函数, 保证算出一样的 indices) */
    message_to_indices(indices, m);

    for (i = 0; i < SPX_FORS_TREES; i++) {
        idx_offset = i * (1 << SPX_FORS_HEIGHT);

        /* 设 ADRS 到这片叶子的位置: h=0, tree_index = 全局 */
        set_tree_height(fors_tree_addr, 0);
        set_tree_index (fors_tree_addr, indices[i] + idx_offset);

        /* (a) 用 sig 段的 sk 重算 leaf:
         *      leaf = thash(sk, 1, ADRS_{FORSTREE, h=0, idx_全局}) */
        fors_sk_to_leaf(leaf, sig, ctx, fors_tree_addr);
        sig += SPX_N;

        /* (b) 沿 auth_path 爬出 root_i' (PDF §2.3 ⑤ 那 6 层迭代):
         *      compute_root() 自己会在 tree_height = 1..6 上做 thash */
        compute_root(roots + i*SPX_N, leaf, indices[i], idx_offset,
                     sig, SPX_FORS_HEIGHT, ctx, fors_tree_addr);
        sig += SPX_N * SPX_FORS_HEIGHT;
    }

    /* (③) 把 33 个 root' 压成 pk_FORS' */
    thash(pk, roots, SPX_FORS_TREES, ctx, fors_pk_addr);
}
