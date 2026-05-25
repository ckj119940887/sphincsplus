/* =====================================================================
 * hash_shake.c —— SPHINCS+ 与"SHAKE 哈希"的接口层（共 4 个函数）
 *
 * 这一份文件实现了 SPHINCS+ 直接调用、且每个都是"对 SHAKE256 的薄
 * 包装"的关键函数：
 *
 *   1) initialize_hash_function() —— SHAKE 版的"占位空操作"
 *   2) prf_addr()                 —— PRF, 派生秘密             见 PDF §1.1
 *   3) gen_message_random()       —— 生成签名随机化值 R         见 PDF §4.1
 *   4) hash_message()             —— 切出 mhash / tree / idx_leaf 见 PDF §4.2
 *
 * 跟它"对等"的还有 thash()，实现在 src/thash_shake_simple.c        见 PDF §1.2
 *
 * SPHINCS+ 协议代码（src/sign.c, src/fors.c, src/wots.c …）通过 hash.h /
 * thash.h 暴露的接口调用上述函数；底层最终全部归约到一次 SHAKE256
 * （由 src/shake_fips202.c + src/shake_engine.c 提供）。
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "address.h"
#include "utils.h"
#include "params.h"
#include "hash.h"
#include "fips202.h"

/*
 * initialize_hash_function —— SHAKE 版本的"哈希实例初始化"
 *
 * 对 SHA2 / Haraka 版本，这个函数会**预吸收 PUB_SEED 到一个内部 SHA 状态**，
 * 以便后续每次哈希都从那个"预热"的状态出发，省一次 PUB_SEED 的吸收。
 *
 * 对 SHAKE 版本（本文件），没有这种优化空间，所以是个空操作。保留这个
 * 接口只是为了让 sign.c 那一份代码能在三种哈希族之间共用（参见 sign.c
 * 里"initialize_hash_function(&ctx)"那几行）。
 */
void initialize_hash_function(spx_ctx* ctx)
{
    (void)ctx; /* 显式标记参数未用, 避免编译器警告 */
}

/* ---------------------------------------------------------------------
 * 1) prf_addr —— PDF §1.1 详解
 * ---------------------------------------------------------------------
 * 角色：把 16 字节主密钥 SK_SEED + 32 字节标签 ADRS, 经 SHAKE256 派生
 *       出 16 字节"伪随机"子密钥。整个 SPHINCS+ 里 **SK_SEED 只在这里
 *       出现**, 其他地方都看不到它。
 *
 * 公式：
 *      sk = SHAKE256( PUB_SEED ‖ ADRS ‖ SK_SEED ,  输出 N = 16 字节 )
 *           └─16 B─┘  └─32 B─┘  └─16 B─┘
 *           输入总长度 = 2·N + SPX_ADDR_BYTES = 16 + 32 + 16 = 64 字节
 *
 * 谁在调：
 *   - src/wotsx1.c::wots_gen_leafx1, ADRS.type = SPX_ADDR_TYPE_WOTSPRF (5)
 *       → 派生 35 条 WOTS+ 链的起点 sk_i
 *   - src/fors.c::fors_gen_sk,       ADRS.type = SPX_ADDR_TYPE_FORSPRF (6)
 *       → 派生 33 × 64 = 2112 个 FORS 叶子私钥 sk_{i,j}
 *
 * 为什么这两类调用不会撞输出：
 *   两次 prf_addr 即使其它字段都相同, type 字段 (5 vs 6) 必不同, 因此
 *   ADRS 整体不同, 64 字节 SHAKE256 输入不同, 输出 16 字节几乎必然不同。
 *   这就是"用 ADRS 一个字段做全协议域分离"的体现 (PDF §1)。
 */
void prf_addr(unsigned char *out, const spx_ctx *ctx,
              const uint32_t addr[8])
{
    unsigned char buf[2*SPX_N + SPX_ADDR_BYTES];   /* 16 + 32 + 16 = 64 字节 */

    /* 按 PDF §1.1 公式的顺序拼输入: PUB_SEED ‖ ADRS ‖ SK_SEED */
    memcpy(buf,                          ctx->pub_seed, SPX_N);          /* [ 0..15] PUB_SEED */
    memcpy(buf + SPX_N,                  addr,          SPX_ADDR_BYTES); /* [16..47] ADRS     */
    memcpy(buf + SPX_N + SPX_ADDR_BYTES, ctx->sk_seed,  SPX_N);          /* [48..63] SK_SEED  */

    /* 一次性 SHAKE256: 64 B 输入 → 16 B 输出 */
    shake256(out, SPX_N, buf, 2*SPX_N + SPX_ADDR_BYTES);
}

/* ---------------------------------------------------------------------
 * 2) gen_message_random —— PDF §4.1 详解
 * ---------------------------------------------------------------------
 * 角色：在签名开头计算"随机化值 R", 长度 SPX_N = 16 字节。R 既会被
 *       写到签名头部 (供验证者读取), 也会喂给 hash_message() 决定 mhash。
 *
 * 公式：
 *      R = SHAKE256( SK_PRF ‖ optrand ‖ M ,  输出 N = 16 字节 )
 *
 *      - SK_PRF (16 B) : 主密钥的"伪随机性键"分量, 见 sk 的布局
 *                        sk = [SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root]
 *      - optrand (16 B): 来自 randombytes(), 让 R 在每次签名时不同;
 *                        若 RNG 失效全为 0, 退化成确定性 PRF, 仍然安全。
 *      - M             : 用户消息, 任意长度
 *
 * 用增量 SHAKE 接口的原因：M 长度任意 (可能几 GB), 不想先整体复制进
 * 一个临时大缓冲。
 *
 * 谁在调：sign.c::crypto_sign_signature() 一处。
 */
void gen_message_random(unsigned char *R, const unsigned char *sk_prf,
                        const unsigned char *optrand,
                        const unsigned char *m, unsigned long long mlen,
                        const spx_ctx *ctx)
{
    (void)ctx;            /* SHAKE 版用不到 ctx, 显式忽略 */
    uint64_t s_inc[26];   /* 25 words of state + 1 position counter, 见 §1 末尾 SHAKE 接口 */

    /* 按 PDF §4.1 的顺序吸收 SK_PRF, optrand, M; 三段都用增量接口 */
    shake256_inc_init(s_inc);
    shake256_inc_absorb(s_inc, sk_prf,  SPX_N);   /* 16 B 私有 PRF 键      */
    shake256_inc_absorb(s_inc, optrand, SPX_N);   /* 16 B 签名时新鲜随机数 */
    shake256_inc_absorb(s_inc, m,       mlen);    /* mlen B 用户消息       */
    shake256_inc_finalize(s_inc);

    /* squeeze 出 R, 长度 = SPX_N = 16 字节 */
    shake256_inc_squeeze(R, SPX_N, s_inc);
}

/* ---------------------------------------------------------------------
 * 3) hash_message —— PDF §4.2 详解
 * ---------------------------------------------------------------------
 * 角色：把 (R, PK, M) 三段一起喂进 SHAKE256, 切出三件套:
 *
 *      mhash     (SPX_FORS_MSG_BYTES = 25 B, 共 198 bit) → 给 FORS 签
 *      tree      (SPX_TREE_BITS     = 63 bit)            → 选 hypertree 底层
 *                                                          第几棵 Merkle 子树
 *      idx_leaf  (SPX_LEAF_BITS     = 3  bit)            → 选该子树里
 *                                                          第几个 WOTS+
 *
 * 总 squeeze 长度 = SPX_DGST_BYTES = 25 + 8 + 1 = 34 字节。
 *
 * 公式（PDF §4.2）:
 *      SHAKE256_inc( R ‖ PK ‖ M ) → squeeze 34 B → (mhash, tree, idx_leaf)
 *      tree     = bytes_to_ull(tree 段 8 B, big-endian) & ((1<<63) - 1)
 *      idx_leaf = bytes_to_ull(leaf 段 1 B, big-endian) & ((1<<3)  - 1)
 *
 * 把 PK 也吸收进去的安全意义：让 (mhash, tree, idx_leaf) **绑定到具体
 * 公钥**, 攻击者无法跨密钥重放同一组索引。
 *
 * 谁在调：sign.c::crypto_sign_signature 和 crypto_sign_verify 各一处,
 * 二者得算出"一字不差"的 (mhash, tree, idx_leaf), 否则签名/验证对不上。
 */
void hash_message(unsigned char *digest, uint64_t *tree, uint32_t *leaf_idx,
                  const unsigned char *R, const unsigned char *pk,
                  const unsigned char *m, unsigned long long mlen,
                  const spx_ctx *ctx)
{
    (void)ctx;

    /* --- 各字段在 squeeze 输出里的位置 (常量, 编译期算出) -----------
     * 对 shake-128f: SPX_FORS_HEIGHT = 6, SPX_FORS_TREES = 33,
     *                SPX_TREE_HEIGHT = 3, SPX_D = 22
     * 所以:
     *      SPX_FORS_MSG_BYTES = ceil(6 · 33 / 8)             = 25
     *      SPX_TREE_BITS      = 3 · (22 - 1)                  = 63
     *      SPX_TREE_BYTES     = ceil(63 / 8)                  = 8
     *      SPX_LEAF_BITS      = 3
     *      SPX_LEAF_BYTES     = ceil(3 / 8)                   = 1
     *      SPX_DGST_BYTES     = 25 + 8 + 1                    = 34
     */
#define SPX_TREE_BITS (SPX_TREE_HEIGHT * (SPX_D - 1))
#define SPX_TREE_BYTES ((SPX_TREE_BITS + 7) / 8)
#define SPX_LEAF_BITS SPX_TREE_HEIGHT
#define SPX_LEAF_BYTES ((SPX_LEAF_BITS + 7) / 8)
#define SPX_DGST_BYTES (SPX_FORS_MSG_BYTES + SPX_TREE_BYTES + SPX_LEAF_BYTES)

    unsigned char buf[SPX_DGST_BYTES];     /* 34 字节 */
    unsigned char *bufp = buf;
    uint64_t s_inc[26];

    /* (a) 增量吸收 R, PK, M (三段任意长度, 拼好之后跑一次 SHAKE) ------ */
    shake256_inc_init(s_inc);
    shake256_inc_absorb(s_inc, R,  SPX_N);          /* 16 B 随机化值 */
    shake256_inc_absorb(s_inc, pk, SPX_PK_BYTES);   /* 32 B = PUB_SEED ‖ root */
    shake256_inc_absorb(s_inc, m,  mlen);           /* mlen B 用户消息 */
    shake256_inc_finalize(s_inc);
    shake256_inc_squeeze(buf, SPX_DGST_BYTES, s_inc);

    /* (b) 把 squeeze 输出切成三段 -------------------------------------- */

    /*  ① 前 25 B 直接复制到 digest, 这就是给 FORS 用的 mhash (PDF §4.2 ①) */
    memcpy(digest, bufp, SPX_FORS_MSG_BYTES);
    bufp += SPX_FORS_MSG_BYTES;

#if SPX_TREE_BITS > 64
    #error For given height and depth, 64 bits cannot represent all subtrees
#endif

    /*  ② 中间 8 B → tree 字段; 解码成 uint64 再 mask 出低 63 bit
     *      (PDF §4.2 ②: tree 选定 hypertree 底层哪棵子树, 范围 [0, 2^63)) */
    if (SPX_D == 1) {
        *tree = 0;
    } else {
        *tree = bytes_to_ull(bufp, SPX_TREE_BYTES);
        *tree &= (~(uint64_t)0) >> (64 - SPX_TREE_BITS);
    }
    bufp += SPX_TREE_BYTES;

    /*  ③ 最后 1 B → idx_leaf; 解码后 mask 出低 3 bit
     *      (PDF §4.2 ③: idx_leaf 选定子树里 8 个 WOTS+ 中的一个) */
    *leaf_idx = (uint32_t)bytes_to_ull(bufp, SPX_LEAF_BYTES);
    *leaf_idx &= (~(uint32_t)0) >> (32 - SPX_LEAF_BITS);
}
