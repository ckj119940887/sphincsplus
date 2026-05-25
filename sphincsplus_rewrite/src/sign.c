/* =====================================================================
 * sign.c —— SPHINCS+ 顶层 API: KeyGen / Sign / Verify
 *
 * 这是把 §1–§4 所有组件串起来的"指挥层"。一切流程都在这里调度:
 *   1) crypto_sign_keypair        —— 生成 (pk, sk)             PDF §3
 *   2) crypto_sign_seed_keypair   —— 同上, 但从外部 seed 派生
 *   3) crypto_sign_signature      —— 签消息, 输出 detached 签名 PDF §4
 *   4) crypto_sign_verify         —— 验 detached 签名           PDF §5
 *   5) crypto_sign / sign_open    —— 把签名+消息打/拆包的便利封装
 *
 * 公私钥布局 (16 字节 N = SPX_N):
 *   sk  = SK_SEED ‖ SK_PRF  ‖ PUB_SEED ‖ root    (4·N = 64 字节)
 *   pk  =                     PUB_SEED ‖ root    (2·N = 32 字节)
 *
 * 签名布局 (PDF §4):
 *   sig = R                              (N = 16 字节)
 *       ‖ FORS_sig                       (SPX_FORS_BYTES = 3696)
 *       ‖ (WOTS_sig_0 ‖ auth_0)          (560 + 48 = 608)
 *       ‖ (WOTS_sig_1 ‖ auth_1)
 *       ‖ ...
 *       ‖ (WOTS_sig_{D-1} ‖ auth_{D-1})
 *   总 SPX_BYTES = 17088 字节
 *
 * 整体流程对照 PDF §0 那张大图:
 *   ① 随机化 R                   (gen_message_random)
 *   ② 摘要 + 路径选择            (hash_message → mhash, tree, idx_leaf)
 *   ③ FORS 签 mhash              (fors_sign  → FORS_sig, pk_FORS)
 *   ④ Hypertree 22 层 WOTS+      (merkle_sign 循环)
 *   ⑤ 拼装签名
 * ===================================================================== */

#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "api.h"
#include "params.h"
#include "wots.h"
#include "fors.h"
#include "hash.h"
#include "thash.h"
#include "address.h"
#include "randombytes.h"
#include "utils.h"
#include "merkle.h"

/* ---- 长度查询 API (KAT 测试和上层应用调用) ---- */

unsigned long long crypto_sign_secretkeybytes(void) { return CRYPTO_SECRETKEYBYTES; }
unsigned long long crypto_sign_publickeybytes(void) { return CRYPTO_PUBLICKEYBYTES; }
unsigned long long crypto_sign_bytes(void)          { return CRYPTO_BYTES;          }
unsigned long long crypto_sign_seedbytes(void)      { return CRYPTO_SEEDBYTES;      }

/* =====================================================================
 * 1) crypto_sign_seed_keypair —— 从 seed 派生 (pk, sk)           PDF §3
 * =====================================================================
 * 输入:
 *   seed       3·N = 48 字节, 排列为 SK_SEED ‖ SK_PRF ‖ PUB_SEED
 *
 * 输出:
 *   sk = SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root      (64 字节)
 *   pk =                      PUB_SEED ‖ root    (32 字节)
 *
 * 整个 KeyGen **唯一耗时**的步骤是 merkle_gen_root() —— 它要把顶层
 * 子树 (layer = D-1) 的 2^H = 8 个 WOTS+ 公钥全算出来, 再用 Merkle
 * 合并到 root。这 8 个 WOTS+ 各需 561 次 SHAKE256, 加上 7 次 Merkle
 * thash, 共 ~4500 次 SHAKE256 调用, 在现代机器上 ~毫秒级。
 *
 * 其余字段全是简单 memcpy: SK_SEED / SK_PRF / PUB_SEED 直接从 seed
 * 抄, root 由 merkle_gen_root 算完后写到 sk[3N..4N) 再镜像到 pk[N..2N)。
 */
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed)
{
    spx_ctx ctx;

    /* (a) 把 seed 三段 (SK_SEED ‖ SK_PRF ‖ PUB_SEED) 抄到 sk 前 3·N 字节 */
    memcpy(sk, seed, CRYPTO_SEEDBYTES);

    /* (b) 公钥前 N 字节 = PUB_SEED (= sk[2N..3N)) */
    memcpy(pk, sk + 2 * SPX_N, SPX_N);

    /* (c) 把 PUB_SEED, SK_SEED 装进 ctx, 给后续 hash 调用复用 */
    memcpy(ctx.pub_seed, pk, SPX_N);
    memcpy(ctx.sk_seed, sk, SPX_N);

    /* (d) 让 hash 实例做"哈希族特有"的初始化; 对 SHAKE 是空操作.
     *     对 SHA2 / Haraka 会预吸收 PUB_SEED 到内部状态作优化. */
    initialize_hash_function(&ctx);

    /* (e) 算顶层子树 root, 写入 sk[3N..4N) (PDF §3 KeyGen).
     *     merkle_gen_root 内部调 merkle_sign(idx_leaf=0xFFFFFFFF), 它不
     *     输出任何签名/auth_path, 但会把整棵子树构建完成. */
    merkle_gen_root(sk + 3 * SPX_N, &ctx);

    /* (f) 把 root 也复制到 pk[N..2N), 完成公钥 */
    memcpy(pk + SPX_N, sk + 3 * SPX_N, SPX_N);

    return 0;
}

/* =====================================================================
 * 2) crypto_sign_keypair —— 从 randombytes 随机生成 (pk, sk)
 * ===================================================================== */
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk)
{
    unsigned char seed[CRYPTO_SEEDBYTES];

    /* 从系统 RNG 拿 48 字节随机数, 作 seed */
    randombytes(seed, CRYPTO_SEEDBYTES);

    return crypto_sign_seed_keypair(pk, sk, seed);
}

/* =====================================================================
 * 3) crypto_sign_signature —— 给消息 M 算 detached 签名               PDF §4
 * =====================================================================
 * 输入:
 *   m, mlen   用户消息 (任意长度)
 *   sk        4·N = 64 字节, 含 SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root
 * 输出:
 *   sig       SPX_BYTES = 17088 字节 detached 签名
 *   *siglen   = SPX_BYTES
 *
 * 整体对照 PDF §0 那张大图 + §4.1..§4.5:
 *   ① 生成 R                 = SHAKE256(SK_PRF ‖ optrand ‖ M)
 *   ② 算 (mhash, tree, idx_leaf) = SHAKE256(R ‖ PK ‖ M) → 切 34 字节
 *   ③ FORS_sign(mhash) → FORS_sig (3696 B), root (= pk_FORS)
 *   ④ 22 层循环, 每层 merkle_sign 输出 (WOTS_sig ‖ auth), root 升级到上层
 *   ⑤ siglen = SPX_BYTES
 *
 * 关键: 变量 root 是"接力棒":
 *   起始: root ≡ pk_FORS (FORS 输出)
 *   每层: root 被 merkle_sign 覆盖为本层 subroot, 给下一层当"消息"
 *   终态: root = 顶层子树 root, 应与 pk.root 一致 (但本函数不显式比对,
 *         因为攻击者无法影响这条路径, 由验证端做最终比对)
 */
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk)
{
    spx_ctx ctx;

    /* sk 各段指针 (sk 布局: SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root) */
    const unsigned char *sk_prf = sk + SPX_N;
    const unsigned char *pk     = sk + 2 * SPX_N;     /* = PUB_SEED ‖ root */

    unsigned char optrand[SPX_N];             /* 16 字节, 每签一次新鲜随机 */
    unsigned char mhash[SPX_FORS_MSG_BYTES];  /* 25 字节, FORS 要签的位串 */
    unsigned char root[SPX_N];                /* 接力棒: 上一层 root → 下一层 "消息" */
    uint32_t i;
    uint64_t tree;                            /* 63-bit, 选 hypertree 底层子树 */
    uint32_t idx_leaf;                        /* 3-bit, 选子树里第几个 WOTS+ */

    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};

    /* (a) 装好 ctx: PUB_SEED 和 SK_SEED 给后续 hash 调用 */
    memcpy(ctx.sk_seed,  sk, SPX_N);
    memcpy(ctx.pub_seed, pk, SPX_N);
    initialize_hash_function(&ctx);

    /* 预设 ADRS 类型 (后面循环里会调 set_layer_addr / set_tree_addr / set_keypair_addr): */
    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);      /* 0: WOTS+ 链 */
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);  /* 2: Merkle 节点 */

    /* --- ① 随机化 R (PDF §4.1) ----------------------------------------
     * randombytes 拿 16 字节 optrand; 如果 RNG 全 0, R 也仍然是合法的
     * 确定性 PRF 输出. R 直接写到 sig 开头. */
    randombytes(optrand, SPX_N);
    gen_message_random(sig, sk_prf, optrand, m, mlen, &ctx);

    /* --- ② 消息摘要 + 选择路径 (PDF §4.2) ------------------------------
     * 把 (R, PK, M) 喂进 SHAKE256, squeeze 34 字节, 切出:
     *     mhash    (25 B) ── 给 FORS 签
     *     tree     (8 B → 63 bit) ── 选 hypertree 底层子树
     *     idx_leaf (1 B → 3 bit)  ── 选子树里第几个 WOTS+
     * 这两个索引"绑定到 PK", 攻击者无法跨密钥重放. */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;     /* sig 指针向前推, 已写 R, 接下来写 FORS_sig */

    /* --- ③ FORS 签 mhash (PDF §4.3, §2.3) ------------------------------
     * 用 (tree, idx_leaf) 作为 ADRS 的 (tree, kp), 表示"这次签名挂在
     * hypertree 底层 [tree] 棵子树 [idx_leaf] 号 WOTS+ 下面那棵 FORS"。
     *
     * fors_sign() 内部:
     *   - 把 mhash 切成 33 个 6-bit indices (PDF §2.3 step ①)
     *   - 对每棵 FORS 树, 披露 (sk_{i,idx_i} ‖ auth_path_i)
     *   - 合并 33 个 root 得到 pk_FORS, 写入 root[] */
    set_tree_addr   (wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);
    fors_sign(sig, root, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;          /* FORS_sig = 3696 字节 */

    /* --- ④ Hypertree 22 层 WOTS+ + Merkle (PDF §4.4) -------------------
     * 每层做一次:
     *   - 用本层的 (tree, idx_leaf) 取一个 WOTS+ 密钥对
     *   - WOTS+ 签 root (= 上一层的 subroot 或 pk_FORS)
     *   - merkle_sign 顺便算出本层 subroot, 写回 root (供下一层用)
     *   - 更新 (tree, idx_leaf): 把 idx_leaf 提取出来, tree 右移 H 位
     */
    for (i = 0; i < SPX_D; i++)
    {
        /* 设 ADRS 到本层: layer = i, tree = 当前 tree 值 */
        set_layer_addr(tree_addr, i);
        set_tree_addr (tree_addr, tree);

        /* wots_addr 与 tree_addr 共享 (layer, tree); kp 单独设 idx_leaf */
        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr (wots_addr, idx_leaf);

        /* 写本层 (WOTS+ 签 ‖ auth_path) 进 sig, 同时把 root 升级到本层
         * subroot (PDF §4.4 demo): */
        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N;  /* 608 字节 */

        /* 更新坐标爬上一层 (PDF §4.4):
         *   下层 idx_leaf = 当前 tree 的低 H 位 (子树里选哪个 WOTS+)
         *   下层 tree     = 当前 tree 右移 H 位 (上一层用更少子树编号) */
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1));
        tree     = tree >> SPX_TREE_HEIGHT;
    }

    /* --- ⑤ 完成 ---------------------------------------------------------
     * 至此 sig 已写完所有 SPX_BYTES 字节: R ‖ FORS_sig ‖ 22 段
     * (WOTS_sig ‖ auth)。root 此时是"顶层 subroot", 验证端会拿它跟
     * pk.root 比对. */
    *siglen = SPX_BYTES;

    return 0;
}

/* =====================================================================
 * 4) crypto_sign_verify —— 验证 detached 签名                       PDF §5
 * =====================================================================
 * 工作方式 = crypto_sign_signature 的"镜像":
 *   ① 读出 R = sig[0..N)
 *   ② 重算 (mhash, tree, idx_leaf) = hash_message(R, PK, M)
 *   ③ FORS_pk_from_sig(mhash, FORS_sig) → pk_FORS' 写入 root
 *   ④ 22 层向上爬: 每层 wots_pk_from_sig → leaf → compute_root → subroot
 *      把 subroot 当作"上一层的消息"
 *   ⑤ 最后比对算出的 top root 是否等于 pk.root, 不等 → 拒绝
 *
 * 一个 bit 的篡改 (无论是篡改 M 还是 sig 任意位置) 都会让某层的 root'
 * 跟真实 root 不一致, 不一致沿链一路传到顶, 最终 memcmp 就会失败.
 * 这正是 §0 demo "verify(tampered) rejected" 的核心机制.
 */
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    spx_ctx ctx;
    const unsigned char *pub_root = pk + SPX_N;     /* 公钥后 N 字节 = pk.root */
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char wots_pk[SPX_WOTS_BYTES];          /* 35 个 chain_end, 560 字节 */
    unsigned char root[SPX_N];                      /* "接力棒" */
    unsigned char leaf[SPX_N];                      /* 本层 Merkle 叶子 */
    unsigned int i;
    uint64_t tree;
    uint32_t idx_leaf;

    uint32_t wots_addr[8]    = {0};
    uint32_t tree_addr[8]    = {0};
    uint32_t wots_pk_addr[8] = {0};

    /* (a) 长度必须严格匹配; 一字之差都拒绝 */
    if (siglen != SPX_BYTES)
    {
        return -1;
    }

    /* (b) 装 ctx 和 ADRS 类型 */
    memcpy(ctx.pub_seed, pk, SPX_N);
    initialize_hash_function(&ctx);

    set_type(wots_addr,    SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr,    SPX_ADDR_TYPE_HASHTREE);
    set_type(wots_pk_addr, SPX_ADDR_TYPE_WOTSPK);

    /* --- ② 重算 (mhash, tree, idx_leaf) ------------------------------- */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;     /* 跳过 R 段 */

    /* --- ③ FORS_pk_from_sig 重算 pk_FORS, 写入 root ------------------- */
    set_tree_addr   (wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);
    fors_pk_from_sig(root, sig, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;     /* 跳过 FORS_sig */

    /* --- ④ 22 层向上爬 Hypertree -------------------------------------- */
    for (i = 0; i < SPX_D; i++)
    {
        /* 本层 ADRS */
        set_layer_addr(tree_addr, i);
        set_tree_addr (tree_addr, tree);

        copy_subtree_addr(wots_addr,    tree_addr);
        set_keypair_addr (wots_addr,    idx_leaf);
        copy_keypair_addr(wots_pk_addr, wots_addr);

        /* (i) 从 WOTS+ 签名 + "消息" (= root) 恢复 35 个 chain_end (PDF §2.2 step ⑦) */
        wots_pk_from_sig(wots_pk, sig, root, &ctx, wots_addr);
        sig += SPX_WOTS_BYTES;

        /* (ii) 把 35 个 chain_end 压成 16 字节 leaf (PDF §2.2 step ⑤) */
        thash(leaf, wots_pk, SPX_WOTS_LEN, &ctx, wots_pk_addr);

        /* (iii) 沿 auth_path 从 leaf 爬到本层 subroot, 覆盖 root */
        compute_root(root, leaf, idx_leaf, 0, sig, SPX_TREE_HEIGHT,
                     &ctx, tree_addr);
        sig += SPX_TREE_HEIGHT * SPX_N;     /* 跳过 auth_path */

        /* 更新坐标爬上一层 (跟 sign 那段对称) */
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1));
        tree     = tree >> SPX_TREE_HEIGHT;
    }

    /* --- ⑤ 顶层 root 必须等于 pk.root ---------------------------------- */
    if (memcmp(root, pub_root, SPX_N))
    {
        return -1;
    }

    return 0;
}

/* =====================================================================
 * 5) crypto_sign / crypto_sign_open —— 把签名+消息打/拆包
 * =====================================================================
 * NIST PQC API 兼容封装:
 *   crypto_sign      把 (sig, m) 拼成 sm = sig ‖ m
 *   crypto_sign_open 反过来拆出 m
 */
int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk)
{
    size_t siglen;

    crypto_sign_signature(sm, &siglen, m, (size_t)mlen, sk);

    /* 在签名后面附上原消息 */
    memmove(sm + SPX_BYTES, m, mlen);
    *smlen = siglen + mlen;

    return 0;
}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk)
{
    /* (a) 签名长度合理性检查 */
    if (smlen < SPX_BYTES)
    {
        memset(m, 0, smlen);
        *mlen = 0;
        return -1;
    }

    *mlen = smlen - SPX_BYTES;

    /* (b) 真正调验证 */
    if (crypto_sign_verify(sm, SPX_BYTES, sm + SPX_BYTES, (size_t)*mlen, pk))
    {
        /* 验证失败: 清掉输出, 返回错误 */
        memset(m, 0, smlen);
        *mlen = 0;
        return -1;
    }

    /* (c) 验证成功: 把消息搬到 m 缓冲. memmove 是因为可能 m == sm + N */
    memmove(m, sm + SPX_BYTES, *mlen);

    return 0;
}
