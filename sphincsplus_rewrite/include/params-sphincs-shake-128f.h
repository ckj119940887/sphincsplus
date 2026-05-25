/* =====================================================================
 * params-sphincs-shake-128f.h —— SPHINCS+ shake-128f 全部参数常量
 *
 * 这一份是整个项目的"数字字典"。每个 SPX_* 常量都对应 PDF §0 末尾那张
 * 参数表里的某一行。改其它参数集 (shake-128s / 192f / 256f / ...) 只要
 * 调几个原始值, 后面的派生量都会自动跟着算对。
 *
 * 命名约定 (NIST SLH-DSA / FIPS-205 一致):
 *   n          = 哈希输出长度 (字节)  ──── 决定安全级别
 *   h          = hypertree 总高度
 *   d          = hypertree 子树层数
 *   h'         = h / d  (每棵子树高度)
 *   a          = FORS 单棵树高度
 *   k          = FORS 树的棵数
 *   w          = WOTS+ Winternitz 参数
 *   ℓ₁, ℓ₂, ℓ = WOTS+ 链数 (消息 / 校验和 / 总和)
 * ===================================================================== */
#ifndef SPX_PARAMS_H
#define SPX_PARAMS_H

/* 命名空间宏: 让所有"内部"函数名都以 SPX_ 前缀出现, 避免和上层代码
 * 冲突。例如 SPX_NAMESPACE(thash) → SPX_thash。本 rewrite 单一参数集,
 * 这个其实可有可无, 保留是为了和 ref/ 接口一致 */
#define SPX_NAMESPACE(s) SPX_##s

/* ===================================================================
 * (1) 基础参数 —— 决定整个方案的安全级别和性能档位
 * =================================================================== */

/* SPX_N = n = 16 字节 = 128 bit
 * 所有"哈希输出 / 节点值 / 种子 / root / R"都是 N 字节。
 * 这是 SPHINCS+ 安全级别的总开关 (16=128bit, 24=192bit, 32=256bit)。
 * PDF §0 表 / §2.2 参数表 / §4.2 都反复用到 */
#define SPX_N 16

/* SPX_FULL_HEIGHT = h = 66
 * 整棵 hypertree 的总高度; 决定了能签的消息数上限 ≈ 2^66 */
#define SPX_FULL_HEIGHT 66

/* SPX_D = d = 22
 * hypertree 切成 22 层子树, 每条签名路径上 22 棵子树各贡献 1 个 WOTS+ */
#define SPX_D 22

/* SPX_FORS_HEIGHT = a = 6
 * 每棵 FORS 树高 6, 即每棵 2^6 = 64 个叶子。PDF §2.3 ②d 树形图 */
#define SPX_FORS_HEIGHT 6

/* SPX_FORS_TREES = k = 33
 * FORS 共 33 棵独立 Merkle 树, mhash 切 33 段、每段 6 bit。PDF §2.3 ① */
#define SPX_FORS_TREES 33

/* SPX_WOTS_W = w = 16
 * WOTS+ 链宽度; 每个位置 d_i ∈ [0, w-1]。决定链长 (w-1=15) 和 digit 位数. */
#define SPX_WOTS_W 16

/* 备注: 选择哪个哈希函数 (SHAKE / SHA2 / Haraka) 不由这里的 #define 决定,
 * 而是由"链接哪个 hash_*.c 文件"决定。本 rewrite 链 hash_shake.c. */

/* SPX_ADDR_BYTES = ADRS 长度, 永远 32 字节 (PDF §1) */
#define SPX_ADDR_BYTES 32

/* ===================================================================
 * (2) WOTS+ 派生参数 —— 从 (n, w) 自动算出 (ℓ₁, ℓ₂, ℓ)
 * =================================================================== */

/* SPX_WOTS_LOGW = log₂(w)
 * w=16 ⇒ log_w=4, 每个 digit 占 4 bit (即 1 nibble) */
#if SPX_WOTS_W == 256
    #define SPX_WOTS_LOGW 8
#elif SPX_WOTS_W == 16
    #define SPX_WOTS_LOGW 4
#else
    #error SPX_WOTS_W assumed 16 or 256
#endif

/* SPX_WOTS_LEN1 = ℓ₁ = 8·n / log_w = 32
 * 把 16 字节消息切成 32 个 4-bit digit (PDF §2.2 step ①) */
#define SPX_WOTS_LEN1 (8 * SPX_N / SPX_WOTS_LOGW)

/* SPX_WOTS_LEN2 = ℓ₂ = floor(log_w(ℓ₁·(w-1))) + 1
 * 校验和需要多少个 digit. 该宏用编译期 #if 来"查表":
 *   w=16, n=16 ⇒ ℓ₂ = 3 (因为 32·15 = 480 装得下 4096 = 16³) */
#if SPX_WOTS_W == 256
    #if SPX_N <= 1
        #define SPX_WOTS_LEN2 1
    #elif SPX_N <= 256
        #define SPX_WOTS_LEN2 2
    #else
        #error Did not precompute SPX_WOTS_LEN2 for n outside {2, .., 256}
    #endif
#elif SPX_WOTS_W == 16
    #if SPX_N <= 8
        #define SPX_WOTS_LEN2 2
    #elif SPX_N <= 136
        #define SPX_WOTS_LEN2 3
    #elif SPX_N <= 256
        #define SPX_WOTS_LEN2 4
    #else
        #error Did not precompute SPX_WOTS_LEN2 for n outside {2, .., 256}
    #endif
#endif

/* SPX_WOTS_LEN = ℓ = ℓ₁ + ℓ₂ = 35
 * WOTS+ 共 35 条链 (32 条消息 + 3 条校验和), PDF §2.2 结构图 */
#define SPX_WOTS_LEN (SPX_WOTS_LEN1 + SPX_WOTS_LEN2)

/* SPX_WOTS_BYTES = ℓ·n = 560 字节
 * 一份 WOTS+ 签名 (或一份 WOTS+ 公钥"展开形式") 的长度 */
#define SPX_WOTS_BYTES (SPX_WOTS_LEN * SPX_N)

/* WOTS+ "展开公钥" = 35 个 chain_end, 跟 WOTS_BYTES 同长 */
#define SPX_WOTS_PK_BYTES SPX_WOTS_BYTES

/* ===================================================================
 * (3) Hypertree 子树高度 —— h' = h / d
 * =================================================================== */

/* SPX_TREE_HEIGHT = h' = h/d = 66/22 = 3
 * 每棵 Merkle 子树高度 3, 共 2^3 = 8 个 WOTS+ 叶子 (PDF §2.4) */
#define SPX_TREE_HEIGHT (SPX_FULL_HEIGHT / SPX_D)

#if SPX_TREE_HEIGHT * SPX_D != SPX_FULL_HEIGHT
    #error SPX_D should always divide SPX_FULL_HEIGHT
#endif

/* ===================================================================
 * (4) FORS 派生参数
 * =================================================================== */

/* SPX_FORS_MSG_BYTES = ⌈k·a / 8⌉ = ⌈33·6/8⌉ = 25
 * mhash 长度 (字节), 含 198 bit 给 33 棵 FORS 树各分 6 bit (PDF §4.2) */
#define SPX_FORS_MSG_BYTES ((SPX_FORS_HEIGHT * SPX_FORS_TREES + 7) / 8)

/* SPX_FORS_BYTES = k·(a+1)·n = 33·7·16 = 3696
 * 一份完整 FORS 签名长度: 33 段 × (1 个 sk + a 个 auth) × n B (PDF §2.3 step ④) */
#define SPX_FORS_BYTES ((SPX_FORS_HEIGHT + 1) * SPX_FORS_TREES * SPX_N)

/* SPX_FORS_PK_BYTES = pk_FORS 长度 = N = 16 (PDF §2.3 step ③) */
#define SPX_FORS_PK_BYTES SPX_N

/* ===================================================================
 * (5) 最终 SPHINCS+ 输出长度
 * =================================================================== */

/* SPX_BYTES = 一份完整签名长度
 *   = R (N)
 *   + FORS_sig (3696)
 *   + 22 层 × (WOTS+ sig 560 + auth 3·N=48)
 *   = 16 + 3696 + 22·608
 *   = 17088 字节 (PDF §0 + §4 末尾) */
#define SPX_BYTES (SPX_N + SPX_FORS_BYTES + SPX_D * SPX_WOTS_BYTES +\
                   SPX_FULL_HEIGHT * SPX_N)

/* 公钥 = PUB_SEED ‖ root, 32 字节 */
#define SPX_PK_BYTES (2 * SPX_N)

/* 私钥 = SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root, 64 字节
 * (后两段跟公钥重合, 是冗余存储, 方便快速访问)  */
#define SPX_SK_BYTES (2 * SPX_N + SPX_PK_BYTES)

/* (6) ADRS 字段在 32 字节里的字节偏移 (跟 SHAKE 版有关) */
#include "shake_offsets.h"

#endif
