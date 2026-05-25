/* =====================================================================
 * context.h —— SPHINCS+ 运行时上下文 spx_ctx
 *
 * 这是一个**最简极的"包"**, 用来把"几乎所有 hash 调用都要带的两个种子"
 * 一次性带在身上, 避免每次调用都传 8 个指针。
 *
 * SHAKE 版只有两个字段:
 *
 *   pub_seed (16 B)  公开种子, 进每次 prf_addr / thash 输入开头, 跟 ADRS
 *                    一起做"域分离的 key"。也是 pk 前 N 字节本身。
 *
 *   sk_seed  (16 B)  私有种子, 只进 prf_addr 末尾用来派生子密钥。是
 *                    整个 SPHINCS+ 私钥的"种子"——4·N 字节 sk 的前 N 字节。
 *
 * SHA2 / Haraka 版会额外缓存一些"预吸收 PUB_SEED 后的内部哈希状态",
 * 用来跳过重复吸收 PUB_SEED 的开销 (见 #ifdef 块)。SHAKE 没有这种优化
 * 空间, 所以那些字段不存在。
 *
 * 注意:
 *   spx_ctx 在调用栈上分配 (32 字节, 见 sign.c), 不存盘; 它和密钥的实际
 *   存盘格式 sk / pk 没有任何关系——只是"调函数时带在身上"。
 * ===================================================================== */
#ifndef SPX_CONTEXT_H
#define SPX_CONTEXT_H

#include <stdint.h>

#include "params.h"

typedef struct {
    /* 公开种子: 跟 ADRS 一起当做哈希调用的"标签"
     * 在所有 hash_*.c / thash_*.c 里它都是 SHAKE256 输入的第一段 */
    uint8_t pub_seed[SPX_N];

    /* 私有种子: 整个 SPHINCS+ 的主密钥
     * 在 hash_shake.c::prf_addr 里, 它是 SHAKE256 输入的最后一段。
     * 整个项目里 SK_SEED **只出现在 prf_addr 内部**, 其它任何函数
     * 都接触不到——这是 PDF §1.1 末尾强调的"秘密世界唯一入口" */
    uint8_t sk_seed[SPX_N];

#ifdef SPX_SHA2
    /* (SHA2 版才有) 预吸收 PUB_SEED 的 sha256 内部状态; SHAKE 版用不到 */
    uint8_t state_seeded[40];

# if SPX_SHA512
    uint8_t state_seeded_512[72];
# endif
#endif

#ifdef SPX_HARAKA
    /* (Haraka 版才有) tweak 后的轮常量 */
    uint64_t tweaked512_rc64[10][8];
    uint32_t tweaked256_rc32[10][8];
#endif
} spx_ctx;

#endif
