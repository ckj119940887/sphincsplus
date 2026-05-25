/* =====================================================================
 * hash.h —— SPHINCS+ 协议层用到的 4 个"哈希包装"函数声明
 *
 * 这 4 个函数都是"对 SHAKE256 的薄包装", 实现在 src/hash_shake.c。
 * 它们是协议代码 (sign.c / fors.c / wots*.c) 调用哈希的**唯一入口**;
 * 切到 SHA2 / Haraka 哈希族时, 只要换成实现这 4 个函数的另一份 .c。
 *
 * 角色对照 (PDF §1.1 / §4.1 / §4.2):
 *   prf_addr            —— PRF, 派生秘密                      (PDF §1.1)
 *   gen_message_random  —— 签名随机化值 R                    (PDF §4.1)
 *   hash_message        —— 切出 mhash / tree / idx_leaf 三件套 (PDF §4.2)
 *
 * 注: 还有一个 thash 声明在 thash.h 里 (PDF §1.2)。它和这里的函数地位
 * 相同, 都是 thin SHAKE 包装, 只是头文件分开了。
 * ===================================================================== */
#ifndef SPX_HASH_H
#define SPX_HASH_H

#include <stdint.h>
#include "context.h"
#include "params.h"

/*
 * initialize_hash_function —— 哈希实例的"启动"工作
 *
 * SHA2 / Haraka 版会在这里预吸收 PUB_SEED 进内部状态做优化;
 * SHAKE 版没东西好预算, 是空操作。
 *
 * sign.c 每次 KeyGen / Sign / Verify 前都调一次, 让代码在三种哈希族
 * 之间共用同一份逻辑。
 */
#define initialize_hash_function SPX_NAMESPACE(initialize_hash_function)
void initialize_hash_function(spx_ctx *ctx);

/*
 * prf_addr —— SPHINCS+ 唯一接触 SK_SEED 的函数 (PDF §1.1)
 *
 *      out = SHAKE256( PUB_SEED ‖ ADRS ‖ SK_SEED, 16 字节 )
 *
 * 在协议里只有两处调用:
 *   - wots_gen_leafx1: 派生 WOTS+ 链起点 sk_i  (ADRS.type = WOTSPRF = 5)
 *   - fors_gen_sk    : 派生 FORS 叶子私钥 sk_{i,j} (type = FORSPRF = 6)
 *
 * out 必须有 SPX_N = 16 字节可写空间。
 */
#define prf_addr SPX_NAMESPACE(prf_addr)
void prf_addr(unsigned char *out, const spx_ctx *ctx,
              const uint32_t addr[8]);

/*
 * gen_message_random —— 签名头那个 16 字节 R (PDF §4.1)
 *
 *      R = SHAKE256( SK_PRF ‖ optrand ‖ M, 16 字节 )
 *
 * 既写到签名头 (供验证者读), 也喂给 hash_message 决定 mhash。
 *
 * optrand 应该来自 randombytes(); 如果 RNG 失效全 0, R 退化成确定性
 * PRF, 仍然合法。这就是 SPHINCS+ "RNG-failure-resilient"的特性。
 */
#define gen_message_random SPX_NAMESPACE(gen_message_random)
void gen_message_random(unsigned char *R, const unsigned char *sk_prf,
                        const unsigned char *optrand,
                        const unsigned char *m, unsigned long long mlen,
                        const spx_ctx *ctx);

/*
 * hash_message —— "切三件套"函数 (PDF §4.2)
 *
 * 把 (R, PK, M) 喂进 SHAKE256, squeeze 34 字节后切成:
 *   digest   25 字节, "FORS 要签的"位串 mhash
 *   *tree    64-bit, 选 hypertree 底层哪棵子树 (用低 63 bit)
 *   *leaf_idx 32-bit, 子树里哪个 WOTS+ (用低 3 bit)
 *
 * 把 PK 也吸收进去, 让索引"绑定公钥"——攻击者无法跨密钥重放。
 */
#define hash_message SPX_NAMESPACE(hash_message)
void hash_message(unsigned char *digest, uint64_t *tree, uint32_t *leaf_idx,
                  const unsigned char *R, const unsigned char *pk,
                  const unsigned char *m, unsigned long long mlen,
                  const spx_ctx *ctx);

#endif
