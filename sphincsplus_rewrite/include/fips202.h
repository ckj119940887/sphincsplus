/* =====================================================================
 * fips202.h —— SHAKE256 API (一次性 + 增量), SPHINCS+ shake-128f 的"底"
 *
 * 这是原 ref/fips202.h 的"瘦身版"——只声明 SPHINCS+ shake-128f 真正
 * 用到的函数, 不包括 SHAKE128 / SHA3-256 / SHA3-512 等其它 FIPS-202
 * 接口。需要的话照 SHAKE256 的样子加。
 *
 * 实现层次 (PDF §1):
 *
 *     SPHINCS+ 协议 (sign.c, hash_shake.c, thash_shake_simple.c)
 *           │  调 shake256() / shake256_inc_*()
 *           ▼
 *     src/shake_fips202.c                       ← 本头声明的函数, ~120 行
 *           │  调 keccak_f1600()
 *           ▼
 *     src/shake_engine.c                        ← 你自己写的 Keccak 引擎
 *           │
 *           ▼
 *     keccak_f1600 (24 轮 θ → ρ → π → χ → ι 置换)
 *
 * 用 fips202.h 这一层做接口, 是为了让 SPHINCS+ 协议代码**完全不知道**
 * 底层用的是你写的 Keccak 还是别人的实现——只要 SHAKE256 行为对得上,
 * 整个签名/验证都能跑通。
 * ===================================================================== */

#ifndef SPX_FIPS202_H
#define SPX_FIPS202_H

#include <stddef.h>
#include <stdint.h>

/* SHAKE 的"rate"——一次置换能吸收/挤出多少字节
 *   SHAKE128: 1600 - 256 = 1344 bit = 168 字节 (本 rewrite 不用)
 *   SHAKE256: 1600 - 512 = 1088 bit = 136 字节 */
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

/* ===== SHAKE256 一次性接口 ============================================
 * 公式: output = SHAKE256(input, inlen) 截断到 outlen 字节
 * 在 prf_addr / thash 里都用这个一次性版本 (输入 ≤ 几百字节, 一次性凑齐
 * 再 hash 比增量更直接)。
 * ===================================================================== */
void shake256(uint8_t *output, size_t outlen,
              const uint8_t *input, size_t inlen);

/* ===== SHAKE256 增量 (流式) 接口 =======================================
 * 给消息任意长度的场景: 消息可能几 GB, 不想全部进内存。
 *
 * 状态布局 (跟原 ref/ 完全一致, 这样 SPHINCS+ 协议代码不用改一行):
 *   s_inc[0..24]   1600-bit Keccak 状态 (25 个 lane)
 *   s_inc[25]      位置计数器:
 *                    - absorb 阶段: 当前 rate 块里已经吸收了几个字节
 *                    - squeeze 阶段: 当前 rate 块还能挤出几个字节
 *
 * 使用模式 (PDF §4.1 / §4.2 都是这样):
 *   shake256_inc_init     (s_inc)
 *   shake256_inc_absorb   (s_inc, m1, m1_len)
 *   shake256_inc_absorb   (s_inc, m2, m2_len)       ← 可多段调
 *   shake256_inc_finalize (s_inc)                   ← 写 SHAKE 域分离 byte
 *   shake256_inc_squeeze  (s_inc, out, outlen)      ← 挤出任意长度
 * ===================================================================== */
void shake256_inc_init(uint64_t *s_inc);
void shake256_inc_absorb(uint64_t *s_inc, const uint8_t *input, size_t inlen);
void shake256_inc_finalize(uint64_t *s_inc);
void shake256_inc_squeeze(uint8_t *output, size_t outlen, uint64_t *s_inc);

#endif /* SPX_FIPS202_H */
