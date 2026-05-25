/* =====================================================================
 * shake_engine.h —— 用户自带 Keccak/SHAKE 引擎的对外接口
 *
 * 这是整个 SPHINCS+ 链路的**最底层**: 真正的 Keccak-f[1600] 置换在这里
 * 实现 (src/shake_engine.c, 从 sphincsplus_acc/src/main/resources/shake.c
 * 移植过来, 去掉 main()/perf 测试代码)。
 *
 * 接口分三层 (PDF §1 末尾的层次图):
 *
 *   层 (1) "整段消息一次性 padding + 切块" (老 demo 用):
 *        shake_pad_message()
 *        shake_split_and_prepare_blocks()
 *        shake_free_prepared_blocks()
 *
 *   层 (2) 把单块 XOR 到状态:
 *        keccak_absorb_prepared_block(state, &block)
 *
 *   层 (3) Keccak-f[1600] 置换本身:
 *        keccak_f1600(&state)
 *
 * SPHINCS+ 代码**不直接用**层 (1); 它通过 src/shake_fips202.c 用流式
 * 的"逐块吸收 + 置换"模式 (= 层 2 + 层 3) 实现 SHAKE256 增量 API。
 * 层 (1) 保留是为了让原 demo 行为可用, 也方便单独测试。
 *
 * 关键类型:
 *   keccak_absorb_block_t   —— Keccak 1600-bit 状态 = 25 个小端 64-bit lane
 *   keccak_absorb_blocks_t  —— "多块"打包形式 (rate + block_count + 指针)
 * ===================================================================== */

#ifndef SHAKE_ENGINE_H
#define SHAKE_ENGINE_H

#include <stddef.h>
#include <stdint.h>

/* SHAKE 变体选择: 决定 rate (吸收/挤出每次走多少字节) */
typedef enum {
    MY_SHAKE128 = 0,    /* rate = 168 B (SPHINCS+ shake-128f **不用**) */
    MY_SHAKE256 = 1     /* rate = 136 B (本 rewrite 全程用这个) */
} my_shake_alg_t;

/* 一个 1600-bit Keccak 状态 = 25 个 lane (uint64_t), 共 200 字节 */
typedef struct {
    uint64_t words[25];
} keccak_absorb_block_t;

/* "多块"形式: 把一段填充后的消息切成 rate 字节一段, 每段预扩展成 25 lane */
typedef struct {
    size_t rate_bytes;             /* 168 (SHAKE128) 或 136 (SHAKE256) */
    size_t block_count;            /* 切了多少块 */
    keccak_absorb_block_t *blocks; /* 堆分配; 用 shake_free_prepared_blocks 释放 */
} keccak_absorb_blocks_t;

/* 返回该 SHAKE 变体的 rate (字节): SHAKE128=168, SHAKE256=136 */
size_t shake_rate_bytes(my_shake_alg_t alg);

/* SHAKE 字节对齐 padding (FIPS 202 Appendix B.2)。
 * 调用者负责 free 返回的指针。 */
uint8_t *shake_pad_message(my_shake_alg_t alg,
                           const uint8_t *msg, size_t msg_len,
                           size_t *padded_len);

/* 把填充后的消息切成 rate 块, 每块预扩展成 25 个 lane 写入 out。
 * 返回 0 = 成功, < 0 失败 */
int shake_split_and_prepare_blocks(my_shake_alg_t alg,
                                   const uint8_t *padded, size_t padded_len,
                                   keccak_absorb_blocks_t *out);

/* 释放 shake_split_and_prepare_blocks 分配的 blocks 数组 */
void shake_free_prepared_blocks(keccak_absorb_blocks_t *x);

/* 把一个预扩展好的块 XOR 到 25 lane 状态里 (吸收) */
void keccak_absorb_prepared_block(uint64_t state[25],
                                  const keccak_absorb_block_t *blk);

/* Keccak-f[1600] 置换, 原地修改 state
 * 24 轮 θ → ρ → π → χ → ι, 整个 SPHINCS+ 性能瓶颈就在这一行 */
void keccak_f1600(keccak_absorb_block_t *state);

#endif /* SHAKE_ENGINE_H */
