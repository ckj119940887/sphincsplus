/* =====================================================================
 * fors.h —— FORS (Forest Of Random Subsets) 接口声明 (PDF §2.3)
 *
 * 实现在 src/fors.c。FORS 是 SPHINCS+ 真正去签 mhash 的部分:
 *   - 结构: 33 棵独立 Merkle 树 + 1 次平坦 thash 压成 pk_FORS
 *   - 每棵树高 6 / 64 叶子
 *   - 总签名长度 = SPX_FORS_BYTES = 3696 字节
 *
 * 安全特性: "few-time" 签名 ── 单次签名后伪造概率 ≤ (1/64)^33 ≈ 2^-198,
 * 远小于 128 bit 安全级别; 但同一棵 FORS 不能反复签很多次。SPHINCS+
 * 通过 R + ADRS 让每条签名走不同 FORS 实例, 让"q≈1", 升级成"任意多次"
 * 安全 (PDF §2.3 末尾的 "few-time" 撞库估算)。
 *
 * 两个 API 各自的角色:
 *   fors_sign        签名时调, 输出 FORS_sig + pk_FORS         PDF §4.3
 *   fors_pk_from_sig 验证时调, 从 FORS_sig 重算 pk_FORS         PDF §5
 * ===================================================================== */
#ifndef SPX_FORS_H
#define SPX_FORS_H

#include <stdint.h>

#include "params.h"
#include "context.h"

/*
 * fors_sign —— FORS 完整签名 (PDF §2.3 step ②④ / §4.3)
 *
 * 输入:
 *   m          25 字节 mhash, 来自 hash_message (PDF §4.2)
 *   ctx        PUB_SEED / SK_SEED
 *   fors_addr  ADRS 模板, 已含 layer/tree/kp; 这些值来自 hash_message
 *              输出的 (tree, idx_leaf), 决定"用 hypertree 哪个位置下面
 *              那棵 FORS"
 *
 * 输出:
 *   sig  3696 字节: 33 段 (sk_{i,idx_i} ‖ auth_path_i), 每段 7×N
 *   pk   16 字节: pk_FORS = thash(33 个 root, 33, …)
 *
 * 流程:
 *   ① message_to_indices(m) → 33 个 6-bit idx_i ∈ [0, 64)
 *   ② 对每棵树 i:
 *        - 写 sk_{i, idx_i} 到 sig 段开头
 *        - treehashx1 顺手算出 root_i 和 idx_i 的 auth_path
 *   ③ pk_FORS = thash(roots, 33, ctx, ADRS_FORSPK)
 */
#define fors_sign SPX_NAMESPACE(fors_sign)
void fors_sign(unsigned char *sig, unsigned char *pk,
               const unsigned char *m,
               const spx_ctx* ctx,
               const uint32_t fors_addr[8]);

/*
 * fors_pk_from_sig —— 验证用, 从 FORS 签名 + mhash 重算 pk_FORS
 *                     (PDF §2.3 step ⑤ / §5)
 *
 * 跟 fors_sign 对称:
 *   ① message_to_indices(m) 得到同一组 33 个 idx_i
 *   ② 对每棵树 i:
 *        - 用披露的 sk 重算 leaf
 *        - compute_root 沿 6 层 auth_path 爬出 root_i'
 *   ③ pk_FORS' = thash(roots, 33, …)
 *
 * 这个 pk_FORS' 不会直接和某个公开值比较, 而是被作为"消息"喂给 hypertree
 * 第 0 层的 WOTS+ 验证; 任何不一致最终都被顶层 root memcmp 抓到。
 */
#define fors_pk_from_sig SPX_NAMESPACE(fors_pk_from_sig)
void fors_pk_from_sig(unsigned char *pk,
                      const unsigned char *sig, const unsigned char *m,
                      const spx_ctx* ctx,
                      const uint32_t fors_addr[8]);

#endif
