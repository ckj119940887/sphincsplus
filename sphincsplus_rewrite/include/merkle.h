/* =====================================================================
 * merkle.h —— Hypertree 单层签名 + 顶层 root 计算 (PDF §2.4, §3, §4.4)
 *
 * 实现在 src/merkle.c。本头声明 2 个外部函数:
 *
 *   merkle_sign      Hypertree 某一层的签名片段 (PDF §4.4)
 *   merkle_gen_root  KeyGen 计算顶层 root (PDF §3)
 *
 * 设计核心思想 (PDF §4.4):
 *   不分开做"WOTS+ 签名"和"Merkle auth_path", 而是把 treehashx1 跑一次,
 *   在它遍历到目标叶子时让叶子生成回调 (wots_gen_leafx1) **顺便**把
 *   WOTS+ 签名写进 sig 缓冲。这样一次树遍历就同时拿到了:
 *       - 子树 root
 *       - idx_leaf 那个叶子的 auth_path
 *       - idx_leaf 那个 WOTS+ 的签名
 * ===================================================================== */
#if !defined( MERKLE_H_ )
#define MERKLE_H_

#include <stdint.h>

/*
 * merkle_sign —— hypertree 一层的"签名"动作 (PDF §4.4)
 *
 * 输入/输出:
 *   sig         输出, 长度 = SPX_WOTS_BYTES + SPX_TREE_HEIGHT·N
 *               布局:
 *                 sig[0..SPX_WOTS_BYTES)              ← WOTS+ 签名 (560 B)
 *                 sig[SPX_WOTS_BYTES..+TREE_HEIGHT·N) ← auth_path  (48 B)
 *   root        输入: 本层要签的"消息" (上一层 subroot 或 pk_FORS)
 *               输出: 本层 subroot, 给下一层当"消息"
 *               (root 是"接力棒"——同一缓冲在签名过程中被覆盖 22 次)
 *   wots_addr   ADRS 模板, 调用者已设 layer + tree;
 *               type 字段会被本函数改成 WOTSPK (压 pk) / WOTSPRF (派生 sk)
 *   tree_addr   Merkle 节点 ADRS 模板, type 会被改成 HASHTREE
 *   idx_leaf    本层要签的叶子号 (∈ [0, 2^TREE_HEIGHT))
 *               KeyGen 时传 0xFFFFFFFF, 不输出 sig 内容, 只算 root
 */
#define merkle_sign SPX_NAMESPACE(merkle_sign)
void merkle_sign(uint8_t *sig, unsigned char *root,
        const spx_ctx* ctx,
        uint32_t wots_addr[8], uint32_t tree_addr[8],
        uint32_t idx_leaf);

/*
 * merkle_gen_root —— KeyGen 时算顶层子树 (layer = D-1) 的 root (PDF §3)
 *
 * 实现技巧: 复用 merkle_sign(idx_leaf = 0xFFFFFFFF) 这一路径, 这样:
 *   - 不会触发"写 WOTS+ 签名"分支 (因为永远不命中 idx_leaf)
 *   - 不会触发"写 auth_path"分支 (因为本地下标永远跟 0xFFFFFFFF 不匹配)
 *   - 但**仍然会**把顶层 8 个 WOTS+ 公钥全算出来 + 合并成 root
 *
 * 输出:
 *   root  16 字节, 写入 sk[3N..4N) 和 pk[N..2N) 的那个 pk.root
 *
 * KeyGen 成本: 8 × 561 (WOTS+ 公钥) + 7 (Merkle 节点) ≈ 4500 次 SHAKE256.
 */
#define merkle_gen_root SPX_NAMESPACE(merkle_gen_root)
void merkle_gen_root(unsigned char *root, const spx_ctx* ctx);

#endif /* MERKLE_H_ */
