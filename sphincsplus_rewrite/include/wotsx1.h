/* =====================================================================
 * wotsx1.h —— wots_gen_leafx1 接口 + 它需要的"回调上下文"结构
 *
 * 实现在 src/wotsx1.c。这是 SPHINCS+ 签名/keygen 的**最热点函数**:
 * 每次 hypertree 走 treehashx1 时, 子树的每个叶子位置都要调一次它。
 *
 * 它把 PDF §2.2 的 step ④ (派生 sk_i + 跑链) + step ⑤ (压 WOTS+ pk
 * 成 Merkle 叶子) + step ⑥ (在选定叶子上写出 WOTS+ 签名) 合并到一个
 * 双层循环里, 极大减少了内存来回拷贝。
 * ===================================================================== */
#if !defined( WOTSX1_H_ )
#define WOTSX1_H_

#include <string.h>

/*
 * struct leaf_info_x1 —— 给 wots_gen_leafx1 当"回调上下文"
 *
 * 字段含义:
 *   wots_sig       签名输出缓冲 (560 B), 仅签名时用; KeyGen 时可置 NULL
 *   wots_sign_leaf "要签名的叶子编号" (∈ [0, 2^TREE_HEIGHT)):
 *                  - 签名时设成本次 idx_leaf, 触发"写签名"分支
 *                  - KeyGen 时设 0xFFFFFFFF (永远不命中), 静默跳过签名
 *   wots_steps     35 个 d_i, 调用者用 chain_lengths(msg) 预算好后传进来
 *   leaf_addr      可写 ADRS, 用来跑 35 条链 (循环里改 chain/hash/type)
 *   pk_addr        可写 ADRS, 用来最后一次"压 pk"(type=WOTSPK)
 */
struct leaf_info_x1 {
    unsigned char *wots_sig;
    uint32_t wots_sign_leaf;
    uint32_t *wots_steps;
    uint32_t leaf_addr[8];
    uint32_t pk_addr[8];
};

/*
 * INITIALIZE_LEAF_INFO_X1 —— 把 info 设成"中性值"(不签名)
 *
 * 仅给独立 benchmark 代码用: 让 wots_gen_leafx1 走"非签名"路径, 但
 * 仍然跑完全部 thash 调用, 测得跟实际签名一样的耗时。
 *
 * 用法:
 *   uint32_t addr[8] = {0};
 *   unsigned steps[SPX_WOTS_LEN] = {0};
 *   struct leaf_info_x1 info;
 *   INITIALIZE_LEAF_INFO_X1(info, addr, steps);
 */
#define INITIALIZE_LEAF_INFO_X1(info, addr, step_buffer) { \
    info.wots_sig = 0;             \
    info.wots_sign_leaf = ~0u;     \
    info.wots_steps = step_buffer; \
    memcpy( &info.leaf_addr[0], addr, 32 ); \
    memcpy( &info.pk_addr[0],   addr, 32 ); \
}

/*
 * wots_gen_leafx1 —— "为子树某个叶子位置, 跑完整个 WOTS+, 输出叶子"
 *
 * 参数 (匹配 treehashx1 的 gen_leaf 回调签名):
 *   dest      输出 16 字节 = Merkle 叶子 (= 压缩后的 WOTS+ pk)
 *   ctx       PUB_SEED / SK_SEED
 *   leaf_idx  子树里第几个叶子 (0..2^H-1)
 *   v_info    实际类型是 struct leaf_info_x1 *
 *
 * 行为:
 *   if leaf_idx == info->wots_sign_leaf:
 *       PDF §2.2 step ⑥ 同时把签名写入 info->wots_sig
 *   总是输出 dest = thash(35 chain_end, 35, …) = Merkle 叶子
 */
#define wots_gen_leafx1 SPX_NAMESPACE(wots_gen_leafx1)
void wots_gen_leafx1(unsigned char *dest,
                   const spx_ctx *ctx,
                   uint32_t leaf_idx, void *v_info);

#endif /* WOTSX1_H_ */
