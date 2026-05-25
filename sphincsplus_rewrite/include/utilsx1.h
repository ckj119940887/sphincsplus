/* =====================================================================
 * utilsx1.h —— treehashx1 接口声明 (实现在 src/utilsx1.c)
 *
 * SPHINCS+ 项目里**实际跑得最热**的一份代码就是 treehashx1:
 *   - KeyGen   调 1 次 (merkle_gen_root → merkle_sign → treehashx1)
 *   - 签每条消息:
 *        Hypertree 调 22 次 (每层 merkle_sign 内调一次)
 *        FORS      调 33 次 (每棵 FORS 树调一次)
 *
 * 它跟 utils.c::treehash 算同一种 Merkle 树, 但循环结构更紧凑、利用
 * "current[2N] 原地哈希"trick 减少了 memcpy, 性能更好。
 * ===================================================================== */
#ifndef SPX_UTILSX4_H
#define SPX_UTILSX4_H

#include <stdint.h>
#include "params.h"
#include "context.h"

/*
 * treehashx1 —— 构建一棵 Merkle 子树, 同时输出 root + auth_path
 *
 * 参数:
 *   root         输出, 16 字节, 子树 root
 *   auth_path    输出, tree_height × N 字节, leaf_idx 那片叶子的认证路径
 *   ctx          PUB_SEED / SK_SEED 上下文
 *   leaf_idx     要为它生成 auth_path 的叶子本地下标 (∈ [0, 2^tree_height))
 *                传 0xFFFFFFFF 表示"不需要 auth_path 也不签名" (KeyGen 用法)
 *   idx_offset   全局编号偏移:
 *                  FORS 树 i: idx_offset = i · 64 (PDF §2.3 ②a)
 *                  Hypertree 子树: idx_offset = 0
 *   tree_height  树高 (FORS=6; hypertree 子树=3)
 *   gen_leaf     叶子生成回调:
 *                  FORS 传 fors_gen_leafx1   (sk → leaf)
 *                  Hypertree 传 wots_gen_leafx1 (35 条 WOTS+ 链 → leaf)
 *                  addr_idx 参数 = idx + idx_offset, 即全局编号
 *                  info 是回调自己的上下文 (FORS 用 fors_gen_leaf_info,
 *                  Hypertree 用 struct leaf_info_x1)
 *   tree_addr    Merkle 节点的 ADRS 模板, 调用者已设 layer / tree / type 等
 *   info         透传给 gen_leaf 回调
 *
 * 注: 函数名末尾 "x1" 表示"一个叶子一次"——跟"批量化的 x4 / x8 变体"
 * 区分; 本 rewrite 只有 x1 这个最直接的版本。
 */
#define treehashx1 SPX_NAMESPACE(treehashx1)
void treehashx1(unsigned char *root, unsigned char *auth_path,
                const spx_ctx* ctx,
                uint32_t leaf_idx, uint32_t idx_offset, uint32_t tree_height,
                void (*gen_leaf)(
                   unsigned char* /* 写叶子的位置 */,
                   const spx_ctx* /* ctx */,
                   uint32_t addr_idx, void *info),
                uint32_t tree_addrx4[8], void *info);

#endif
