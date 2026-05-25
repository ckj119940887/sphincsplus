/* =====================================================================
 * utilsx1.c —— treehashx1: 一次性构建 Merkle 子树 + 抽取 auth_path
 *
 * 这是 SPHINCS+ 里**实际跑得最热**的一份代码：
 *   - KeyGen 在顶层子树调它一次 (merkle.c::merkle_gen_root)
 *   - 每次签名在 22 层 hypertree 各调一次 (merkle.c::merkle_sign)
 *   - 每次签名还要在 33 棵 FORS 树上各调一次 (fors.c::fors_sign)
 *
 * "x1"后缀 = 一个叶子的(签名 + 公钥)同步生成版本; 跟 utils.c::treehash
 * 算同一个结果, 但循环结构更紧凑、内存访问更连续 (Merkle 节点紧凑放
 * 在 stack[] 数组里, 高 h 占 stack[h*N..])。
 *
 * 输入回调 gen_leaf(leaf, ctx, addr_idx, info):
 *   - PDF §2.3 / §2.4 / §4.4 不同场景下传入不同的回调:
 *       FORS:      fors_gen_leafx1     (sk → leaf)
 *       Hypertree: wots_gen_leafx1     (35 条链跑到顶 → leaf)
 *   - addr_idx = idx + idx_offset, 也就是"全局编号"
 *   - info 是回调自己用的上下文 (FORS 用 fors_gen_leaf_info,
 *     Hypertree 用 struct leaf_info_x1)
 *
 * 输入:
 *   leaf_idx    要为它生成 auth_path 的叶子本地下标 (∈ [0, 2^h))
 *               传 0xFFFFFFFF 表示"我不关心 auth_path, 也不签谁",
 *               这就是 KeyGen 时 merkle_gen_root 的用法 (PDF §3 KeyGen)
 *   idx_offset  全局编号偏移
 *               FORS 树 i: idx_offset = i · 64    (PDF §2.3 ②a)
 *               Hypertree 子树: idx_offset = 0
 *   tree_height 树高 (FORS = 6, hypertree 子树 = 3)
 *
 * 输出:
 *   root        子树 root (16 字节)
 *   auth_path   tree_height 个 N 字节, 即 leaf_idx 那片叶子向上爬时
 *               每一层的兄弟节点
 * ===================================================================== */

#include <string.h>

#include "utils.h"
#include "utilsx1.h"
#include "params.h"
#include "thash.h"
#include "address.h"

/*
 * 算法骨架 (PDF §2.1 demo 的"栈式" Merkle 上爬):
 *
 *   for idx = 0..2^h-1:
 *       生成第 idx 个叶子
 *       把它当作"右节点"current[N..2N)
 *       从高度 0 开始向上检查:
 *          - 如果到达 root, 输出
 *          - 如果当前节点是 leaf_idx 那条路径的"兄弟", 写进 auth_path
 *          - 如果当前是左子且不是树尾, 停 (压栈待对)
 *          - 否则: 合并 stack[h*N..] (左) 与 current[N..] (右) → 上一层节点
 *
 * 几个看着不直观但很关键的细节:
 *   - "current"始终保留 32 字节, 把"左孩子"放 [0..N), "右孩子"放 [N..2N)
 *     的设计是为了让 thash(out=&current[N], in=&current[0], 2) 这一行
 *     原地哈希——少一次 memcpy。
 *   - "(internal_idx & 1) == 0 && idx < max_idx" 即"当前是左子且不是最后
 *     一片叶子" ⇒ 还要等右子来才能合并, 停下来; idx == max_idx 时强制
 *     一路合到顶 (走完循环)。
 *   - tree_index 全局编号: internal_idx_offset 沿层向上 >>=1, 跟
 *     compute_root 的下行版本对称。
 */
void treehashx1(unsigned char *root, unsigned char *auth_path,
                const spx_ctx* ctx,
                uint32_t leaf_idx, uint32_t idx_offset,
                uint32_t tree_height,
                void (*gen_leaf)(
                   unsigned char* /* 写叶子的位置 */,
                   const spx_ctx* /* ctx */,
                   uint32_t idx, void *info),
                uint32_t tree_addr[8],
                void *info)
{
    /* "已生成、等右子来配对"的左节点栈, 一个节点占一层 */
    SPX_VLA(uint8_t, stack, tree_height*SPX_N);

    uint32_t idx;
    uint32_t max_idx = (uint32_t)((1 << tree_height) - 1);

    for (idx = 0;; idx++) {
        /* current[0..N)  = "左节点"占位 (合并时被写入)
         * current[N..2N) = "右节点"——新叶子或前一轮合上来的中间节点
         * 32 字节连续放, 是为了让 thash 可以原地哈希 (省一次拷贝) */
        unsigned char current[2*SPX_N];

        /* (a) 生成第 idx 片叶子, 直接放在 current 的"右节点"位 */
        gen_leaf( &current[SPX_N], ctx, idx + idx_offset, info );

        /* (b) 把当前的"右节点"沿高度 0, 1, 2, ... 向上看能不能继续合并 */
        uint32_t internal_idx_offset = idx_offset;
        uint32_t internal_idx        = idx;
        uint32_t internal_leaf       = leaf_idx;
        uint32_t h;
        for (h = 0; ; h++, internal_idx >>= 1, internal_leaf >>= 1) {

            /* (b1) 到顶 ⇒ 写 root 退出 */
            if (h == tree_height) {
                memcpy( root, &current[SPX_N], SPX_N );
                return;
            }

            /* (b2) 当前节点是不是 leaf_idx 路径上的"兄弟"?
             *      若是, 把它抄进 auth_path
             *      (internal_idx ^ internal_leaf) == 1 表示在第 h 层
             *      两者只差最低位 → sibling 关系 */
            if ((internal_idx ^ internal_leaf) == 0x01) {
                memcpy( &auth_path[ h * SPX_N ],
                        &current[SPX_N],
                        SPX_N );
            }

            /* (b3) 当前是左子且不是末尾叶子 → 等右子, 压栈跳出循环 */
            if ((internal_idx & 1) == 0 && idx < max_idx) {
                break;
            }

            /* (b4) 当前是右子 (或末尾强制合并): 把 stack[h] 当左, current
             *      当右, thash → 上一层节点, 写回 current[N..2N) 继续向上 */
            internal_idx_offset >>= 1;
            set_tree_height(tree_addr, h + 1);
            set_tree_index (tree_addr, internal_idx/2 + internal_idx_offset);

            unsigned char *left = &stack[h * SPX_N];
            memcpy( &current[0], left, SPX_N );
            /* thash(out=&current[N], in=&current[0..2N), 2 blocks, …)
             * 原地把 (左, 右) → parent, 占 current[N..2N) 准备下次循环 */
            thash( &current[1 * SPX_N],
                   &current[0 * SPX_N],
                   2, ctx, tree_addr);
        }

        /* (c) 出 break: 当前是左节点, 还没右伴来配对 → 入栈 */
        memcpy( &stack[h * SPX_N], &current[SPX_N], SPX_N);
    }
}
