/* =====================================================================
 * merkle.c —— Hypertree 单层签名 (merkle_sign) + 顶层根算法 (merkle_gen_root)
 *
 * 对应 PDF §2.4 (Hypertree 结构) + §3 (KeyGen) + §4.4 (签名 Hypertree 层)。
 *
 * 本文件提供两个外部 API:
 *
 *   merkle_sign()      —— 在 hypertree **某一层**生成签名片段:
 *                         (WOTS+_sig ‖ auth_path), 同时输出本子树 root
 *                         供下一层做"消息"。这是 PDF §4.4 主循环每层调
 *                         的关键函数。
 *
 *   merkle_gen_root()  —— KeyGen 用: 只算顶层 (layer SPX_D-1) 子树的
 *                         root, 作为 SPHINCS+ 公钥 pk.root。
 *                         实现技巧: 复用 merkle_sign, 传 idx_leaf =
 *                         0xFFFFFFFF (永远不命中真实叶子号), 这样不会
 *                         输出任何 WOTS+ 签名/auth_path, 但 root 一样算
 *                         得出来。
 *
 * 关键设计 (PDF §4.4):
 *   "一次建树, 顺便把签名抠出来" —— 不分开做 WOTS+ 签名和 Merkle 路径,
 *   而是把 treehashx1 跑一次, 在它遍历到 idx_leaf 那个叶子时让叶子生成
 *   回调 (wots_gen_leafx1) 顺便写出 WOTS+ 签名。
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "utils.h"
#include "utilsx1.h"
#include "wots.h"
#include "wotsx1.h"
#include "merkle.h"
#include "address.h"
#include "params.h"

/*
 * merkle_sign —— hypertree 某一层的"签名"动作 (PDF §4.4)
 *
 * 输出 sig 的布局 (调用者必须备好 SPX_WOTS_BYTES + SPX_TREE_HEIGHT·N 字节):
 *      sig[0                .. SPX_WOTS_BYTES - 1]              ← WOTS+ 签名 (560 B)
 *      sig[SPX_WOTS_BYTES   .. + TREE_HEIGHT·N - 1]             ← auth_path (3·16 = 48 B)
 *
 * root 是一个**进出复用**的缓冲区:
 *      调用前: root 里放"本层要签的消息"——上一层算出的 subtree root,
 *              第 0 层 (最底) 时 = pk_FORS
 *      调用后: root 被覆盖为"本层 subtree root"——成为下一层的"消息"
 *
 * 参数:
 *   wots_addr  ADRS 模板, 调用者已把 layer 和 tree 字段设好
 *              type 会在这里被改成 SPX_ADDR_TYPE_WOTSPK 用于压 leaf
 *   tree_addr  Merkle 节点 ADRS 模板, 调用者已设 layer 和 tree
 *              type 会被这里改成 SPX_ADDR_TYPE_HASHTREE
 *   idx_leaf   本层用第几号叶子签 (∈ [0, 2^TREE_HEIGHT))
 *              KeyGen 时传 0xFFFFFFFF, 表示"不生成任何签名/路径"
 */
void merkle_sign(uint8_t *sig, unsigned char *root,
                 const spx_ctx *ctx,
                 uint32_t wots_addr[8], uint32_t tree_addr[8],
                 uint32_t idx_leaf)
{
    /* auth_path 写在 sig 缓冲的后半段 */
    unsigned char *auth_path = sig + SPX_WOTS_BYTES;

    /* "回调上下文": 告诉 wots_gen_leafx1 应该签谁、把 WOTS+ 签名写到哪、
     * 每条链停在哪一步, 见 wotsx1.c 的注释 */
    struct leaf_info_x1 info = {0};
    unsigned steps[SPX_WOTS_LEN];     /* 35 个 d_i, PDF §2.2 step ① + ③ */

    info.wots_sig = sig;             /* WOTS+ 签名写到 sig 的前半段 */

    /* PDF §2.2 step ①+③:
     *   chain_lengths(steps, root) 把 root (= 要签的 16 字节消息) 编码成
     *   35 个 d_i (32 个消息位 + 3 个校验和位), 这些 d_i 决定 wots_gen_leafx1
     *   在哪一步把链上节点抄进签名 */
    chain_lengths(steps, root);
    info.wots_steps = steps;

    /* 设 ADRS 类型:
     *   tree_addr   → HASHTREE (2): Merkle 内部节点
     *   pk_addr     → WOTSPK   (1): 把 35 个 chain_end 压成 leaf 时用
     *   leaf_addr   ← 从 wots_addr 继承 (layer, tree), 留给 wots_gen_leafx1
     *                 进入跑链循环时再改 chain / hash / type */
    set_type(&tree_addr[0],     SPX_ADDR_TYPE_HASHTREE);
    set_type(&info.pk_addr[0],  SPX_ADDR_TYPE_WOTSPK);
    copy_subtree_addr(&info.leaf_addr[0], wots_addr);
    copy_subtree_addr(&info.pk_addr[0],   wots_addr);

    info.wots_sign_leaf = idx_leaf;     /* 标记: "签名要从第 idx_leaf 个叶子出" */

    /* 真正干活的 treehashx1:
     *   - 遍历子树 2^H = 8 个叶子, 每个叶子调 wots_gen_leafx1
     *   - wots_gen_leafx1 知道自己是不是 idx_leaf, 是 → 写签名
     *   - treehashx1 沿途算 Merkle 节点, 最后写出 root + auth_path
     *
     * idx_offset = 0: hypertree 子树内部不需要全局偏移 (跟 FORS 不一样,
     *                 FORS 那边 idx_offset = i·64) */
    treehashx1(root,                /* 输出: 本子树 root (覆盖原 root) */
               auth_path,           /* 输出: idx_leaf 那个叶子的 auth_path */
               ctx,
               idx_leaf, 0,         /* leaf_idx, idx_offset = 0 */
               SPX_TREE_HEIGHT,     /* 子树高 H = 3 */
               wots_gen_leafx1,     /* 叶子生成回调: 跑完整个 WOTS+ */
               tree_addr,
               &info);
}

/*
 * merkle_gen_root —— KeyGen 时, 算顶层子树 (layer = D-1) 的 root
 *                    这个 root 直接写进公钥 pk.root (PDF §3 KeyGen)
 *
 * 实现技巧:
 *   merkle_sign() 接口需要 sig 缓冲, 但 KeyGen 时我们只关心 root, 不想
 *   要 WOTS+ 签名或 auth_path。
 *   方案: 在栈上随便给一块够大的 auth_path[] 缓冲 (实际容量为
 *         WOTS+签名段 + auth_path段), 然后传 idx_leaf = (uint32_t)~0
 *         (0xFFFFFFFF)。真实子树叶子号只可能是 0..2^H-1 = 0..7, 永远
 *         不可能等于 0xFFFFFFFF, 所以:
 *           - wots_gen_leafx1 不会触发"签名"分支 (从来不命中 idx_leaf)
 *           - treehashx1 也不会找到"要输出 auth_path 的叶子" (内部
 *             internal_leaf 永远跟 internal_idx 不只差最低位)
 *         但是它**仍然会**遍历完所有叶子, 每个叶子都跑完整个 WOTS+ →
 *         Merkle 合并 → 最后写出正确的 root。
 *
 * KeyGen 总体成本:
 *   shake-128f 下顶层有 2^H = 8 个叶子, 每个叶子要做 1 个完整 WOTS+
 *   公钥 (35 prf_addr + 525 thash + 1 final thash = 561 次 SHAKE256),
 *   加上 7 个 Merkle 内部节点 thash, 一共 ≈ 4500 次 SHAKE256 调用,
 *   ~几毫秒。
 */
void merkle_gen_root(unsigned char *root, const spx_ctx *ctx)
{
    /* 给 merkle_sign() 备一块"足够大"的 sig 缓冲, KeyGen 里它的内容不
     * 重要, 但必须存在 (merkle_sign 接口要求): WOTS+ 签名段 + auth_path
     * 段共 SPX_WOTS_BYTES + SPX_TREE_HEIGHT·N = 560 + 48 = 608 字节. */
    unsigned char auth_path[SPX_TREE_HEIGHT * SPX_N + SPX_WOTS_BYTES];

    uint32_t top_tree_addr[8] = {0};   /* Merkle 节点用 */
    uint32_t wots_addr[8]     = {0};   /* WOTS+ 叶子生成用 */

    /* layer = D-1 = 21 (顶层) —— 这一字段决定本次 thash 的"域分离" */
    set_layer_addr(top_tree_addr, SPX_D - 1);
    set_layer_addr(wots_addr,     SPX_D - 1);

    /* idx_leaf = 0xFFFFFFFF: 不签名, 不输出 auth_path; 只算 root.
     * merkle_sign 内部仍然会把所有 8 个 WOTS+ 叶子算出来, treehashx1
     * 把它们合并成 root, 写入我们传入的 root 指针. */
    merkle_sign(auth_path, root, ctx,
                wots_addr, top_tree_addr,
                (uint32_t)~0 /* 不命中任何叶子 */);
}
