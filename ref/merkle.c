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
 * This generates a Merkle signature (WOTS signature followed by the Merkle
 * authentication path).  This is in this file because most of the complexity
 * is involved with the WOTS signature; the Merkle authentication path logic
 * is mostly hidden in treehashx4
 */
/*
merkle_sign() 生成“某一层子树上的 Merkle 签名”：
签名内容：WOTS+ 签名 || Merkle 认证路径 auth_path
同时输出：该层子树的 根 root_subtree
这正是 SPHINCS+ 签名中每一层都要附带的那一段：[WOTS_sig_i] || [auth_path_i]。

sig（输出缓冲区）
调用者必须给够空间，布局固定为：
sig[0 .. SPX_WOTS_BYTES-1]：写 WOTS 签名
sig[SPX_WOTS_BYTES .. SPX_WOTS_BYTES + SPX_TREE_HEIGHT*SPX_N -1]：写 认证路径

root（既是“输入消息”，又是“输出根”）
这是最关键的“复用变量”技巧：
进入 merkle_sign() 时：root 里放的是“要被 WOTS 签名的消息”
在 SPHINCS+ 里，这个消息是“上一阶段的 root”：
第 0 层：root = root_fors
第 i 层：root = 下层子树根
离开 merkle_sign() 时：root 被覆盖写成“本层子树根”
也就是下一层要继续签的那个 root。

wots_addr / tree_addr / idx_leaf
idx_leaf：本层要使用的叶子索引（也就是哪一套 WOTS 用来签）
wots_addr：提供本层“子树定位信息”的地址基底（layer/tree 等）
tree_addr：用于 Merkle 节点哈希的地址基底（layer/tree 等）
这两个地址在进入 merkle_sign() 前，通常已经由 sign.c 设置好了 layer 和 tree 字段。
*/
void merkle_sign(uint8_t *sig, unsigned char *root,
                 const spx_ctx *ctx,
                 uint32_t wots_addr[8], uint32_t tree_addr[8],
                 uint32_t idx_leaf)
{
    // sig 的前半段留给 WOTS 签名
    unsigned char *auth_path = sig + SPX_WOTS_BYTES;
    /*
    这里是 merkle_sign() 的设计核心：它不会先“单独生成 WOTS 签名”，再“单独生成 auth_path”。
    它采用的是“一次建树，顺便把签名抠出来”的思路：
    treehashx1() 会遍历整棵子树的所有叶子，逐个生成叶子并往上合并算 root
    我们只要在遍历到 idx_leaf 那个叶子时，让叶子生成函数 顺便把 WOTS 签名写进 sig 即可
    */
    // info 结构就是用来把“我要签哪个叶子、签名写到哪里、每条链要走多少步”等信息传给叶子生成回调 wots_gen_leafx1() 的。
    /*
    struct leaf_info_x1 {
      unsigned char *wots_sig;
      uint32_t wots_sign_leaf;
      uint32_t *wots_steps;
      uint32_t leaf_addr[8];
      uint32_t pk_addr[8];
    };
    */
    struct leaf_info_x1 info = {0};
    unsigned steps[SPX_WOTS_LEN];

    info.wots_sig = sig;
    // 把“要签名的消息（这里就是 root 里的 N 字节）”编码成 base-w 数字，再加上 checksum，得到 SPX_WOTS_LEN 个“步数”。
    // steps[i] 的含义：第 i 条链要保存链上第 steps[i] 步的中间值到签名里。
    chain_lengths(steps, root);
    info.wots_steps = steps;

    set_type(&tree_addr[0], SPX_ADDR_TYPE_HASHTREE);
    set_type(&info.pk_addr[0], SPX_ADDR_TYPE_WOTSPK);
    copy_subtree_addr(&info.leaf_addr[0], wots_addr);
    copy_subtree_addr(&info.pk_addr[0], wots_addr);

    info.wots_sign_leaf = idx_leaf;

    treehashx1(root, auth_path, ctx,
               idx_leaf, 0,
               SPX_TREE_HEIGHT,
               wots_gen_leafx1,
               tree_addr, &info);
}

/* Compute root node of the top-most subtree. */
void merkle_gen_root(unsigned char *root, const spx_ctx *ctx)
{
    /* We do not need the auth path in key generation, but it simplifies the
       code to have just one treehash routine that computes both root and path
       in one function. */
    // KeyGen 只要 root，不需要 auth_path，但 merkle_sign(sig, root, ...) 这个接口必须给一个 sig 指针，它会往里写：
    // SPX_WOTS_BYTES（WOTS 签名位置）
    // SPX_TREE_HEIGHT * SPX_N（认证路径位置）
    // 所以 merkle_gen_root() 在栈上分配一块同样大小的缓冲区，只是为了“满足接口”，内容并不关心。
    unsigned char auth_path[SPX_TREE_HEIGHT * SPX_N + SPX_WOTS_BYTES];
    // SPHINCS+ 里地址用于域分离，必须告诉哈希“你现在在算哪一层、哪棵树”。
    // top_tree_addr：用于 Merkle 节点哈希
    // wots_addr：用于生成该层叶子（叶子来自 WOTS 公钥压缩）
    uint32_t top_tree_addr[8] = {0};
    uint32_t wots_addr[8] = {0};

    // 顶层是 SPX_D - 1
    // 这保证你算的是“最上面那层树”的 root。
    // set_layer_addr 是 SPHINCS+ 地址（address）体系里最基础的一个“写字段”函数：它把“当前在 Hypertree 的第几层（layer）”写进 32 字节地址里，用于 域分离（domain separation）。
    // void set_layer_addr(uint32_t addr[8], uint32_t layer)
    // {
    //     ((unsigned char *)addr)[SPX_OFFSET_LAYER] = (unsigned char)layer;
    // }
    // addr[8] 是 32 字节地址（8 * 4 = 32），layer 是你要写入的层编号（0..SPX_D-1）。
    // 这个函数会把 layer 编号写进 addr 的特定位置（通常是 addr[0] 的某些位），以便哈希函数在计算时知道“我现在在算哪一层的节点”，从而实现域分离。
    // SHA2 参数集：SPX_OFFSET_LAYER = 0（见 ref/sha2_offsets.h）
    // SHAKE 参数集：SPX_OFFSET_LAYER = 3（见 ref/shake_offsets.h）
    // Haraka 参数集：SPX_OFFSET_LAYER = 3（见 ref/haraka_offsets.h）

    // 一个极简例子（帮助直觉）
    // 假设你用的是 SHA2 参数集（SPX_OFFSET_LAYER=0）：
    // addr 初始全 0
    // 调用 set_layer_addr(addr, 2) 后
    // addr 的第 0 个字节变成 0x02，其余不变。
    // 如果你用的是 SHAKE 参数集（SPX_OFFSET_LAYER=3）：
    // 同样的调用会把 addr 的第 3 个字节置为 0x02。
    // 这就是在告诉后续的 merkle_sign / wots / thash：现在是第 i 层，不要和别的层串台。
    set_layer_addr(top_tree_addr, SPX_D - 1);
    set_layer_addr(wots_addr, SPX_D - 1);

    // merkle_sign(..., idx_leaf) 的正常含义：为 idx_leaf 那片叶子生成 WOTS_sig + auth_path，并输出该子树 root。
    // KeyGen 不想要任何签名/路径，所以传：idx_leaf = (uint32_t)~0（也就是 0xFFFFFFFF）
    // 因为真实叶子编号只可能是 0..2^TREE_HEIGHT-1，0xFFFFFFFF 不可能命中，所以：
    // 不会生成 WOTS 签名（不会挑中“要签名的叶子”）
    // 不会生成认证路径（不会挑中“要输出路径的叶子”）
    // 但它仍然会把所有叶子按需算出来并做 treehash 合并
    //  → 最终仍然得到 正确的 root，写进你传入的 root 指针。
    merkle_sign(auth_path, root, ctx,
                wots_addr, top_tree_addr,
                (uint32_t)~0 /* ~0 means "don't bother generating an auth path */);
}
