/* =====================================================================
 * address.c —— SPHINCS+ 地址 (ADRS) 各字段的"写入"工具函数
 *
 * 对应 PDF §1（"两类域分离 / SPHINCS+ 地址 ADRS"），以及 §1.1 / §1.2 /
 * §2.3 ②"符号约定"里反复用到的 ADRS 字段（layer / tree / type / kp /
 * chain / tree_height / tree_index / hash）。
 *
 * 设计要点（参见 PDF §1）：
 *   - ADRS 是 32 字节，按 uint32_t[8] 存储，但所有字段都是按字节偏移
 *     写入的（偏移见 include/shake_offsets.h）。
 *   - SHAKE 版的字节偏移：
 *         L  (layer)        : offset 3
 *         T  (tree, 8B)     : offset 8..15
 *         R  (type)         : offset 19
 *         K  (kp_addr, 4B)  : offset 20..23
 *         C  (chain_addr)   : offset 27         ← WOTS+ 用
 *         H  (hash_addr)    : offset 31         ← WOTS+ 用
 *      tree_height          : offset 27         ← FORS / Merkle 节点用,
 *                                                 复用 chain_addr 的字节位
 *      tree_index (4B)      : offset 28..31     ← FORS / Merkle 节点用,
 *                                                 覆盖 hash_addr 那段
 *
 *   - "type"（offset 19）是整套域分离的核心：见 address.h 里的
 *     SPX_ADDR_TYPE_WOTS / WOTSPK / HASHTREE / FORSTREE / FORSPK /
 *     WOTSPRF / FORSPRF，每个值都给 ADRS 一个独立"用途标签"。
 *
 * 注意：所有这些函数都**只写一个字段**，不会清零别的字段；调用者要
 *      自己负责把 ADRS 初始化为合适的状态（一般是 uint32_t adrs[8] = {0}）。
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "address.h"
#include "params.h"
#include "utils.h"

/* -------- 1) 第一组：与"在 hypertree 里的位置"相关的字段 ---------- */

/*
 * 写入"layer"（hypertree 第几层），1 字节。
 *
 * PDF §2.4：hypertree 有 SPX_D = 22 层，每条签名路径上每一层贡献 1 个
 * WOTS+；layer 字段就是用来区分"在哪一层做 thash"。SHAKE 版 layer 占
 * 1 字节，位于 ADRS[3]。
 */
void set_layer_addr(uint32_t addr[8], uint32_t layer)
{
    ((unsigned char *)addr)[SPX_OFFSET_LAYER] = (unsigned char)layer;
}

/*
 * 写入"tree"（该 layer 中的第几棵 Merkle 子树），8 字节，big-endian。
 *
 * PDF §2.4 / §4.2：tree 字段最大用 SPX_TREE_HEIGHT * (SPX_D - 1) = 63 bit
 * 来表示底层共 2^63 棵子树；上层一层一层往上"右移"H 位之后，能装进 8
 * 字节绰绰有余。这里用 ull_to_bytes() 写入 8 字节，big-endian。
 */
void set_tree_addr(uint32_t addr[8], uint64_t tree)
{
#if (SPX_TREE_HEIGHT * (SPX_D - 1)) > 64
    #error Subtree addressing is currently limited to at most 2^64 trees
#endif
    ull_to_bytes(&((unsigned char *)addr)[SPX_OFFSET_TREE], 8, tree );
}

/* -------- 2) 第二组："这次 thash 算的是什么"——域分离 ---------- */

/*
 * 写入"type"（哈希用途/原因），1 字节。
 *
 * 这是 SPHINCS+ 域分离的核心，PDF §1.1 / §1.2 反复强调过。type 的取值：
 *
 *   0 = SPX_ADDR_TYPE_WOTS         WOTS+ 链上推进一步
 *   1 = SPX_ADDR_TYPE_WOTSPK       压 35 个 chain_end → WOTS+ pk
 *   2 = SPX_ADDR_TYPE_HASHTREE     Merkle 内部节点 = thash(L ‖ R)
 *   3 = SPX_ADDR_TYPE_FORSTREE     FORS 叶子或 FORS Merkle 节点
 *   4 = SPX_ADDR_TYPE_FORSPK       压 33 个 root → pk_FORS
 *   5 = SPX_ADDR_TYPE_WOTSPRF      派生 WOTS+ 链起点 sk_i (prf_addr)
 *   6 = SPX_ADDR_TYPE_FORSPRF      派生 FORS 叶子私钥 sk_{i,j} (prf_addr)
 *
 * 不同 type 让"同样 (layer, tree, kp, …)" 的两次 SHAKE256 输入永远不会
 * 撞——这就是 type 一个字节做"全局域分离"的精髓。
 */
void set_type(uint32_t addr[8], uint32_t type)
{
    ((unsigned char *)addr)[SPX_OFFSET_TYPE] = (unsigned char)type;
}

/*
 * 把 ADRS 里 (layer, tree) 这两段从一个地址拷到另一个地址。
 *
 * 用途：在同一棵 Merkle 子树里要做多种 thash（比如同时算 WOTS+ 链 +
 * Merkle 内部节点）时，先 copy 一份基础地址，再修改 type 等字段。
 * 拷贝长度 = SPX_OFFSET_TREE + 8 = 8 + 8 = 16 字节（layer 字段在 [0,7]，
 * tree 在 [8,15]）。
 */
void copy_subtree_addr(uint32_t out[8], const uint32_t in[8])
{
    memcpy( out, in, SPX_OFFSET_TREE+8 );
}

/* -------- 3) 第三组：WOTS+ / FORS 特有的"哪一对密钥/哪条链/哪一步" -- */

/*
 * 写入"kp_addr"（keypair address，本子树里第几个 OTS 密钥对），4 字节，
 * big-endian。
 *
 * PDF §2.4：每棵 hypertree 子树有 2^SPX_TREE_HEIGHT = 8 个叶子，每个叶子
 * 对应一个 WOTS+ 密钥对，kp ∈ [0, 8)。FORS 内部 fors_addr 也用 kp 区分
 * 不同 FORS 实例（对应 hypertree 底层用的那个 idx_leaf）。
 */
void set_keypair_addr(uint32_t addr[8], uint32_t keypair)
{
    u32_to_bytes(&((unsigned char *)addr)[SPX_OFFSET_KP_ADDR], keypair);
}

/*
 * 把 ADRS 里 (layer, tree, kp) 三段从一个地址拷到另一个地址。
 *
 * 用途：在同一个 OTS 密钥对内要做多种 hash 时（比如 WOTS+ 链 + WOTS+ pk
 * 压缩）共享 layer/tree/kp，只换 type 和 chain/hash。
 */
void copy_keypair_addr(uint32_t out[8], const uint32_t in[8])
{
    memcpy( out, in, SPX_OFFSET_TREE+8 );
    memcpy( (unsigned char *)out + SPX_OFFSET_KP_ADDR, (unsigned char *)in + SPX_OFFSET_KP_ADDR, 4);
}

/*
 * 写入"chain_addr"（WOTS+ 第几条链），1 字节。
 *
 * PDF §2.2：WOTS+ 有 SPX_WOTS_LEN = 35 条链，chain ∈ [0, 35)。这字段
 * **只在 type ∈ {WOTS, WOTSPRF}** 时有意义；在 FORS / HASHTREE 等情境下
 * 这字节的位置被 tree_height 占用（见下面的 set_tree_height）。
 */
void set_chain_addr(uint32_t addr[8], uint32_t chain)
{
    ((unsigned char *)addr)[SPX_OFFSET_CHAIN_ADDR] = (unsigned char)chain;
}

/*
 * 写入"hash_addr"（WOTS+ 链上的第几步），1 字节。
 *
 * PDF §2.2 step ④b：每条链长 w-1 = 15 步，hash ∈ [0, 15)。同样**只在
 * type ∈ {WOTS, WOTSPRF}** 时有意义。
 *
 * 重要：prf_addr 派生 sk_i 时 hash 固定为 0；随后走链时 set_hash_addr(k)
 * 表示"下一步 v_{i,k+1} = thash(v_{i,k}, …)"。
 */
void set_hash_addr(uint32_t addr[8], uint32_t hash)
{
    ((unsigned char *)addr)[SPX_OFFSET_HASH_ADDR] = (unsigned char)hash;
}

/* -------- 4) 第四组：Merkle / FORS 节点的"高度 + 全局编号" --------- */

/*
 * 写入"tree_height"（FORS / Merkle 节点在树上的高度），1 字节。
 *
 * PDF §2.1 / §2.3：FORS 树 height ∈ [0, 6]（0 = 叶子, 6 = root），
 * Hypertree 子树 height ∈ [0, 3]（0 = 叶子, 3 = root）。
 *
 * 这一字节在内存里**和 chain_addr 共用同一个 offset (27)**——靠 type
 * 字段告诉调用方"现在应该用 chain_addr 解读还是 tree_height 解读"。
 */
void set_tree_height(uint32_t addr[8], uint32_t tree_height)
{
    ((unsigned char *)addr)[SPX_OFFSET_TREE_HGT] = (unsigned char)tree_height;
}

/*
 * 写入"tree_index"（FORS / Merkle 节点的全局编号），4 字节，big-endian。
 *
 * PDF §2.3 ② "符号约定"详细讲了这字段的全局编码：
 *
 *      n^h_{i, t} 在 ADRS 里写的 tree_index = i · 2^{6-h} + t
 *
 * 也就是说同一层里 33 棵 FORS 树**横向串成一条直线**编号，从来不撞。
 * 内存里这 4 字节**与 hash_addr 重叠**（offset 28..31）——同样靠 type
 * 字段区分。
 */
void set_tree_index(uint32_t addr[8], uint32_t tree_index)
{
    u32_to_bytes(&((unsigned char *)addr)[SPX_OFFSET_TREE_INDEX], tree_index );
}
