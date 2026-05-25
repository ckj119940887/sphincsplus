/* =====================================================================
 * address.h —— SPHINCS+ ADRS (32 字节地址) 操作接口
 *
 * 这一份头声明了 11 个把"字段写进 ADRS"的小函数, 实现在 src/address.c。
 * 详细的字段含义、字节偏移、域分离原理见:
 *   - PDF §1 末尾 "SPHINCS+ 地址 ADRS"
 *   - include/shake_offsets.h (各字段偏移)
 *   - src/address.c 注释 (每个函数都对照 PDF 章节)
 *
 * SPX_ADDR_TYPE_* 这 7 个枚举值是 ADRS.type 字段的取值; 它们是整套域分离
 * 的核心 (PDF §1.1 / §1.2 / §1.3):
 *   - 0..4 给 thash 用 (公开数据哈希)
 *   - 5..6 给 prf_addr 用 (派生秘密)
 * type 不同, 同样 (layer, tree, kp) 算出的两次 SHAKE 输入也必不撞。
 * ===================================================================== */
#ifndef SPX_ADDRESS_H
#define SPX_ADDRESS_H

#include <stdint.h>
#include "params.h"

/* ADRS.type 字段的所有合法取值 ---------------------------------------- */

/* type=0 : 给 WOTS+ 链上推进一步 (PDF §2.2 step ④b) */
#define SPX_ADDR_TYPE_WOTS     0

/* type=1 : 给"压 WOTS+ pk"那次 thash (PDF §2.2 step ⑤) */
#define SPX_ADDR_TYPE_WOTSPK   1

/* type=2 : 给 hypertree 子树的 Merkle 内部节点 (PDF §2.4) */
#define SPX_ADDR_TYPE_HASHTREE 2

/* type=3 : 给 FORS 的叶子 + FORS Merkle 内部节点 (PDF §2.3 ②) */
#define SPX_ADDR_TYPE_FORSTREE 3

/* type=4 : 给"压 FORS pk"那次 thash (PDF §2.3 step ③) */
#define SPX_ADDR_TYPE_FORSPK   4

/* type=5 : 给 prf_addr 派生 WOTS+ 链起点 sk_i (PDF §1.1) */
#define SPX_ADDR_TYPE_WOTSPRF  5

/* type=6 : 给 prf_addr 派生 FORS 叶子私钥 sk_{i,j} (PDF §1.1 + §2.3 ②a) */
#define SPX_ADDR_TYPE_FORSPRF  6

/* --- ADRS 字段 setter 函数 (实现见 src/address.c) ----------------------
 * 这些函数都"只写一个字段"; 调用者负责把 ADRS 初始化为
 *   uint32_t adrs[8] = {0};
 * 后再逐个填字段。
 *
 * 每个 setter 都对应 32 字节 ADRS 里的一段, 偏移见 shake_offsets.h。
 */

/* 写 layer (offset 3, 1 B) —— hypertree 第几层 (∈ [0, SPX_D)) */
#define set_layer_addr SPX_NAMESPACE(set_layer_addr)
void set_layer_addr(uint32_t addr[8], uint32_t layer);

/* 写 tree (offset 8..15, 8 B, big-endian) —— 该层第几棵子树 */
#define set_tree_addr SPX_NAMESPACE(set_tree_addr)
void set_tree_addr(uint32_t addr[8], uint64_t tree);

/* 写 type (offset 19, 1 B) —— 域分离的核心, 取上面 7 个 SPX_ADDR_TYPE_* */
#define set_type SPX_NAMESPACE(set_type)
void set_type(uint32_t addr[8], uint32_t type);

/* 把 (layer, tree) 这 16 字节从 in 拷贝到 out
 * (用于同一棵子树里做多种哈希) */
#define copy_subtree_addr SPX_NAMESPACE(copy_subtree_addr)
void copy_subtree_addr(uint32_t out[8], const uint32_t in[8]);

/* --- 第二组: WOTS+ / FORS keypair (kp) 字段 -------------------------- */

/* 写 kp (offset 20..23, 4 B, big-endian) —— 子树里第几个 OTS 密钥对
 * (∈ [0, 2^SPX_TREE_HEIGHT)) */
#define set_keypair_addr SPX_NAMESPACE(set_keypair_addr)
void set_keypair_addr(uint32_t addr[8], uint32_t keypair);

/* 写 chain_addr (offset 27, 1 B) —— WOTS+ 第几条链 (∈ [0, 35))
 * 仅在 type ∈ {WOTS, WOTSPRF} 时有意义 */
#define set_chain_addr SPX_NAMESPACE(set_chain_addr)
void set_chain_addr(uint32_t addr[8], uint32_t chain);

/* 写 hash_addr (offset 31, 1 B) —— WOTS+ 链上第几步 (∈ [0, 15])
 * 仅在 type ∈ {WOTS, WOTSPRF} 时有意义 */
#define set_hash_addr SPX_NAMESPACE(set_hash_addr)
void set_hash_addr(uint32_t addr[8], uint32_t hash);

/* 把 (layer, tree, kp) 三段从 in 拷到 out (用于同一 OTS 内多种哈希) */
#define copy_keypair_addr SPX_NAMESPACE(copy_keypair_addr)
void copy_keypair_addr(uint32_t out[8], const uint32_t in[8]);

/* --- 第三组: FORS / Merkle 节点的 (height, index) 字段 --------------- */

/* 写 tree_height (offset 27, 1 B) —— FORS / Merkle 节点的高度
 * 注意: 该字节位置和 chain_addr 重合; 调用者必须确保 type 字段已设为
 * HASHTREE / FORSTREE / FORSPK / WOTSPK / FORSPRF 之一 */
#define set_tree_height SPX_NAMESPACE(set_tree_height)
void set_tree_height(uint32_t addr[8], uint32_t tree_height);

/* 写 tree_index (offset 28..31, 4 B, big-endian) —— 该高度上的全局编号
 *   = i · 2^(6-h) + t   (PDF §2.3 ② "符号约定")
 * 注意: 该 4 字节位置和 hash_addr 那段重合, 同样靠 type 区分解读 */
#define set_tree_index SPX_NAMESPACE(set_tree_index)
void set_tree_index(uint32_t addr[8], uint32_t tree_index);

#endif
