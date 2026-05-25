/* =====================================================================
 * shake_offsets.h —— SHAKE 哈希族下 ADRS 各字段在 32 字节里的字节偏移
 *
 * 整个 SPHINCS+ 的"域分离"完全靠这张表。读 PDF §1 ADRS 那段 + §2.3
 * "符号约定"那张布局图时, 直接对照这里 7 个偏移值。
 *
 * 32 字节 ADRS 的布局 (SHAKE 版):
 *
 *   offset:  0  1  2  3   4  5  6  7    8  9 10 11 12 13 14 15
 *   field :  .  .  .  L   .  .  .  .    T  T  T  T  T  T  T  T
 *
 *   offset: 16 17 18 19  20 21 22 23   24 25 26 27  28 29 30 31
 *   field :  .  .  .  R   K  K  K  K    .  .  .  C   .  .  .  H
 *
 *      L = layer            (1 B)         T = tree   (8 B, big-endian)
 *      R = type / reason    (1 B)         K = kp     (4 B, big-endian)
 *      C = chain  (WOTS+)   (1 B)         H = hash   (WOTS+) (1 B)
 *      或者复用为:
 *      tree_height          (1 B, offset 27, FORS / Merkle 节点用)
 *      tree_index           (4 B, offset 28..31, FORS / Merkle 节点用)
 *
 * **同一对字节位置**根据 ADRS.type 字段有两种解读:
 *   type ∈ {WOTS=0, WOTSPRF=5}: byte[27]=chain, byte[31]=hash, byte[28..30]=0
 *   type ∈ 其它 (HASHTREE/FORSTREE/FORSPK/FORSPRF/WOTSPK):
 *                              byte[27]=tree_height, byte[28..31]=tree_index
 *
 * 不同哈希族 (SHAKE / SHA2 / Haraka) 选择不同的字节偏移; 这里专给 SHAKE
 * 用。SHA2 / Haraka 各自有 sha2_offsets.h / haraka_offsets.h (本 rewrite
 * 不带这两个, 它们在 ref/ 里)。
 * ===================================================================== */
#if !defined( SHAKE_OFFSETS_H_ )
#define SHAKE_OFFSETS_H_

/* 第 3 字节: layer (1 B), 写"在 hypertree 第几层" */
#define SPX_OFFSET_LAYER     3

/* 第 8..15 字节: tree (8 B, big-endian), 写"该层第几棵 Merkle 子树" */
#define SPX_OFFSET_TREE      8

/* 第 19 字节: type (1 B), 域分离的核心
 *   取值 0..6, 详见 address.h 的 SPX_ADDR_TYPE_* 常量 */
#define SPX_OFFSET_TYPE      19

/* 第 20..23 字节: kp_addr (4 B, big-endian), 写"子树中第几个 OTS 密钥对" */
#define SPX_OFFSET_KP_ADDR   20

/* 第 27 字节: WOTS+ 链编号 (∈ [0, 35))
 * 只在 type ∈ {WOTS, WOTSPRF} 时有意义 */
#define SPX_OFFSET_CHAIN_ADDR 27

/* 第 31 字节: WOTS+ 链上的位置 (∈ [0, 15])
 * 只在 type ∈ {WOTS, WOTSPRF} 时有意义 */
#define SPX_OFFSET_HASH_ADDR 31

/* 第 27 字节(同 CHAIN_ADDR): FORS / Merkle 节点的高度 h
 * type ∈ {HASHTREE, FORSTREE, FORSPK, FORSPRF, WOTSPK} 时, 这字节解读为 h */
#define SPX_OFFSET_TREE_HGT  27

/* 第 28..31 字节(覆盖 HASH_ADDR 那段): FORS / Merkle 节点的全局编号
 * = i · 2^(6-h) + t  (PDF §2.3 ② "符号约定") */
#define SPX_OFFSET_TREE_INDEX 28

/* 标志: "我们正在编译 SHAKE 版" (其它 hash_*.c 文件用来 #ifdef 区分) */
#define SPX_SHAKE 1

#endif /* SHAKE_OFFSETS_H_ */
