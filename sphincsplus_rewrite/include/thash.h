/* =====================================================================
 * thash.h —— SPHINCS+ "可调哈希函数" (tweakable hash) 接口
 *
 * 实现在 src/thash_shake_simple.c, 详细见 PDF §1.2。
 *
 * thash 的公式 (PDF §1.2):
 *   out = SHAKE256( PUB_SEED ‖ ADRS ‖ in, 16 字节 )
 *         └16 B─┘ └32 B─┘ └ inblocks × N ─┘
 *         总输入 = 48 + inblocks · N 字节
 *
 * 它和 prf_addr (hash.h) 结构几乎一样, 区别只在最后一段:
 *   prf_addr 末段 = SK_SEED (固定 16 B)         ⇒ PRF, 派生秘密
 *   thash    末段 = in (可变长公开数据)         ⇒ tweakable hash
 *
 * thash 在协议里的 6 种用途 (按 inblocks × ADRS.type 区分):
 *
 *   inblocks  ADRS.type            谁在用            干什么
 *   --------  ------------------   -----------------  ----------------------
 *      1      0 (WOTS)             wotsx1.c           WOTS+ 链上推一步
 *     35      1 (WOTSPK)           wotsx1.c           压 35 chain_end → 叶子
 *      2      2 (HASHTREE)         utils.c, utilsx1.c Merkle 节点 = thash(L‖R)
 *      1      3 (FORSTREE)         fors.c             FORS 叶子 = thash(sk, 1)
 *      2      3 (FORSTREE)         fors.c             FORS Merkle 节点
 *     33      4 (FORSPK)           fors.c             压 33 root → pk_FORS
 *
 * thash 永远不接触 SK_SEED ──  跟 prf_addr 形成"秘密世界唯一入口 vs
 * 公开世界唯一工具"的对照 (PDF §1.3)。
 * ===================================================================== */
#ifndef SPX_THASH_H
#define SPX_THASH_H

#include "context.h"
#include "params.h"

#include <stdint.h>

/*
 * thash —— 可调哈希
 *
 * @param out       输出 16 字节 (SPX_N)
 * @param in        输入数据, inblocks × SPX_N 字节
 * @param inblocks  N 字节块数, 见上面表
 * @param ctx       含 pub_seed 的上下文
 * @param addr      ADRS, 调用者已设好 type / tree_height / tree_index / ...
 */
#define thash SPX_NAMESPACE(thash)
void thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
           const spx_ctx *ctx, uint32_t addr[8]);

#endif
