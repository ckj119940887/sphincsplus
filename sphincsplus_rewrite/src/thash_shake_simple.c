/* =====================================================================
 * thash_shake_simple.c —— SPHINCS+ 可调哈希函数 thash (SHAKE 版, simple
 * 变体, 对应 FIPS-205 / SLH-DSA 标准化的版本)
 *
 * 这就是 PDF §1.2 详细描述的"可调哈希"——把任意 inblocks × N 字节的
 * **公开数据**, 加上 32 字节 ADRS 做一次域分离的 SHAKE256, 输出 N = 16
 * 字节。它是整个 SPHINCS+ 协议里**除 prf_addr 之外**的唯一哈希入口。
 *
 * 公式（PDF §1.2）：
 *      out = SHAKE256( PUB_SEED ‖ ADRS ‖ in ,  输出 N = 16 字节 )
 *            └─16 B─┘ └─32 B─┘ └─ inblocks × N B ─┘
 *            输入总长度 = 48 + inblocks × N 字节
 *
 * 跟 prf_addr 的区别（PDF §1.3）：唯一差别就是输入末段——prf_addr 末段
 * 是 SK_SEED (固定 16 B), 这里末段是 in (可变长度的公开数据)。
 *
 * 整个 SPHINCS+ 里 thash 被调用的几种典型场景 (PDF §1.2 表)：
 *
 *   inblocks  ADRS.type            谁在用                    干什么
 *   --------  ------------------   -----------------------   --------------------
 *      1      0 (WOTS)             wotsx1.c, 走 WOTS+ 链一步  v_{i,k+1} = thash(v_{i,k})
 *     35      1 (WOTSPK)           wotsx1.c, 压 WOTS+ pk     35 chain_end → 1 叶子
 *      2      2 (HASHTREE)         utils.c / utilsx1.c       Merkle 节点 = thash(L ‖ R)
 *      1      3 (FORSTREE)         fors.c, FORS 叶子          l_{i,j} = thash(sk_{i,j})
 *      2      3 (FORSTREE)         fors.c, FORS Merkle 节点  n^h_{i,t} = thash(L ‖ R)
 *     33      4 (FORSPK)           fors.c, 压 FORS pk        33 root → pk_FORS
 *
 * thash 永远不接触 SK_SEED——它的"输入"要么是上一次哈希的结果, 要么是
 * 已经被 prf_addr 派生出来的"中间值"(对 thash 而言就是 16 字节公开数据)。
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "thash.h"
#include "address.h"
#include "params.h"
#include "utils.h"

#include "fips202.h"

/**
 * thash —— "可调哈希"; 把 inblocks 个 N 字节块拼起来哈一次
 *
 * @param out       输出, 16 字节 (SPX_N)
 * @param in        输入数据, 共 inblocks × SPX_N 字节
 * @param inblocks  N 字节块的个数 (取值见上面注释表)
 * @param ctx       带 pub_seed 的上下文
 * @param addr      32 字节 ADRS, 调用者已经把 type / tree_height / tree_index
 *                  / ... 等字段设好
 */
void thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
           const spx_ctx *ctx, uint32_t addr[8])
{
    /* 栈上变长缓冲: 48 字节固定头 (PUB_SEED + ADRS) + 可变尾 (in) */
    SPX_VLA(uint8_t, buf, SPX_N + SPX_ADDR_BYTES + inblocks*SPX_N);

    /* 按 PDF §1.2 公式顺序拼接: PUB_SEED ‖ ADRS ‖ in ----------------- */
    memcpy(buf,                          ctx->pub_seed, SPX_N);          /* [0     ..15]      PUB_SEED */
    memcpy(buf + SPX_N,                  addr,          SPX_ADDR_BYTES); /* [16    ..47]      ADRS     */
    memcpy(buf + SPX_N + SPX_ADDR_BYTES, in,            inblocks*SPX_N); /* [48..tail]        in       */

    /* 一次性 SHAKE256 → 16 字节输出。注意输入长度随 inblocks 而变;
     * 例如压 WOTS+ pk (inblocks=35) 时, 输入是 608 字节, 这正是 PDF
     * §2.2 step ⑤ "把 35 个 chain_end 压成 WOTS+ 公钥" 描述的那一次. */
    shake256(out, SPX_N, buf, SPX_N + SPX_ADDR_BYTES + inblocks*SPX_N);
}
