/* =====================================================================
 * wotsx1.c —— "一次性走完整个 WOTS+, 同时产生公钥叶子和(可选)签名"
 *
 * 这里的 wots_gen_leafx1 是 SPHINCS+ 签名/keygen 中**最热点的函数**:
 * 每次 hypertree 走 treehashx1 时都要为子树的每个叶子调用一次, 它把
 * "PDF §2.2 step ④ + step ⑤"两步合并成一次循环:
 *
 *   step ④ : 用 prf_addr 派生 35 条链的 sk_i, 然后把每条链跑到底
 *            (15 次 thash) 得到 chain_end_i
 *   step ⑤ : 把 35 个 chain_end 用一次 thash(..., inblocks=35) 压成
 *            16 字节, 这就是 hypertree 上的一片 Merkle 叶子
 *
 * 而且如果**当前这个 keypair 正好是要签名的那一个** (leaf_idx ==
 * info->wots_sign_leaf), 它还会在跑链途中把签名 sig_i = v_{i, d_i}
 * 顺手写进 info->wots_sig —— 这就是"x1"后缀的含义: 一次循环就把
 * 签名 + 叶子全做好。
 *
 * 调用者 (merkle.c::merkle_sign + utilsx1.c::treehashx1) 在子树的每个
 * 叶子上调它一次, 拿到 dest = leaf, 然后由 treehashx1 沿 Merkle 树合
 * 并出 subroot。
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "utils.h"
#include "hash.h"
#include "thash.h"
#include "wots.h"
#include "wotsx1.h"
#include "address.h"
#include "params.h"

/*
 * wots_gen_leafx1 —— 为子树某个叶子位置, 跑完 WOTS+ 全流程, 产出叶子
 *                    (并在选定叶子上顺手输出 WOTS+ 签名)
 *
 * 参数:
 *   dest      输出 16 字节, 子树第 leaf_idx 个叶子值
 *   ctx       PUB_SEED / SK_SEED 上下文
 *   leaf_idx  当前叶子在子树里的位置 (0..2^H-1)
 *   v_info    struct leaf_info_x1 *, 含:
 *               wots_sig       签名输出缓冲 (560 字节), 仅在签名时用
 *               wots_sign_leaf "要签名的叶子编号"; 若不签则填 0xFFFFFFFF
 *               wots_steps     LEN=35 个 d_i, 由 sign.c 提前用
 *                              chain_lengths(待签的"消息") 算好
 *               leaf_addr      可写 ADRS, 用于跑链 (type 在循环里会切)
 *               pk_addr        可写 ADRS, 用于最后一次 pk 压缩 (type=WOTSPK)
 *
 * 关键设计:
 *   - wots_k_mask = 0           ⇒ 当前正在生成签名的那个 keypair
 *                                  wots_k = wots_steps[i] | 0 = d_i
 *                                  在 k == d_i 那一步把节点抄进 wots_sig
 *   - wots_k_mask = 0xFFFFFFFF  ⇒ 只是路过, 不签名
 *                                  wots_k = 0xFFFFFFFF, 永远撞不到
 *                                  k ∈ [0, w-1) ⇒ 不写 sig
 *   这种"用一个 mask 控制 if 是否触发"的技巧可以让两条路径**走完全相同的
 *   thash 次数**, 时间/缓存行为接近一致, 降低侧信道风险。
 */
void wots_gen_leafx1(unsigned char *dest,
                   const spx_ctx *ctx,
                   uint32_t leaf_idx, void *v_info) {
    struct leaf_info_x1 *info = v_info;
    uint32_t *leaf_addr = info->leaf_addr;          /* 跑链用的 ADRS */
    uint32_t *pk_addr   = info->pk_addr;            /* 压缩 pk 用的 ADRS */
    unsigned int i, k;
    unsigned char pk_buffer[ SPX_WOTS_BYTES ];      /* 35 × 16 = 560 字节, 装 chain_end */
    unsigned char *buffer;
    uint32_t wots_k_mask;

    /* 判断当前是不是"要签名的那个 keypair" -------------------------- */
    if (leaf_idx == info->wots_sign_leaf) {
        /* 是 → 在 k == d_i 时写签名 */
        wots_k_mask = 0;
    } else {
        /* 不是 → 让 wots_k 始终 = 0xFFFFFFFF, 内层 if 永远不触发 */
        wots_k_mask = (uint32_t)~0;
    }

    /* ADRS 设到本 keypair (kp = leaf_idx); 链/哈希字段进入循环再设 */
    set_keypair_addr( leaf_addr, leaf_idx );
    set_keypair_addr( pk_addr,   leaf_idx );

    /* 主循环: 对 35 条链各走一次 ------------------------------------ */
    for (i = 0, buffer = pk_buffer; i < SPX_WOTS_LEN; i++, buffer += SPX_N) {
        /* wots_k = "应该在哪一步把当前节点写进签名" (PDF §2.2 step ④)
         *   - 签名模式: wots_k = d_i (∈ [0, 15])
         *   - 非签名模式: wots_k = 0xFFFFFFFF, k 永远不会等于它 */
        uint32_t wots_k = info->wots_steps[i] | wots_k_mask;

        /* (a) PDF §2.2 step ④: 用 prf_addr 派生链 i 的起点 sk_i -------- */
        set_chain_addr(leaf_addr, i);
        set_hash_addr (leaf_addr, 0);
        set_type      (leaf_addr, SPX_ADDR_TYPE_WOTSPRF);   /* type=5 → 派生秘密 */

        prf_addr(buffer, ctx, leaf_addr);                   /* buffer = sk_i = v_{i,0} */

        /* (b) 切回 type=WOTS, 进入"走链"模式 -------------------------- */
        set_type(leaf_addr, SPX_ADDR_TYPE_WOTS);            /* type=0 → 链推进 */

        /* (c) 内循环: 把链从位置 0 跑到位置 w-1 = 15 ------------------- */
        for (k=0;; k++) {
            /* 如果 k 命中 d_i, 把当前节点 (v_{i,k}) 抄进 sig[i*N..]
             * (PDF §2.2 step ⑥): sig_i = v_{i, d_i} */
            if (k == wots_k) {
                memcpy( info->wots_sig + i * SPX_N, buffer, SPX_N );
            }

            /* 到链顶就停; buffer 此时是 v_{i, w-1} = chain_end_i = pk_i */
            if (k == SPX_WOTS_W - 1) break;

            /* 否则: 设 hash_addr = k, 走一步 thash → v_{i, k+1} */
            set_hash_addr(leaf_addr, k);
            thash(buffer, buffer, 1, ctx, leaf_addr);
        }
        /* 循环结束: buffer = chain_end_i, 同时 pk_buffer[i*N..] 也已就绪 */
    }

    /* (d) PDF §2.2 step ⑤: 把 35 个 chain_end 一次 thash 压成 1 片 Merkle 叶子
     *      thash(out, in, inblocks=35, ctx, addr_WOTSPK)
     *      → SHAKE256(PUB_SEED ‖ ADRS_WOTSPK ‖ 35×16 B, 16 B) */
    thash(dest, pk_buffer, SPX_WOTS_LEN, ctx, pk_addr);
}
