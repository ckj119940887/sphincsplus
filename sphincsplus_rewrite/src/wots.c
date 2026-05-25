/* =====================================================================
 * wots.c —— WOTS+ 一次性签名: 编码、校验和、验证 (PDF §2.2)
 *
 * 本文件实现 WOTS+ 的"通用"部分:
 *
 *   1) gen_chain()        —— 在一条链上向前推 N 步 (PDF §2.2 step ④b)
 *   2) base_w()           —— 把 N 字节消息切成 LEN1 个 0..w-1 的 digit
 *                            (PDF §2.2 step ①)
 *   3) wots_checksum()    —— 计算并编码 3 位 base-16 校验和
 *                            (PDF §2.2 step ②③)
 *   4) chain_lengths()    —— base_w + checksum, 输出全部 35 个 digit
 *   5) wots_pk_from_sig() —— 验证时用: 从签名 + 消息恢复 WOTS+ 公钥
 *                            (PDF §2.2 step ⑦)
 *
 * 签名时把链跑到底、并捎带写出 sig 的逻辑不在这里, 而在
 * src/wotsx1.c::wots_gen_leafx1 里 (PDF §2.2 step ④/⑤/⑥)。
 *
 * shake-128f 参数:
 *      N = 16, w = 16, log_w = 4, LEN1 = 32, LEN2 = 3, LEN = 35
 *      每条链长度 w-1 = 15 步, 共 16 个节点 (位置 0..15)
 * ===================================================================== */

#include <stdint.h>
#include <string.h>

#include "utils.h"
#include "utilsx1.h"
#include "hash.h"
#include "thash.h"
#include "wots.h"
#include "wotsx1.h"
#include "address.h"
#include "params.h"

/* ---------------------------------------------------------------------
 * gen_chain —— 在某一条 WOTS+ 链上向前走 steps 步
 * ---------------------------------------------------------------------
 * 输入: in = 链上"起点位置 start"处的 16 字节节点 v_{i, start}
 * 输出: out = v_{i, start + steps} (steps 不能让位置超过 w-1)
 *
 * 实现细节 (PDF §2.2 step ④b):
 *   每一步:
 *      set_hash_addr(addr, k)         ← 当前位置 (即"输入"在链上是第 k 个)
 *      out = thash(out, 1, ctx, addr) ← 经一次 thash 推进到位置 k+1
 *   所以 hash_addr 取的是"输入侧"的位置, 不是"输出侧"的, 这跟 PDF 里
 *   "v_{i,k+1} = thash(v_{i,k}, ADRS_with_hash=k)" 的描述完全一致。
 *
 * 谁在调:
 *   - wotsx1.c 在生成链 / 签名时 (从 sk 一直走到链终点)
 *   - 本文件 wots_pk_from_sig 在验证时 (从 sig_i 再走 w-1-d_i 步)
 */
static void gen_chain(unsigned char *out, const unsigned char *in,
                      unsigned int start, unsigned int steps,
                      const spx_ctx *ctx, uint32_t addr[8])
{
    uint32_t i;

    /* 先把"起点位置 start 处的节点"复制到 out */
    memcpy(out, in, SPX_N);

    /* 然后从位置 start 起, 走 steps 次 thash, 但不能越过链顶 w-1 */
    for (i = start; i < (start+steps) && i < SPX_WOTS_W; i++) {
        set_hash_addr(addr, i);          /* hash_addr = 当前位置 (输入侧) */
        thash(out, out, 1, ctx, addr);   /* out <- v_{addr.chain, i+1} */
    }
}

/* ---------------------------------------------------------------------
 * base_w —— 把字节串按 log_w 位一段切成 base-w 数字 (PDF §2.2 step ①)
 * ---------------------------------------------------------------------
 * 输入: input[]  共 ⌈out_len · log_w / 8⌉ 字节
 *       out_len  期望输出多少个 digit
 * 输出: output[] 共 out_len 个 0..(w-1) 之间的整数
 *
 * 约束: log_w 必须整除 8 (shake-128f 下 log_w=4 ⇒ 每字节 2 个 digit)
 *
 * 切割规则 (与 PDF §2.2 step ① demo 表格完全一致):
 *   从高位到低位 (大端 nibble-first):
 *      byte = 0x48 = 0100 1000
 *      output[2k]   = (byte >> 4) & 0xF = 4    ← 高 nibble
 *      output[2k+1] = (byte >> 0) & 0xF = 8    ← 低 nibble
 *
 * 谁在调:
 *   - chain_lengths(), 拆消息 (LEN1 = 32 个 digit)
 *   - wots_checksum(), 拆校验和 (LEN2 = 3 个 digit)
 *   - fors 那边不用这个 (FORS 用的是 LSB-优先的 message_to_indices)
 */
static void base_w(unsigned int *output, const int out_len,
                   const unsigned char *input)
{
    int in = 0;          /* 在 input[] 里读到第几字节 */
    int out = 0;         /* 在 output[] 里写到第几位 */
    unsigned char total; /* 当前字节缓存 */
    int bits = 0;        /* 当前字节里还剩多少位没消费 */
    int consumed;

    for (consumed = 0; consumed < out_len; consumed++) {
        if (bits == 0) {
            total = input[in];
            in++;
            bits += 8;
        }
        bits -= SPX_WOTS_LOGW;                          /* 从高位往低位走 */
        output[out] = (total >> bits) & (SPX_WOTS_W - 1);
        out++;
    }
}

/* ---------------------------------------------------------------------
 * wots_checksum —— 计算并编码 3 位 base-16 校验和 (PDF §2.2 step ②③)
 * ---------------------------------------------------------------------
 * 输入: msg_base_w[] 共 LEN1 = 32 个消息 digit
 * 输出: csum_base_w[] 共 LEN2 = 3 个校验和 digit (都 ∈ [0, w-1])
 *
 * 计算公式:
 *      csum = Σ_{i=0..LEN1-1} (w - 1 - msg_base_w[i])
 *
 * 安全意义 (PDF §2.2 demo step ⑧):
 *   如果消息任何一个 d_i 变大, csum 必然变小, 编码出的校验和某 digit
 *   也跟着变小。攻击者沿链向前走是免费的, 但"让某 digit 变小"等于求
 *   thash 的原像, 概率 2^{-128}, 撞墙。
 *
 * 编码技巧:
 *   先把 csum 左移 (8 - (LEN2·log_w)%8)%8 = 4 位, 再 ull_to_bytes 装进
 *   ⌈LEN2·log_w/8⌉ = 2 字节, 最后 base_w 切出 LEN2=3 个 nibble。
 *   左移 4 位的目的: 让 LEN2·log_w = 12 bit 在 2 字节里"高位对齐", 这样
 *   base_w 直接切前 3 个 nibble 就拿到了正确的校验和数字。
 */
static void wots_checksum(unsigned int *csum_base_w,
                          const unsigned int *msg_base_w)
{
    unsigned int csum = 0;
    unsigned char csum_bytes[(SPX_WOTS_LEN2 * SPX_WOTS_LOGW + 7) / 8];  /* 2 字节 */
    unsigned int i;

    /* 计算 csum (PDF §2.2 step ②: csum = Σ(w-1-d_i)) */
    for (i = 0; i < SPX_WOTS_LEN1; i++) {
        csum += SPX_WOTS_W - 1 - msg_base_w[i];
    }

    /* 把 csum 编码成 LEN2 个 base-w digit (PDF §2.2 step ③):
     *   1) 左移把 LEN2·log_w 位"高位对齐"到 2 字节里
     *   2) ull_to_bytes 大端装进 csum_bytes
     *   3) base_w 切出 LEN2 个 nibble */
    csum = csum << ((8 - ((SPX_WOTS_LEN2 * SPX_WOTS_LOGW) % 8)) % 8);
    ull_to_bytes(csum_bytes, sizeof(csum_bytes), csum);
    base_w(csum_base_w, SPX_WOTS_LEN2, csum_bytes);
}

/* ---------------------------------------------------------------------
 * chain_lengths —— 把消息编码成完整的 35 个 digit (PDF §2.2 step ①+③)
 * ---------------------------------------------------------------------
 * 输入: msg 共 SPX_N = 16 字节
 * 输出: lengths[] 共 LEN = 35 个数字
 *       lengths[0 .. LEN1-1]  = base_w(msg)        (消息部分, LEN1=32 个)
 *       lengths[LEN1 .. LEN-1] = csum_base_w       (校验和部分, LEN2=3 个)
 *
 * "lengths" 这个名字的来历: 每个数字 d_i 代表"链 i 上要在第 d_i 个位置
 * 披露/停下", 也就是 v_{i, d_i} 这个节点; 验证者从 sig_i 再走
 * (w-1-d_i) 步才能到链终点。所以 d_i 既是消息的 digit, 也是"链长度"
 * 的反向指标。
 */
void chain_lengths(unsigned int *lengths, const unsigned char *msg)
{
    base_w(lengths, SPX_WOTS_LEN1, msg);
    wots_checksum(lengths + SPX_WOTS_LEN1, lengths);
}

/* ---------------------------------------------------------------------
 * wots_pk_from_sig —— 验证用: 从 (sig, msg) 重算 WOTS+ 公钥 (PDF §2.2 step ⑦)
 * ---------------------------------------------------------------------
 * 输入:  sig[]  共 LEN × N = 560 字节, 35 个 v_{i, d_i}
 *        msg[]  16 字节 (= FORS pk 或上层 subroot)
 *        addr   ADRS, type 应已设为 SPX_ADDR_TYPE_WOTS,
 *               其余 layer/tree/kp 来自调用者
 * 输出:  pk[]   共 LEN × N = 560 字节, 35 个 chain_end_i
 *
 * 工作流程 (PDF §2.2 step ⑦):
 *   1) 用 chain_lengths(msg) 算出 35 个 d_i (其中包含 3 个 csum digit)
 *   2) 对每条链 i:
 *        - set_chain_addr(addr, i)
 *        - 从 sig 段 sig_i = v_{i, d_i} 出发,
 *          gen_chain() 向前走 (w-1-d_i) 步, 拿到 chain_end_i
 *        - 把 chain_end_i 写到 pk[i*N..(i+1)*N]
 *
 * 这一步**不做**最后那次 thash(35 chain_end → WOTS+ pk) 压缩 —— 那由
 * 调用者 (sign.c::crypto_sign_verify) 单独做。
 */
void wots_pk_from_sig(unsigned char *pk,
                      const unsigned char *sig, const unsigned char *msg,
                      const spx_ctx *ctx, uint32_t addr[8])
{
    unsigned int lengths[SPX_WOTS_LEN];  /* 35 个 d_i */
    uint32_t i;

    chain_lengths(lengths, msg);

    for (i = 0; i < SPX_WOTS_LEN; i++) {
        set_chain_addr(addr, i);                       /* 标明现在算第 i 条链 */
        gen_chain(pk + i*SPX_N,                        /* 输出: chain_end_i */
                  sig + i*SPX_N,                       /* 起点: sig_i = v_{i, d_i} */
                  lengths[i],                          /* start = d_i */
                  SPX_WOTS_W - 1 - lengths[i],         /* 还要走 (15 - d_i) 步 */
                  ctx, addr);
    }
}
