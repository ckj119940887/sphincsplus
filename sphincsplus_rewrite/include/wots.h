/* =====================================================================
 * wots.h —— WOTS+ 一次性签名"通用"接口 (PDF §2.2)
 *
 * 暴露 2 个函数, 都用于"消息 ↔ 链 digit"的换算:
 *
 *   chain_lengths     —— 把 N 字节消息 + 校验和编码成 35 个 d_i
 *                        (PDF §2.2 step ①+③, base_w + checksum 合并版)
 *
 *   wots_pk_from_sig  —— 验证用: (WOTS_sig, msg) → 35 个 chain_end
 *                        (PDF §2.2 step ⑦, 把签名沿链向前走)
 *
 * 与之配对的"签名时把链跑到底、顺便写出 WOTS_sig"逻辑在 wotsx1.h 的
 * wots_gen_leafx1 里 (PDF §2.2 step ④+⑤+⑥)。
 *
 * shake-128f 参数:
 *      N = 16,  w = 16,  LEN1 = 32,  LEN2 = 3,  LEN = 35
 *      链长 w-1 = 15 步, 共 16 个节点 (位置 0..15)
 *      签名长度 LEN × N = 560 字节
 * ===================================================================== */
#ifndef SPX_WOTS_H
#define SPX_WOTS_H

#include <stdint.h>

#include "params.h"
#include "context.h"

/*
 * wots_pk_from_sig —— 验证时用, 把 WOTS+ 签名还原成 35 个 chain_end
 *
 * 输入:
 *   sig  560 字节, 35 段 v_{i, d_i} (来自 sign.c 签名时挑出的链节点)
 *   msg  16 字节, 本次 WOTS+ 要签的"消息" (FORS pk 或上层 subroot)
 *   addr ADRS, type 已设为 SPX_ADDR_TYPE_WOTS, layer/tree/kp 来自调用者
 * 输出:
 *   pk   560 字节, 35 段 chain_end_i (= 每条链终点)
 *
 * 工作流程:
 *   1) chain_lengths(msg) → 35 个 d_i (含 3 个 csum digit)
 *   2) 对每条链 i: 从 sig_i 出发, 走 (w-1-d_i) 次 thash → chain_end_i
 *
 * **不**做最后"压 35 chain_end → 16 字节 pk"那次 thash; 那由 sign.c 的
 * verify 路径单独调 thash(.., inblocks=35, type=WOTSPK) 完成。
 */
#define wots_pk_from_sig SPX_NAMESPACE(wots_pk_from_sig)
void wots_pk_from_sig(unsigned char *pk,
                      const unsigned char *sig, const unsigned char *msg,
                      const spx_ctx *ctx, uint32_t addr[8]);

/*
 * chain_lengths —— 把 16 字节消息编码成完整的 35 个 digit
 *
 * 输出 lengths[]:
 *   lengths[0     .. LEN1-1]  = base_w(msg)     32 个消息 digit
 *   lengths[LEN1  .. LEN-1 ]  = wots_checksum   3 个校验和 digit
 *
 * 每个值 ∈ [0, w-1] = [0, 15]; 它决定"链 i 上要披露第 d_i 个节点"。
 *
 * 校验和的安全意义见 PDF §2.2 demo step ⑧: 任何让消息 digit 变大的修改
 * 都让 csum 变小, 攻击者必须求 thash 原像才行, 撞墙。
 */
#define chain_lengths SPX_NAMESPACE(chain_lengths)
void chain_lengths(unsigned int *lengths, const unsigned char *msg);

#endif
