/* =====================================================================
 * hypertree_monolithic.c —— Hypertree 单函数版（无 ctx / 无回调）
 *
 * 跟 standalone_fors/fors_monolithic.c 同样的"全部 inline 到一个函数"
 * 风格, 这次处理的是 SPHINCS+ 签名流水线的 ④ Hypertree 阶段
 * (sign.c::crypto_sign_signature 里的 22 层 for 循环).
 *
 * 把以下原来分散的"模块化"调用全部 inline 到 mono_hypertree_sign:
 *
 *   原版 (分散在 5 个文件):                  本版 (mono_hypertree_sign 一个函数)
 *   ──────────────────────────────────────  ──────────────────────────────────
 *   sign.c 里的 for-loop                      最外层 22 层循环
 *   merkle.c::merkle_sign                     ─┐
 *   utilsx1.c::treehashx1                      ├ 全部 inline
 *   wotsx1.c::wots_gen_leafx1                  │
 *   wots.c::chain_lengths / base_w /          │
 *                  wots_checksum               │
 *   hash_shake.c::prf_addr                     │
 *   thash_shake_simple.c::thash                │
 *   address.c::set_layer_addr / set_type /     │
 *               set_tree_addr / ...            ─┘
 *
 * 输入接口跟 fors_monolithic 风格一致——只用基础数据类型, 不用 spx_ctx
 * 或 leaf_info_x1 这类结构体。
 *
 * 唯一保留的外部依赖: SHAKE256 (shake256() 来自 src/shake_fips202.c)。
 *
 * 测试 main() 把同一组 (pub_seed, sk_seed, root_input, tree, idx_leaf)
 * 跑两个版本——一个 inline 的 mono_hypertree_sign, 一个用原版 merkle_sign
 * 等等的 reference_hypertree_sign——然后 byte-for-byte 对比 13376 字节
 * hypertree 签名 + 16 字节最终 root。
 * ===================================================================== */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* SHAKE256 借用现成实现 */
extern void shake256(uint8_t *output, size_t outlen,
                     const uint8_t *input, size_t inlen);

/* 原版 merkle_sign 等等供对比用 */
#include "context.h"
#include "address.h"
#include "merkle.h"
#include "params.h"
#include "api.h"          /* crypto_sign_seed_keypair / crypto_sign_signature */
#include "fors.h"         /* fors_pk_from_sig - 从 FORS_sig 反推 pk_FORS */
#include "hash.h"         /* hash_message - 重算 (mhash, tree, idx_leaf) */

/* shake-128f 常量 (跟 params-sphincs-shake-128f.h 一致) */
#define MY_N             16    /* 哈希输出 */
#define MY_D             22    /* hypertree 层数 */
#define MY_TREE_HEIGHT    3    /* 每棵子树高度 */
#define MY_WOTS_W        16    /* Winternitz 参数 */
#define MY_WOTS_LEN1     32    /* base_w(msg) 段长度 */
#define MY_WOTS_LEN2      3    /* checksum 段长度 */
#define MY_WOTS_LEN      35    /* = LEN1 + LEN2 */
#define MY_WOTS_BYTES   (MY_WOTS_LEN * MY_N)  /* 560 字节签名 */

/* 每层 sig 段长度 = WOTS+ sig + auth_path */
#define MY_HT_LAYER_BYTES  (MY_WOTS_BYTES + MY_TREE_HEIGHT * MY_N)  /* 608 */
#define MY_HT_TOTAL_BYTES  (MY_D * MY_HT_LAYER_BYTES)               /* 22·608 = 13376 */

/* ADRS 字段偏移 */
#define OFF_LAYER        3
#define OFF_TREE         8
#define OFF_TYPE        19
#define OFF_KP_ADDR     20
#define OFF_CHAIN_ADDR  27
#define OFF_HASH_ADDR   31
#define OFF_TREE_HGT    27
#define OFF_TREE_INDEX  28

/* ADRS.type 取值 */
#define TY_WOTS       0
#define TY_WOTSPK     1
#define TY_HASHTREE   2
#define TY_WOTSPRF    5

/* =====================================================================
 * mono_hypertree_sign —— 单函数版 Hypertree 签名
 *
 * 接口:
 *   sig         输出, MY_HT_TOTAL_BYTES = 13376 字节
 *               布局: 22 段, 每段 608 字节 = WOTS+_sig (560) ‖ auth_path (48)
 *   root        I/O, 16 字节:
 *               输入 = pk_FORS (来自 FORS)
 *               输出 = 顶层 subroot (验证时应等于 pk.root)
 *   pub_seed    16 字节 (替代原 ctx->pub_seed)
 *   sk_seed     16 字节 (替代原 ctx->sk_seed)
 *   tree        63-bit 路径坐标, 来自 hash_message
 *   idx_leaf    3-bit 路径坐标, 来自 hash_message
 *
 * 每一层做的事 (跟 sign.c::crypto_sign_signature 的 for 循环逐行对应):
 *   ① 设 ADRS: layer = i, tree = 当前 tree, kp = 当前 idx_leaf
 *   ② chain_lengths(root): 把"本层要签的消息"切成 35 个 d_i
 *   ③ treehashx1: 遍历 8 个 WOTS+ 叶子, 算出 subroot + auth_path
 *       在 idx_leaf 那个叶子上顺手把 WOTS+_sig 写进 sig 段
 *   ④ root := subroot, sig += 608, 更新 (tree, idx_leaf) 上移一层
 * ===================================================================== */
static void mono_hypertree_sign(uint8_t *sig,
                                uint8_t *root,
                                const uint8_t pub_seed[MY_N],
                                const uint8_t sk_seed[MY_N],
                                uint64_t tree,
                                uint32_t idx_leaf)
{
    /* ╔═══════════════════════════════════════════════════════════════════╗
     * ║ 22 层 Hypertree 主循环                                            ║
     * ╚═══════════════════════════════════════════════════════════════════╝ */
    for (uint32_t layer = 0; layer < MY_D; layer++) {

        /* ╔═══════════════════════════════════════════════════════╗
         * ║ [inlined: ADRS 模板设置]                              ║
         * ║   tree_addr: type=HASHTREE, 用于 Merkle 内部节点      ║
         * ║   wots_addr: type=WOTS,     用于 WOTS+ 链推进         ║
         * ║   leaf_addr: 跑链时切换 WOTSPRF / WOTS                 ║
         * ║   pk_addr:   type=WOTSPK,   压 35 个 chain_end → 叶子  ║
         * ╚═══════════════════════════════════════════════════════╝ */
        uint32_t tree_addr[8] = {0};
        uint32_t wots_addr[8] = {0};
        uint32_t leaf_addr[8] = {0};
        uint32_t pk_addr[8]   = {0};

        /* set_layer_addr(tree_addr, layer): byte 3 = layer */
        ((uint8_t *)tree_addr)[OFF_LAYER] = (uint8_t)layer;

        /* set_tree_addr(tree_addr, tree): bytes 8..15 = tree (big-endian 8 B) */
        {
            uint8_t *a = (uint8_t *)tree_addr;
            for (int b = 0; b < 8; b++) {
                a[OFF_TREE + b] = (uint8_t)(tree >> (56 - b * 8));
            }
        }

        /* tree_addr.type = HASHTREE */
        ((uint8_t *)tree_addr)[OFF_TYPE] = TY_HASHTREE;

        /* copy_subtree_addr(wots_addr, tree_addr): copy bytes 0..15 (layer + tree) */
        memcpy(wots_addr, tree_addr, OFF_TREE + 8);

        /* wots_addr.type = WOTS */
        ((uint8_t *)wots_addr)[OFF_TYPE] = TY_WOTS;

        /* set_keypair_addr(wots_addr, idx_leaf): bytes 20..23 = idx_leaf */
        {
            uint8_t *a = (uint8_t *)wots_addr;
            a[OFF_KP_ADDR + 0] = (uint8_t)(idx_leaf >> 24);
            a[OFF_KP_ADDR + 1] = (uint8_t)(idx_leaf >> 16);
            a[OFF_KP_ADDR + 2] = (uint8_t)(idx_leaf >>  8);
            a[OFF_KP_ADDR + 3] = (uint8_t)(idx_leaf      );
        }

        /* leaf_addr 和 pk_addr 都从 wots_addr 继承 (layer, tree, kp) */
        memcpy(leaf_addr, wots_addr, OFF_TREE + 8);
        memcpy((uint8_t *)leaf_addr + OFF_KP_ADDR,
               (uint8_t *)wots_addr + OFF_KP_ADDR, 4);
        memcpy(pk_addr, wots_addr, OFF_TREE + 8);
        memcpy((uint8_t *)pk_addr + OFF_KP_ADDR,
               (uint8_t *)wots_addr + OFF_KP_ADDR, 4);

        /* pk_addr.type = WOTSPK */
        ((uint8_t *)pk_addr)[OFF_TYPE] = TY_WOTSPK;

        /* ╔═══════════════════════════════════════════════════════════════╗
         * ║ [inlined: chain_lengths(steps, root)]                         ║
         * ║   把 16 字节 root 切成 35 个 d_i ∈ [0, 15]                     ║
         * ║   = base_w(32 nibbles from root) + checksum(3 nibbles)         ║
         * ╚═══════════════════════════════════════════════════════════════╝ */
        unsigned int steps[MY_WOTS_LEN];

        /* base_w(steps, 32, root): 16 字节 root 拆成 32 个 nibble, MSB 先 */
        {
            int in_idx = 0;
            unsigned char total = 0;
            int bits = 0;
            for (int out = 0; out < MY_WOTS_LEN1; out++) {
                if (bits == 0) {
                    total = root[in_idx++];
                    bits = 8;
                }
                bits -= 4;       /* MY_WOTS_LOGW = 4 */
                steps[out] = (total >> bits) & 0xF;
            }
        }

        /* wots_checksum(steps + 32, steps[0..31]):
         *   csum = Σ (15 - d_i), 然后左移 4 位让 12 bit 对齐到 2 字节高位,
         *   再用 base_w 切出 3 个 nibble */
        {
            unsigned int csum = 0;
            for (int i = 0; i < MY_WOTS_LEN1; i++) {
                csum += (MY_WOTS_W - 1) - steps[i];
            }
            csum <<= 4;     /* (8 - (3·4) % 8) % 8 = 4 */

            unsigned char csum_bytes[2];
            csum_bytes[0] = (unsigned char)(csum >> 8);
            csum_bytes[1] = (unsigned char)csum;

            int in_idx = 0;
            unsigned char total = 0;
            int bits = 0;
            for (int out = 0; out < MY_WOTS_LEN2; out++) {
                if (bits == 0) {
                    total = csum_bytes[in_idx++];
                    bits = 8;
                }
                bits -= 4;
                steps[MY_WOTS_LEN1 + out] = (total >> bits) & 0xF;
            }
        }

        /* sig 段开头是 WOTS+_sig (560 B), 后面是 auth_path (48 B) */
        uint8_t *wots_sig_segment  = sig;
        uint8_t *auth_path_segment = sig + MY_WOTS_BYTES;

        /* ╔═══════════════════════════════════════════════════════════════╗
         * ║ [inlined: treehashx1]  遍历子树 8 个叶子                       ║
         * ║   叶子生成 = inlined wots_gen_leafx1                            ║
         * ║              = inlined 35×(prf_addr + 15×thash) + inlined thash ║
         * ║   Merkle 爬升: 跟 fors_monolithic 同样的栈式合并                ║
         * ╚═══════════════════════════════════════════════════════════════╝ */
        uint8_t stack[MY_TREE_HEIGHT * MY_N];                  /* 48 字节 */
        const uint32_t max_idx = (1u << MY_TREE_HEIGHT) - 1;   /* = 7 */
        int done = 0;

        for (uint32_t leaf_idx_local = 0; ; leaf_idx_local++) {
            /* current[0..N): "左节点"占位, current[N..2N): "右节点" */
            uint8_t current[2 * MY_N];

            /* ╔═══════════════════════════════════════════════════╗
             * ║ [inlined: wots_gen_leafx1]                         ║
             * ║   生成 leaf_idx_local 那个 WOTS+ 公钥 = Merkle 叶子 ║
             * ║   若该叶子 == idx_leaf, 顺手写出 WOTS+_sig         ║
             * ╚═══════════════════════════════════════════════════╝ */
            uint8_t pk_buffer[MY_WOTS_BYTES];      /* 560 字节, 35 个 chain_end */

            /* wots_k_mask = 0 : 这是要签名的那个 keypair, 走链时记 sig
             * wots_k_mask = ~0: 只是路过, 不记 sig (wots_k 永远不会 == k) */
            uint32_t wots_k_mask = (leaf_idx_local == idx_leaf) ? 0 : (uint32_t)~0u;

            /* set_keypair_addr(leaf_addr, leaf_idx_local) */
            {
                uint8_t *a = (uint8_t *)leaf_addr;
                a[OFF_KP_ADDR + 0] = (uint8_t)(leaf_idx_local >> 24);
                a[OFF_KP_ADDR + 1] = (uint8_t)(leaf_idx_local >> 16);
                a[OFF_KP_ADDR + 2] = (uint8_t)(leaf_idx_local >>  8);
                a[OFF_KP_ADDR + 3] = (uint8_t)(leaf_idx_local      );
            }
            /* set_keypair_addr(pk_addr, leaf_idx_local) */
            {
                uint8_t *a = (uint8_t *)pk_addr;
                a[OFF_KP_ADDR + 0] = (uint8_t)(leaf_idx_local >> 24);
                a[OFF_KP_ADDR + 1] = (uint8_t)(leaf_idx_local >> 16);
                a[OFF_KP_ADDR + 2] = (uint8_t)(leaf_idx_local >>  8);
                a[OFF_KP_ADDR + 3] = (uint8_t)(leaf_idx_local      );
            }

            /* 35 条链, 每条 prf_addr 算 sk, 然后走 15 步 thash */
            for (uint32_t chain = 0; chain < MY_WOTS_LEN; chain++) {
                uint32_t wots_k = steps[chain] | wots_k_mask;
                uint8_t *buf_ptr = &pk_buffer[chain * MY_N];

                /* set_chain_addr(leaf_addr, chain) */
                ((uint8_t *)leaf_addr)[OFF_CHAIN_ADDR] = (uint8_t)chain;
                /* set_hash_addr(leaf_addr, 0) */
                ((uint8_t *)leaf_addr)[OFF_HASH_ADDR] = 0;
                /* set_type(leaf_addr, WOTSPRF) */
                ((uint8_t *)leaf_addr)[OFF_TYPE] = TY_WOTSPRF;

                /* [inlined: prf_addr]
                 * sk_i = SHAKE256(PUB_SEED || ADRS || SK_SEED, 16) */
                {
                    uint8_t buf[2*MY_N + 32];   /* 64 字节 */
                    memcpy(buf,             pub_seed,  MY_N);
                    memcpy(buf + MY_N,      leaf_addr, 32);
                    memcpy(buf + MY_N + 32, sk_seed,   MY_N);
                    shake256(buf_ptr, MY_N, buf, sizeof(buf));
                }

                /* set_type(leaf_addr, WOTS) — 准备走链 */
                ((uint8_t *)leaf_addr)[OFF_TYPE] = TY_WOTS;

                /* 沿链向前 15 步; 第 d_i 步 (若签) 把节点写入 wots_sig */
                for (uint32_t k = 0; ; k++) {
                    if (k == wots_k) {
                        memcpy(wots_sig_segment + chain * MY_N, buf_ptr, MY_N);
                    }
                    if (k == MY_WOTS_W - 1) break;   /* = 15 */

                    /* set_hash_addr(leaf_addr, k) */
                    ((uint8_t *)leaf_addr)[OFF_HASH_ADDR] = (uint8_t)k;

                    /* [inlined: thash inblocks=1]
                     * v_{i, k+1} = SHAKE256(PUB_SEED || ADRS || v_{i,k}, 16) */
                    {
                        uint8_t buf[2*MY_N + 32];   /* 64 字节 */
                        memcpy(buf,             pub_seed,  MY_N);
                        memcpy(buf + MY_N,      leaf_addr, 32);
                        memcpy(buf + MY_N + 32, buf_ptr,   MY_N);
                        shake256(buf_ptr, MY_N, buf, sizeof(buf));
                    }
                }
            }

            /* [inlined: thash inblocks=35]
             * 把 35 个 chain_end 压成 1 片 16 字节 Merkle 叶子
             * 输入 SHAKE256 = 16 + 32 + 560 = 608 字节 */
            {
                uint8_t buf[MY_N + 32 + MY_WOTS_BYTES];   /* 608 字节 */
                memcpy(buf,             pub_seed,  MY_N);
                memcpy(buf + MY_N,      pk_addr,   32);
                memcpy(buf + MY_N + 32, pk_buffer, MY_WOTS_BYTES);
                shake256(&current[MY_N], MY_N, buf, sizeof(buf));
            }

            /* ╔═══════════════════════════════════════════════════╗
             * ║ [inlined: Merkle 爬升]                              ║
             * ║   尝试用栈顶左节点跟 current 合并, 沿高度向上       ║
             * ╚═══════════════════════════════════════════════════╝ */
            uint32_t internal_idx  = leaf_idx_local;
            uint32_t internal_leaf = idx_leaf;
            uint32_t h             = 0;

            while (1) {
                /* (b1) 到顶 → subtree root */
                if (h == MY_TREE_HEIGHT) {
                    memcpy(root, &current[MY_N], MY_N);   /* root ← subroot, 接力给下一层 */
                    done = 1;
                    break;
                }

                /* (b2) 是 idx_leaf 路径上的兄弟 → 写 auth_path */
                if ((internal_idx ^ internal_leaf) == 0x01) {
                    memcpy(&auth_path_segment[h * MY_N], &current[MY_N], MY_N);
                }

                /* (b3) 当前是左子且不是末尾 → 入栈等右伴 */
                if ((internal_idx & 1) == 0 && leaf_idx_local < max_idx) {
                    break;
                }

                /* (b4) 是右子: stack[h] (左) + current (右) → parent */
                ((uint8_t *)tree_addr)[OFF_TREE_HGT] = (uint8_t)(h + 1);
                {
                    uint32_t v = internal_idx >> 1;
                    uint8_t *a = (uint8_t *)tree_addr;
                    a[OFF_TREE_INDEX + 0] = (uint8_t)(v >> 24);
                    a[OFF_TREE_INDEX + 1] = (uint8_t)(v >> 16);
                    a[OFF_TREE_INDEX + 2] = (uint8_t)(v >>  8);
                    a[OFF_TREE_INDEX + 3] = (uint8_t)(v      );
                }

                /* [inlined: thash inblocks=2]
                 * parent = SHAKE256(PUB_SEED || ADRS_HASHTREE || L||R, 16)
                 * 输入 = 16 + 32 + 32 = 80 字节 */
                {
                    uint8_t *left = &stack[h * MY_N];
                    memcpy(&current[0], left, MY_N);

                    uint8_t buf[MY_N + 32 + 2*MY_N];   /* 80 字节 */
                    memcpy(buf,             pub_seed,  MY_N);
                    memcpy(buf + MY_N,      tree_addr, 32);
                    memcpy(buf + MY_N + 32, &current[0], 2*MY_N);
                    shake256(&current[MY_N], MY_N, buf, sizeof(buf));
                }

                /* 等价于 for 头部的 h++, internal_idx>>=1, internal_leaf>>=1 */
                h++;
                internal_idx  >>= 1;
                internal_leaf >>= 1;
            }

            if (done) break;

            /* 当前是左节点没等到右伴 → 入栈 */
            memcpy(&stack[h * MY_N], &current[MY_N], MY_N);
        }

        /* sig 指针跳过本层 (WOTS+_sig 560 B + auth_path 48 B = 608 B) */
        sig += MY_HT_LAYER_BYTES;

        /* 更新坐标: 下层 idx_leaf = 当前 tree 的低 3 bit, tree 右移 3 */
        idx_leaf = (uint32_t)(tree & ((1u << MY_TREE_HEIGHT) - 1));
        tree    >>= MY_TREE_HEIGHT;
    }
}

/* =====================================================================
 * reference_hypertree_sign —— 把 sign.c 那 22 层 for 循环抽出来当参考
 *
 * 直接用原版 merkle_sign 等等函数, 跟 mono_hypertree_sign 的功能完全
 * 等价但代码组织不同, 用于 byte-for-byte 对比。
 * ===================================================================== */
static void reference_hypertree_sign(uint8_t *sig,
                                     uint8_t *root,
                                     const uint8_t pub_seed[MY_N],
                                     const uint8_t sk_seed[MY_N],
                                     uint64_t tree,
                                     uint32_t idx_leaf)
{
    spx_ctx ctx;
    memcpy(ctx.pub_seed, pub_seed, MY_N);
    memcpy(ctx.sk_seed,  sk_seed,  MY_N);

    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};
    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);

    for (uint32_t i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr (tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr (wots_addr, idx_leaf);

        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N;

        idx_leaf  = (uint32_t)(tree & ((1u << SPX_TREE_HEIGHT) - 1));
        tree    >>= SPX_TREE_HEIGHT;
    }
}

/* =====================================================================
 * 测试 main: mono vs reference 字节对比
 * ===================================================================== */

static void hexdump(const char *label, const uint8_t *buf, size_t n, size_t max)
{
    printf("  %s [%zu B]: ", label, n);
    for (size_t i = 0; i < n && i < max; i++) printf("%02x", buf[i]);
    if (n > max) printf("...");
    printf("\n");
}

static int run_one_case(const char *case_name,
                        const uint8_t pub_seed[16],
                        const uint8_t sk_seed[16],
                        const uint8_t root_in[16],
                        uint64_t tree,
                        uint32_t idx_leaf)
{
    /* 参考版 */
    uint8_t sig_ref[MY_HT_TOTAL_BYTES];
    uint8_t root_ref[16];
    memcpy(root_ref, root_in, 16);
    reference_hypertree_sign(sig_ref, root_ref, pub_seed, sk_seed, tree, idx_leaf);

    /* 单函数 mono 版 */
    uint8_t sig_mono[MY_HT_TOTAL_BYTES];
    uint8_t root_mono[16];
    memcpy(root_mono, root_in, 16);
    mono_hypertree_sign(sig_mono, root_mono, pub_seed, sk_seed, tree, idx_leaf);

    /* 对比 */
    int sig_diff  = memcmp(sig_ref,  sig_mono,  MY_HT_TOTAL_BYTES);
    int root_diff = memcmp(root_ref, root_mono, 16);

    printf("Case: %s\n", case_name);
    hexdump("root_in",     root_in,  16, 16);
    hexdump("root_ref",    root_ref, 16, 16);
    hexdump("root_mono",   root_mono,16, 16);
    hexdump("sig_ref (head 32)",  sig_ref,                         32, 32);
    hexdump("sig_mono(head 32)",  sig_mono,                        32, 32);
    hexdump("sig_ref (tail 32)",  sig_ref  + MY_HT_TOTAL_BYTES-32, 32, 32);
    hexdump("sig_mono(tail 32)",  sig_mono + MY_HT_TOTAL_BYTES-32, 32, 32);

    if (sig_diff != 0 || root_diff != 0) {
        printf("  FAIL: sig_diff=%d, root_diff=%d\n", sig_diff, root_diff);
        for (size_t k = 0; k < MY_HT_TOTAL_BYTES; k++) {
            if (sig_ref[k] != sig_mono[k]) {
                printf("  first sig diff at byte %zu: ref=%02x mono=%02x\n",
                       k, sig_ref[k], sig_mono[k]);
                break;
            }
        }
        printf("\n");
        return 1;
    }
    printf("  PASS: %u B sig + 16 B root match byte-for-byte\n\n",
           (unsigned)MY_HT_TOTAL_BYTES);
    return 0;
}

int main(void)
{
    printf("=== mono_hypertree_sign (single function) vs original 22-layer loop ===\n\n");
    int total_fail = 0;

    /* Case 1: 文档 §4.4 demo 风格输入 */
    {
        uint8_t pub_seed[16], sk_seed[16], root_in[16];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)(0xB0 + i);
            sk_seed [i] = (uint8_t)(0xA0 + i);
            root_in [i] = (uint8_t)(0xC0 + i);  /* 模拟 pk_FORS */
        }
        total_fail += run_one_case("doc demo (tree=1, idx_leaf=0)",
                                   pub_seed, sk_seed, root_in,
                                   /*tree=*/1ull, /*idx_leaf=*/0u);
    }

    /* Case 2: 随机一组 */
    {
        uint8_t pub_seed[16], sk_seed[16], root_in[16];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)(0x10 + 3*i);
            sk_seed [i] = (uint8_t)(0xA5 ^ i);
            root_in [i] = (uint8_t)(0x55 + i);
        }
        total_fail += run_one_case("rand (tree=0x12345678, idx_leaf=3)",
                                   pub_seed, sk_seed, root_in,
                                   /*tree=*/0x12345678ull, /*idx_leaf=*/3u);
    }

    /* Case 3: 边界 — tree 全 1, idx_leaf 最大 (7) */
    {
        uint8_t pub_seed[16], sk_seed[16], root_in[16];
        memset(pub_seed, 0xFF, 16);
        memset(sk_seed,  0xEE, 16);
        memset(root_in,  0x00, 16);
        total_fail += run_one_case("edge (tree=2^63-1, idx_leaf=7, root_in=0)",
                                   pub_seed, sk_seed, root_in,
                                   /*tree=*/0x7FFFFFFFFFFFFFFFull,
                                   /*idx_leaf=*/7u);
    }

    /* Case 4: tree=0, idx_leaf=0 (路径全走左子) */
    {
        uint8_t pub_seed[16], sk_seed[16], root_in[16];
        for (int i = 0; i < 16; i++) {
            pub_seed[i] = (uint8_t)i;
            sk_seed [i] = (uint8_t)(i + 0x80);
            root_in [i] = (uint8_t)(0xDE);
        }
        total_fail += run_one_case("all-left (tree=0, idx_leaf=0)",
                                   pub_seed, sk_seed, root_in,
                                   /*tree=*/0ull, /*idx_leaf=*/0u);
    }

    /* ================================================================
     * Case 5: 端到端测试 (跟原版 sign.c 真打实战)
     *
     * Case 1..4 只比对 mono_hypertree_sign vs reference_hypertree_sign,
     * 但后者只是把 sign.c 的 for 循环拷出来作函数, 严格说"自我验证".
     * 这个 case 走真正的 crypto_sign_signature, 然后从产生的 17088 字节
     * 签名里抠出 Hypertree 段, 跟 mono_hypertree_sign 重新算的结果对比.
     *
     * 步骤:
     *   1) crypto_sign_seed_keypair 产生确定性 (pk, sk)
     *   2) crypto_sign_signature 签一条消息 → sig_full
     *   3) 从 sig_full 拆出 R / FORS_sig / hypertree_segment
     *   4) hash_message(R, pk, msg) 重算 (mhash, tree, idx_leaf)
     *   5) fors_pk_from_sig(FORS_sig, mhash) 反推 pk_FORS
     *   6) mono_hypertree_sign(pk_FORS as root, tree, idx_leaf) 算 sig_mono
     *   7) memcmp(sig_mono, hypertree_segment) 必须 == 0
     *   8) 最终 root_out 应当等于 pk.root (= pk + SPX_N)
     * ================================================================ */
    {
        printf("Case 5: end-to-end against real crypto_sign_signature\n");

        /* (1) 确定性密钥对 */
        uint8_t seed[CRYPTO_SEEDBYTES];
        for (size_t i = 0; i < CRYPTO_SEEDBYTES; i++) seed[i] = (uint8_t)(0x40 + i);

        uint8_t pk[CRYPTO_PUBLICKEYBYTES];
        uint8_t sk[CRYPTO_SECRETKEYBYTES];
        crypto_sign_seed_keypair(pk, sk, seed);

        /* (2) 真实签一条消息 */
        const uint8_t msg[] = "end-to-end hypertree equivalence test";
        size_t mlen = sizeof(msg) - 1;

        uint8_t sig_full[CRYPTO_BYTES];
        size_t  siglen = 0;
        crypto_sign_signature(sig_full, &siglen, msg, mlen, sk);

        if (siglen != CRYPTO_BYTES) {
            printf("  FAIL: siglen mismatch (%zu vs %llu)\n",
                   siglen, crypto_sign_bytes());
            total_fail++;
            goto case5_done;
        }

        /* (3) sig_full 布局拆开:
         *     [0..16)              R
         *     [16..16+3696)        FORS_sig
         *     [16+3696..)          Hypertree sig (13376 字节) */
        const uint8_t *R                 = sig_full;
        const uint8_t *fors_sig          = sig_full + SPX_N;
        const uint8_t *hypertree_segment = sig_full + SPX_N + SPX_FORS_BYTES;

        /* (4) 用 (R, pk, msg) 重算 mhash / tree / idx_leaf */
        spx_ctx ctx_v;
        memcpy(ctx_v.pub_seed, pk, SPX_N);
        memcpy(ctx_v.sk_seed,  sk, SPX_N);   /* SHAKE 版 hash_message 不读 sk_seed, 但塞上稳一点 */

        uint8_t  mhash[SPX_FORS_MSG_BYTES];
        uint64_t tree;
        uint32_t idx_leaf;
        hash_message(mhash, &tree, &idx_leaf, R, pk, msg, mlen, &ctx_v);

        /* (5) 用 fors_pk_from_sig 反推 pk_FORS (与签名时 fors_sign 输出的 root 一致) */
        uint32_t wots_addr[8] = {0};
        set_type        (wots_addr, SPX_ADDR_TYPE_WOTS);
        set_tree_addr   (wots_addr, tree);
        set_keypair_addr(wots_addr, idx_leaf);

        uint8_t pk_FORS[SPX_N];
        fors_pk_from_sig(pk_FORS, fors_sig, mhash, &ctx_v, wots_addr);

        /* (6) mono_hypertree_sign: 用 pk_FORS 当 root_input, (tree, idx_leaf) 作路径坐标 */
        uint8_t  sig_mono[MY_HT_TOTAL_BYTES];
        uint8_t  root_mono[16];
        memcpy(root_mono, pk_FORS, 16);

        /* 从 sk 抽出 pub_seed / sk_seed 给 mono_hypertree_sign */
        const uint8_t *sk_seed_ptr  = sk;
        const uint8_t *pub_seed_ptr = sk + 2 * SPX_N;

        mono_hypertree_sign(sig_mono, root_mono,
                            pub_seed_ptr, sk_seed_ptr,
                            tree, idx_leaf);

        /* (7) 跟真实 hypertree_segment byte-for-byte 对比 */
        int sig_diff = memcmp(sig_mono, hypertree_segment, MY_HT_TOTAL_BYTES);

        /* (8) 最终 root 应当等于 pk.root */
        const uint8_t *pk_root = pk + SPX_N;
        int root_diff = memcmp(root_mono, pk_root, SPX_N);

        hexdump("R           ", R,         SPX_N, 16);
        hexdump("mhash       ", mhash,     SPX_FORS_MSG_BYTES, 25);
        printf("  tree         = 0x%016llx\n", (unsigned long long)tree);
        printf("  idx_leaf     = %u\n", idx_leaf);
        hexdump("pk_FORS     ", pk_FORS,   16, 16);
        hexdump("root_mono   ", root_mono, 16, 16);
        hexdump("pk.root     ", pk_root,   16, 16);
        hexdump("sig real(head 32)",  hypertree_segment,                            32, 32);
        hexdump("sig mono(head 32)",  sig_mono,                                     32, 32);
        hexdump("sig real(tail 32)",  hypertree_segment + MY_HT_TOTAL_BYTES - 32,   32, 32);
        hexdump("sig mono(tail 32)",  sig_mono          + MY_HT_TOTAL_BYTES - 32,   32, 32);

        if (sig_diff != 0 || root_diff != 0) {
            printf("  FAIL: sig_diff=%d (Hypertree 段不一致), root_diff=%d (顶层 root vs pk.root)\n",
                   sig_diff, root_diff);
            for (size_t k = 0; k < MY_HT_TOTAL_BYTES; k++) {
                if (sig_mono[k] != hypertree_segment[k]) {
                    printf("  first sig diff at byte %zu: real=%02x mono=%02x\n",
                           k, hypertree_segment[k], sig_mono[k]);
                    break;
                }
            }
            total_fail++;
        } else {
            printf("  PASS: Hypertree 13376 B + 顶层 root vs pk.root 全部 byte-for-byte 一致\n");
            printf("        => mono_hypertree_sign 跟 sign.c 端到端等价\n\n");
        }
    }
case5_done:

    /* ================================================================
     * Case 6: 100 轮端到端 fuzz
     *
     * 每轮:
     *   - 用伪随机 PRNG 生成 seed (48 B), 喂给 crypto_sign_seed_keypair
     *   - 随机消息长度 ∈ [1, 1024], 内容也随机
     *   - 跑真实的 crypto_sign_signature → sig_full
     *   - 同 Case 5 那套拆+重算+对比流程
     *
     * 因为每轮 seed 和消息都不同, 32-bit PRNG 状态空间下 100 轮足以
     * 覆盖很多种 (tree, idx_leaf) 路径 + 不同链 digit 分布。耗时
     * ~10 秒 (每轮 ~100 ms, 主要花在两次 crypto_sign_signature 等价
     * 的计算上)。
     *
     * 要更狠可以把 N_TRIALS 调大, 或者命令行传第一个参数指定轮数:
     *   ./test_hypertree_monolithic 1000
     * ================================================================ */
    {
        int n_trials = 10000;
        printf("Case 6: %d-round end-to-end fuzz\n", n_trials);

        /* PRNG: MMIX LCG (Knuth) */
        uint64_t prng = 0xDEADBEEFCAFEF00Dull;
        #define PRNG_NEXT() (prng = prng * 6364136223846793005ull \
                                  + 1442695040888963407ull,       \
                             (uint8_t)(prng >> 56))

        int pass = 0, fail = 0;
        uint8_t  seed[CRYPTO_SEEDBYTES];
        uint8_t  pk[CRYPTO_PUBLICKEYBYTES];
        uint8_t  sk[CRYPTO_SECRETKEYBYTES];
        uint8_t  msg[1024];
        uint8_t  sig_full[CRYPTO_BYTES];
        uint8_t  sig_mono[MY_HT_TOTAL_BYTES];

        for (int trial = 0; trial < n_trials; trial++) {
            /* 随机 seed */
            for (size_t i = 0; i < CRYPTO_SEEDBYTES; i++) seed[i] = PRNG_NEXT();

            /* 随机消息长度 ∈ [1, 1024] + 随机内容 */
            uint16_t rl = ((uint16_t)PRNG_NEXT() << 8) | (uint16_t)PRNG_NEXT();
            size_t   mlen = 1 + (rl % 1024);
            for (size_t i = 0; i < mlen; i++) msg[i] = PRNG_NEXT();

            /* (1) 确定性 keygen */
            crypto_sign_seed_keypair(pk, sk, seed);

            /* (2) 真实签名 */
            size_t siglen = 0;
            crypto_sign_signature(sig_full, &siglen, msg, mlen, sk);
            if (siglen != CRYPTO_BYTES) {
                printf("  trial %d FAIL: bad siglen %zu\n", trial, siglen);
                fail++;
                continue;
            }

            /* (3) 拆 sig_full */
            const uint8_t *R                 = sig_full;
            const uint8_t *fors_sig          = sig_full + SPX_N;
            const uint8_t *hypertree_segment = sig_full + SPX_N + SPX_FORS_BYTES;

            /* (4) 重算 (mhash, tree, idx_leaf) */
            spx_ctx ctx_v;
            memcpy(ctx_v.pub_seed, pk, SPX_N);
            memcpy(ctx_v.sk_seed,  sk, SPX_N);

            uint8_t  mhash[SPX_FORS_MSG_BYTES];
            uint64_t tree;
            uint32_t idx_leaf;
            hash_message(mhash, &tree, &idx_leaf, R, pk, msg, mlen, &ctx_v);

            /* (5) 反推 pk_FORS */
            uint32_t wots_addr[8] = {0};
            set_type        (wots_addr, SPX_ADDR_TYPE_WOTS);
            set_tree_addr   (wots_addr, tree);
            set_keypair_addr(wots_addr, idx_leaf);

            uint8_t pk_FORS[SPX_N];
            fors_pk_from_sig(pk_FORS, fors_sig, mhash, &ctx_v, wots_addr);

            /* (6) mono_hypertree_sign */
            uint8_t root_mono[16];
            memcpy(root_mono, pk_FORS, 16);
            mono_hypertree_sign(sig_mono, root_mono,
                                /*pub_seed=*/sk + 2 * SPX_N,
                                /*sk_seed =*/sk,
                                tree, idx_leaf);

            /* (7) 对比 Hypertree 段 + 顶层 root */
            int sig_diff  = memcmp(sig_mono,  hypertree_segment, MY_HT_TOTAL_BYTES);
            int root_diff = memcmp(root_mono, pk + SPX_N,        SPX_N);

            if (sig_diff == 0 && root_diff == 0) {
                pass++;
            } else {
                fail++;
                printf("  trial %d FAIL: mlen=%zu tree=0x%016llx idx_leaf=%u "
                       "sig_diff=%d root_diff=%d\n",
                       trial, mlen, (unsigned long long)tree, idx_leaf,
                       sig_diff, root_diff);
                if (sig_diff != 0) {
                    for (size_t k = 0; k < MY_HT_TOTAL_BYTES; k++) {
                        if (sig_mono[k] != hypertree_segment[k]) {
                            printf("    first sig diff at byte %zu: real=%02x mono=%02x\n",
                                   k, hypertree_segment[k], sig_mono[k]);
                            break;
                        }
                    }
                }
            }

            /* 每 500 轮打一行进度 (10000 轮 → 20 行) */
            if ((trial + 1) % 500 == 0) {
                printf("    [%d/%d trials, %d PASS, %d FAIL]\n",
                       trial + 1, n_trials, pass, fail);
                fflush(stdout);
            }
        }

        printf("  Fuzz result: %d/%d PASS\n\n", pass, n_trials);
        total_fail += fail;
        #undef PRNG_NEXT
    }

    if (total_fail == 0) {
        printf("=== ALL CASES PASS byte-for-byte (monolithic Hypertree) ===\n");
        return 0;
    }
    printf("=== %d case(s) FAILED ===\n", total_fail);
    return 1;
}
