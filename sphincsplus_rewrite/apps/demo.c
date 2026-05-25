/* =====================================================================
 * demo.c —— SPHINCS+ shake-128f rewrite 的最小冒烟测试 (smoke test)
 *
 * 本程序完整跑一遍 SPHINCS+ 的"四步流水线":
 *   1) crypto_sign_keypair    —— 生成 (pk, sk)                 (PDF §3)
 *   2) crypto_sign_signature  —— 给固定消息 M 算 detached 签名 (PDF §4)
 *   3) crypto_sign_verify     —— 用真实公钥验证未篡改签名      (PDF §5)
 *   4) crypto_sign_verify     —— 验证"篡改过的消息" 必须拒绝   (PDF §5)
 *
 * 第 4 步是关键: 它把 M 的第 0 字节翻转 1 个 bit, 然后期待 verify 返回
 * 失败。这条 "verify(tampered) rejected" 是判断 SHAKE 引擎正确性的金标准
 * —— 任何一个字节的 SHAKE256 输出错了, 都会让某层 Merkle root 算错,
 * 失败信号会沿 hypertree 一路传到顶部, 最终 memcmp(root', pk.root)
 * 失败 (sign.c::crypto_sign_verify 末尾那个判断)。
 *
 * 如果一切正常, 程序打印若干 "OK" 行, exit code = 0;
 * 任何一步失败都会打印 "FAIL ..." 并 exit code != 0。
 *
 * shake-128f 下签名长度 SPX_BYTES = 17088 字节; 一次完整 keygen + sign
 * + verify 在现代 CPU 上 ~几十毫秒级 (绝大多数时间花在 ~10^5 次
 * SHAKE256 调用上)。
 * ===================================================================== */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"

/*
 * print_hex —— 把字节缓冲按十六进制打印
 *
 * @param label  打印前的标签 (例如 "PK", "SK", "SIG")
 * @param buf    要打印的字节
 * @param n      buf 的实际长度
 * @param max    最多打印多少字节 (超过则末尾追加 "...")
 *
 * 工具函数; 不影响协议正确性。
 */
static void print_hex(const char *label, const uint8_t *buf, size_t n, size_t max)
{
    size_t i;
    printf("%s [%zu bytes]: ", label, n);
    for (i = 0; i < n && i < max; i++) {
        printf("%02x", buf[i]);
    }
    if (n > max) {
        printf("...");           /* 太长就截断, 只看前 max 字节 */
    }
    printf("\n");
}

int main(void)
{
    /* --- 0) 打印参数集信息 ----------------------------------------------
     * 三个数字直接来自 include/params-sphincs-shake-128f.h:
     *      CRYPTO_PUBLICKEYBYTES = SPX_PK_BYTES = 2·N = 32
     *      CRYPTO_SECRETKEYBYTES = SPX_SK_BYTES = 4·N = 64
     *      CRYPTO_BYTES          = SPX_BYTES    = 17088
     */
    printf("=== SPHINCS+ shake-128f (rewrite) demo ===\n");
    printf("  PK bytes  : %llu\n", crypto_sign_publickeybytes());
    printf("  SK bytes  : %llu\n", crypto_sign_secretkeybytes());
    printf("  Sig bytes : %llu\n", crypto_sign_bytes());

    /* --- 分配公钥 / 私钥 / 签名缓冲 -------------------------------------
     * 这里用 malloc 而不是栈数组, 因为 17088 字节的 sig 在某些嵌入式
     * 平台栈上可能放不下。 */
    uint8_t *pk  = malloc(CRYPTO_PUBLICKEYBYTES);   /* 32 字节 */
    uint8_t *sk  = malloc(CRYPTO_SECRETKEYBYTES);   /* 64 字节 */
    uint8_t *sig = malloc(CRYPTO_BYTES);            /* 17088 字节 */
    if (!pk || !sk || !sig) {
        fprintf(stderr, "FAIL: allocation\n");
        return 1;
    }

    /* --- 1) KeyGen ------------------------------------------------------
     * 内部流程 (sign.c::crypto_sign_keypair, 参见 PDF §3):
     *   - randombytes() 拿 48 字节 seed = SK_SEED ‖ SK_PRF ‖ PUB_SEED
     *   - merkle_gen_root() 算顶层子树 root (~4500 次 SHAKE256)
     *   - 写好 sk = SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root
     *   - 写好 pk =                    PUB_SEED ‖ root
     */
    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "FAIL: crypto_sign_keypair\n");
        return 1;
    }
    print_hex("PK", pk, CRYPTO_PUBLICKEYBYTES, 32);   /* 32 B 全打印 */
    print_hex("SK", sk, CRYPTO_SECRETKEYBYTES, 32);   /* 只看前 32 B */

    /* --- 2) Sign --------------------------------------------------------
     * 固定的测试消息; mlen 用 sizeof(msg)-1 是为了不算末尾的 '\0'。
     * 内部 5 步流程 (sign.c::crypto_sign_signature, 参见 PDF §0 大图):
     *   ① R = SHAKE256(SK_PRF ‖ optrand ‖ M)                  (PDF §4.1)
     *   ② mhash/tree/idx_leaf = SHAKE256(R ‖ PK ‖ M) 切 34 B  (PDF §4.2)
     *   ③ FORS_sign(mhash) 输出 FORS_sig + pk_FORS           (PDF §4.3, §2.3)
     *   ④ Hypertree 22 层 WOTS+ + Merkle 循环                (PDF §4.4, §2.4)
     *   ⑤ 拼装签名
     */
    const uint8_t msg[] = "hello sphincs+ shake-128f from the rewrite";
    size_t mlen = sizeof(msg) - 1;            /* 不算字符串末尾的 NUL */
    size_t siglen = 0;
    if (crypto_sign_signature(sig, &siglen, msg, mlen, sk) != 0) {
        fprintf(stderr, "FAIL: crypto_sign_signature\n");
        return 1;
    }
    /* 健壮性检查: siglen 必须恰好等于固定的 SPX_BYTES */
    if (siglen != (size_t)crypto_sign_bytes()) {
        fprintf(stderr, "FAIL: siglen mismatch (%zu vs %llu)\n",
                siglen, crypto_sign_bytes());
        return 1;
    }
    print_hex("SIG", sig, siglen, 32);        /* 17088 B 只看前 32 B */

    /* --- 3) Verify (正面用例) -------------------------------------------
     * 真实的 (sig, msg, pk) 三元组, 必须 verify 通过 (返回 0)。
     * 任何一字节算错都会让这一步失败 ── 它是 SHAKE 引擎正确性的最强检查。
     */
    if (crypto_sign_verify(sig, siglen, msg, mlen, pk) != 0) {
        fprintf(stderr, "FAIL: verify on good message rejected\n");
        return 1;
    }
    printf("OK : verify(good) accepted\n");

    /* --- 4) Verify (篡改用例) -------------------------------------------
     * 把消息的第 0 字节最低位翻转 → "hello..." 变成 "iello..."
     * 然后用同一个 sig + pk 去验证: 必须返回非 0 (= 拒绝)。
     *
     * 原理 (PDF §5 demo "verify(tampered) rejected"):
     *   - hash_message(R, PK, M') 算出来的 (mhash', tree', idx_leaf') 与
     *     签名时用的 (mhash, tree, idx_leaf) **完全不同**
     *   - FORS_pk_from_sig 在错误位置披露 sk' → pk_FORS' 错
     *   - hypertree 22 层 root 也错
     *   - 最终 memcmp(top_root', pk.root) 失败 → 返回 -1
     */
    uint8_t bad[sizeof(msg) - 1];
    memcpy(bad, msg, mlen);
    bad[0] ^= 0x01;                            /* 翻转 1 个 bit */
    if (crypto_sign_verify(sig, siglen, bad, mlen, pk) == 0) {
        /* 这条路径绝对不应该走到 —— 走到说明 SHAKE 引擎或协议有 bug */
        fprintf(stderr, "FAIL: verify on tampered message accepted!\n");
        return 1;
    }
    printf("OK : verify(tampered) rejected\n");

    /* --- 收尾 ----------------------------------------------------------- */
    free(pk); free(sk); free(sig);
    printf("=== all checks passed ===\n");
    return 0;
}
