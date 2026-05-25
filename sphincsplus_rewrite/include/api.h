/* =====================================================================
 * api.h —— SPHINCS+ 对外的"顶层 API"（NIST PQC 兼容接口）
 *
 * 这个文件是**外部使用者唯一需要 #include 的头**。它定义了:
 *   1) 4 个长度常量 (CRYPTO_SECRETKEYBYTES / PUBLICKEYBYTES / BYTES / SEEDBYTES)
 *   2) 4 个查长度的函数 (crypto_sign_secretkeybytes 等)
 *   3) 6 个核心操作函数:
 *        crypto_sign_keypair / _seed_keypair       (PDF §3 KeyGen)
 *        crypto_sign_signature / _verify           (PDF §4 / §5,
 *                                                   detached 签名)
 *        crypto_sign / _open                       (NIST PQC API,
 *                                                   attached 签名)
 *
 * 公私钥布局 (来自 sign.c):
 *   sk = SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root      (4·N = 64 字节)
 *   pk =                    PUB_SEED ‖ root      (2·N = 32 字节)
 *
 * 签名布局 (PDF §0 大图 ⑤):
 *   sig = R ‖ FORS_sig ‖ (WOTS_sig_0 ‖ auth_0) ‖ … ‖ (WOTS_sig_{D-1} ‖ auth_{D-1})
 *         16 B   3696 B    608 B × 22
 *   共 SPX_BYTES = 17088 字节
 *
 * 函数实现都在 src/sign.c。
 * ===================================================================== */

#ifndef SPX_API_H
#define SPX_API_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#define CRYPTO_ALGNAME "SPHINCS+"

/* --- 长度常量 (本质上就是 params.h 里那 3 个 SPX_* 的 NIST 别名) ----- */
#define CRYPTO_SECRETKEYBYTES SPX_SK_BYTES   /* 64 (= 4·N) */
#define CRYPTO_PUBLICKEYBYTES SPX_PK_BYTES   /* 32 (= 2·N) */
#define CRYPTO_BYTES          SPX_BYTES      /* 17088 字节签名 */
#define CRYPTO_SEEDBYTES      3*SPX_N        /* 48 字节, 即 SK_SEED ‖ SK_PRF ‖ PUB_SEED */

/* ---- 4 个长度查询函数 (KAT 测试 / 上层应用用) -------------------------
 * 它们就是 CRYPTO_*BYTES 的 runtime 包装, 让动态加载场景下能查长度。 */

/* 私钥长度 (字节) */
unsigned long long crypto_sign_secretkeybytes(void);

/* 公钥长度 (字节) */
unsigned long long crypto_sign_publickeybytes(void);

/* 签名长度 (字节, 固定 SPX_BYTES 不随消息长度变化) */
unsigned long long crypto_sign_bytes(void);

/* 生成密钥对所需 seed 长度 (字节) */
unsigned long long crypto_sign_seedbytes(void);

/* ---- 核心: KeyGen / Sign / Verify -------------------------------------
 * 整套 SPHINCS+ "外面看见的"就只有这 6 个函数。
 */

/*
 * crypto_sign_seed_keypair —— 用外部 seed 派生 (pk, sk)   PDF §3
 *
 * 输入:  seed   48 字节, 排列为 SK_SEED ‖ SK_PRF ‖ PUB_SEED
 * 输出:  pk     32 字节 = PUB_SEED ‖ root
 *        sk     64 字节 = SK_SEED ‖ SK_PRF ‖ PUB_SEED ‖ root
 * 返回:  0 = 成功
 *
 * KeyGen 唯一耗时步骤: 算顶层 (layer = D-1) Merkle 子树的 root —— 8 个
 *                      WOTS+ 公钥 + 7 次 Merkle thash ≈ 4500 次 SHAKE256.
 */
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed);

/*
 * crypto_sign_keypair —— 完全随机生成 (pk, sk)
 *
 * 内部从 randombytes() 拿 48 字节, 再调 crypto_sign_seed_keypair.
 */
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);

/*
 * crypto_sign_signature —— 给消息算 detached 签名         PDF §4
 *
 * 输入:  m, mlen   任意长度消息
 *        sk        64 字节私钥
 * 输出:  sig       SPX_BYTES = 17088 字节 detached 签名
 *        *siglen   = SPX_BYTES
 *
 * 内部 5 步 (PDF §0 大图 + §4.1..§4.5):
 *   ① R           = SHAKE256(SK_PRF ‖ optrand ‖ M)
 *   ② mhash/tree/idx_leaf = SHAKE256(R ‖ PK ‖ M)
 *   ③ FORS_sig + pk_FORS  = fors_sign(mhash)
 *   ④ 22 层 Hypertree 循环, 每层 1 个 WOTS+ + 1 个 auth_path
 *   ⑤ 输出
 *
 * 每签一次约 10^5 次 SHAKE256 调用, 现代机器 ~毫秒级。
 */
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk);

/*
 * crypto_sign_verify —— 验证 detached 签名               PDF §5
 *
 * 输入:  sig, siglen    必须等于 SPX_BYTES, 否则立即拒
 *        m, mlen        要验证的消息
 *        pk             32 字节公钥
 * 返回:  0  = 验证通过
 *       -1  = 失败 (签名/消息/公钥三者任一不匹配, 或长度不对)
 *
 * 1 个 bit 的篡改 (无论改 M 还是改 sig) 都会让顶层 root 算错, memcmp 失败.
 * 这是 demo 里 "verify(tampered) rejected" 的核心.
 */
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk);

/*
 * crypto_sign —— NIST API: 把签名+消息打包成 sm = sig ‖ m
 *
 * 输出: sm     长度 = SPX_BYTES + mlen
 *       smlen  = SPX_BYTES + mlen
 */
int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk);

/*
 * crypto_sign_open —— NIST API: 反向拆包并验证
 *
 * 输入:  sm, smlen   待验证的 "sig ‖ m" 包
 *        pk          公钥
 * 输出:  m           验证成功时写入消息
 *        mlen        = smlen - SPX_BYTES
 * 返回:  0 / -1
 */
int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk);

#endif
