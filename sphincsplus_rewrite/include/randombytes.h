/* =====================================================================
 * randombytes.h —— 系统随机数获取接口
 *
 * 实现在 src/randombytes.c, 内部直接读 /dev/urandom (Linux/macOS)。
 * 在两个地方被调用:
 *   1) sign.c::crypto_sign_keypair       拿 48 B seed 派生 (pk, sk)
 *   2) sign.c::crypto_sign_signature     拿 16 B optrand 算 R (PDF §4.1)
 *
 * 安全注: SPHINCS+ 设计上"RNG-failure-resilient"——optrand 若全 0 也仍
 * 然能产生合法签名 (退化为确定性 PRF 模式), 不会泄密。但 KeyGen 阶段的
 * 48 B seed 必须是真随机, 否则全部密钥都被预测。
 * ===================================================================== */
#ifndef SPX_RANDOMBYTES_H
#define SPX_RANDOMBYTES_H

/* 把 xlen 字节随机数写入 x。失败时 (理论上不会发生) 内部循环重试。 */
extern void randombytes(unsigned char * x,unsigned long long xlen);

#endif
