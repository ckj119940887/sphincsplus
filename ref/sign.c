#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "api.h"
#include "params.h"
#include "wots.h"
#include "fors.h"
#include "hash.h"
#include "thash.h"
#include "address.h"
#include "randombytes.h"
#include "utils.h"
#include "merkle.h"

/*
 * Returns the length of a secret key, in bytes
 */
unsigned long long crypto_sign_secretkeybytes(void)
{
    return CRYPTO_SECRETKEYBYTES;
}

/*
 * Returns the length of a public key, in bytes
 */
unsigned long long crypto_sign_publickeybytes(void)
{
    return CRYPTO_PUBLICKEYBYTES;
}

/*
 * Returns the length of a signature, in bytes
 */
unsigned long long crypto_sign_bytes(void)
{
    return CRYPTO_BYTES;
}

/*
 * Returns the length of the seed required to generate a key pair, in bytes
 */
unsigned long long crypto_sign_seedbytes(void)
{
    return CRYPTO_SEEDBYTES;
}

/*
SPX_N 之所以“会变化”，本质原因只有一个：SPX_N 就是 SPHINCS+ 的核心安全参数 n（以字节计），
它决定了很多基础量的长度（哈希输出、树节点、种子、root、认证路径每个节点的大小等）。
不同安全等级（128/192/256-bit）就需要不同的 n，所以 SPX_N 必然随参数集变化。

把 SPX_N 记成：所有“哈希输出/节点值/root/seed”的统一字节长度。
PUB_SEED / SK_SEED / SK_PRF / root / R 都是 SPX_N 字节
Merkle 树里每个节点值是 SPX_N 字节
每层认证路径 auth_path 的长度是 SPX_TREE_HEIGHT * SPX_N
因此：SPX_N 越大 → 安全性更高，但密钥/签名更大、计算更慢。

128-bit 级别：SPX_N = 16（因为 16 字节 = 128 bit）
192-bit 级别：SPX_N = 24（24 字节 = 192 bit）
256-bit 级别：SPX_N = 32（32 字节 = 256 bit）

在 ref/params/ 目录下，所有参数集的 SPX_N 规律是完全一致的：
A) 128-bit 系列（所有 *-128s / *-128f）
B) 192-bit 系列（所有 *-192s / *-192f）
C) 256-bit 系列（所有 *-256s / *-256f）
*/

/*
 * Generates an SPX key pair given a seed of length
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 * 生成密钥对
 */
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed)
{
    // 密钥和公钥的上下文
    spx_ctx ctx;

    /* Initialize SK_SEED, SK_PRF and PUB_SEED from seed. */
    memcpy(sk, seed, CRYPTO_SEEDBYTES);

    memcpy(pk, sk + 2 * SPX_N, SPX_N);

    memcpy(ctx.pub_seed, pk, SPX_N);
    memcpy(ctx.sk_seed, sk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    // 根据 PUB_SEED 做哈希实例初始化（SHA2/HAoRAKA会预吸收种子，SHAKE为空操作）。
    // initialize_hash_function有三份实现，编译时根据你选的参数集（SHAKE / SHA2 / Haraka）只会启用其中一个：
    // ref/hash_shake.c：SHAKE 参数集（sphincs-shake-*）
    // ref/hash_sha2.c：SHA2 参数集（sphincs-sha2-*）
    // ref/hash_haraka.c：Haraka 参数集（sphincs-haraka-*）
    initialize_hash_function(&ctx);

    /* Compute root node of the top-most subtree. */
    // 生成最顶层子树的根 root（这就是公钥里的 root),也就是最终会放进公钥的那个 root。
    // merkle_gen_root(root, ctx) 的实现非常“技巧化”，核心思想是：
    // 它不自己写一套“只算 root”的树构建函数，而是复用已有的 merkle_sign()（本来用于生成某个叶子的签名：WOTS_sig + auth_path + root）。
    // 只不过它传入一个“不可能的叶子编号”，让 merkle_sign() 不要生成签名和认证路径，但仍然把整棵树算出来，从而得到 root。
    merkle_gen_root(sk + 3 * SPX_N, &ctx);

    memcpy(pk + SPX_N, sk + 3 * SPX_N, SPX_N);

    return 0;
}

/*
 * Generates an SPX key pair.
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk)
{
    unsigned char seed[CRYPTO_SEEDBYTES];
    randombytes(seed, CRYPTO_SEEDBYTES);
    crypto_sign_seed_keypair(pk, sk, seed);

    return 0;
}

/**
 * Returns an array containing a detached signature.
 */
// 最后列出的签名布局：R || FORS_sig || (WOTS_sig0+path0) || (WOTS_sig1+path1)
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk)
{
    spx_ctx ctx;

    const unsigned char *sk_prf = sk + SPX_N;
    const unsigned char *pk = sk + 2 * SPX_N;

    unsigned char optrand[SPX_N];
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char root[SPX_N];
    uint32_t i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};

    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, pk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(&ctx);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);

    /* Optionally, signing can be made non-deterministic using optrand.
       This can help counter side-channel attacks that would benefit from
       getting a large number of traces when the signer uses the same nodes. */
    // 生成optrand
    randombytes(optrand, SPX_N);
    /* Compute the digest randomization value. */
    // 玩具里 R = H(SK_PRF + optrand + m)
    // gen_message_random() 用 SK_PRF + optrand + M 生成 R，并且直接写进签名开头（sig 指针当前还在开头）
    gen_message_random(sig, sk_prf, optrand, m, mlen, &ctx);

    /* Derive the message digest and leaf index from R, PK and M. */
    // 用 R||pk||m 算 mhash/tree/idx_leaf
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    // 签名指针跳过 R，下一块开始写 FORS_sig
    sig += SPX_N;

    // 在做 FORS 前先把“地址”设到正确位置（等价于玩具里把 (tree, idx_leaf) 喂进你那套公式）
    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    /* Sign the message hash using FORS. */
    // fors_sign() 把 FORS 签名写入 sig 当前指向的位置
    // 同时把 FORS 公钥（root_fors）输出到 root 变量
    // sig += SPX_FORS_BYTES 对应“指针跳过 FORS 签名，下一块开始写第0层的 WOTS+auth"
    fors_sign(sig, root, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;

    // Hypertree 第0层：WOTS 签 root_fors + auth_path → 得到本层 root
    for (i = 0; i < SPX_D; i++)
    {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        // 用 WOTS 对当前 root（此时是 root_fors）做签名得到 WOTS_sig0
        // 给出该叶子的 auth_path0
        // 算出本层子树根 root_layer0
        // 真实里这些都被 merkle_sign() 一次性完成
        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N;

        /* Update the indices for the next layer. */
        // 更新 idx/tree，进入下一层，再做一次
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1));
        tree = tree >> SPX_TREE_HEIGHT;
    }

    *siglen = SPX_BYTES;

    return 0;
}

/**
 * Verifies a detached signature and message under a given public key.
 */
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    spx_ctx ctx;
    const unsigned char *pub_root = pk + SPX_N;
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char wots_pk[SPX_WOTS_BYTES];
    unsigned char root[SPX_N];
    unsigned char leaf[SPX_N];
    unsigned int i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};
    uint32_t wots_pk_addr[8] = {0};

    if (siglen != SPX_BYTES)
    {
        return -1;
    }

    memcpy(ctx.pub_seed, pk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(&ctx);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    set_type(wots_pk_addr, SPX_ADDR_TYPE_WOTSPK);

    /* Derive the message digest and leaf index from R || PK || M. */
    /* The additional SPX_N is a result of the hash domain separator. */
    // 用 R||pk||m 重算 mhash/tree/idx_leaf
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;

    /* Layer correctly defaults to 0, so no need to set_layer_addr */
    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    // 用 FORS_sig 重建 root_fors
    fors_pk_from_sig(root, sig, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;

    /* For each subtree.. */
    for (i = 0; i < SPX_D; i++)
    {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        copy_keypair_addr(wots_pk_addr, wots_addr);

        /* The WOTS public key is only correct if the signature was correct. */
        /* Initially, root is the FORS pk, but on subsequent iterations it is
           the root of the subtree below the currently processed subtree. */
        // 从 WOTS 签名恢复 WOTS 公钥
        wots_pk_from_sig(wots_pk, sig, root, &ctx, wots_addr);
        sig += SPX_WOTS_BYTES;

        /* Compute the leaf node using the WOTS public key. */
        // 把 WOTS 公钥压成叶子 leaf（玩具里 leaf = H(wots_pk) 的角色）
        thash(leaf, wots_pk, SPX_WOTS_LEN, &ctx, wots_pk_addr);

        /* Compute the root node of this subtree. */
        // 用 auth_path 算本层子树 root
        compute_root(root, leaf, idx_leaf, 0, sig, SPX_TREE_HEIGHT,
                     &ctx, tree_addr);
        sig += SPX_TREE_HEIGHT * SPX_N;

        /* Update the indices for the next layer. */
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1));
        tree = tree >> SPX_TREE_HEIGHT;
    }

    /* Check if the root node equals the root node in the public key. */
    if (memcmp(root, pub_root, SPX_N))
    {
        return -1;
    }

    return 0;
}

/**
 * Returns an array containing the signature followed by the message.
 */
int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk)
{
    size_t siglen;

    crypto_sign_signature(sm, &siglen, m, (size_t)mlen, sk);

    memmove(sm + SPX_BYTES, m, mlen);
    *smlen = siglen + mlen;

    return 0;
}

/**
 * Verifies a given signature-message pair under a given public key.
 */
int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk)
{
    /* The API caller does not necessarily know what size a signature should be
       but SPHINCS+ signatures are always exactly SPX_BYTES. */
    if (smlen < SPX_BYTES)
    {
        memset(m, 0, smlen);
        *mlen = 0;
        return -1;
    }

    *mlen = smlen - SPX_BYTES;

    if (crypto_sign_verify(sm, SPX_BYTES, sm + SPX_BYTES, (size_t)*mlen, pk))
    {
        memset(m, 0, smlen);
        *mlen = 0;
        return -1;
    }

    /* If verification was successful, move the message to the right place. */
    memmove(m, sm + SPX_BYTES, *mlen);

    return 0;
}
