/* =====================================================================
 * utils.h —— 字节序工具 + Merkle 树两个核心函数声明
 *
 * 实现在 src/utils.c。包含两组完全不同性质的工具:
 *
 *   组 A: 大端字节序换 (ull_to_bytes / u32_to_bytes / bytes_to_ull)
 *         供 set_tree_addr / set_keypair_addr / hash_message 等用。
 *
 *   组 B: Merkle 算法 (compute_root / treehash)
 *         compute_root  —— 验证用: leaf + auth_path → root  (PDF §2.1)
 *         treehash      —— 构建用: 遍历所有叶子 → root + auth_path
 *                          (FORS / hypertree 旁路, 主路径用 utilsx1.c::treehashx1)
 * ===================================================================== */
#ifndef SPX_UTILS_H
#define SPX_UTILS_H

#include <stdint.h>
#include "params.h"
#include "context.h"

/* SPX_VLA: 栈上变长数组的便利宏
 *   - MSVC 不支持 C99 VLA, 用 _alloca() 替代
 *   - GCC/Clang 直接用 C99 VLA
 * 用法: SPX_VLA(uint8_t, buf, 长度);
 *      → uint8_t buf[长度];
 */
#ifdef _MSC_VER
/* MSVC 上的 _alloca 在 malloc.h 里 */
# include <malloc.h>
/* 注: _malloca() 是 _alloca 的"推荐替代", 但要配套 _freea() 释放,
 * 比较麻烦。这里坚持用 _alloca */
# define SPX_VLA(__t,__x,__s) __t *__x = (__t*)_alloca((__s)*sizeof(__t))
#else
# define SPX_VLA(__t,__x,__s) __t __x[__s]
#endif

/* ===== A. 字节序工具 =================================================== */

/* 把 in (任意整数) 写成 outlen 字节, 大端。
 * 用于 set_tree_addr (8 字节)、wots_checksum (2 字节) 等 */
#define ull_to_bytes SPX_NAMESPACE(ull_to_bytes)
void ull_to_bytes(unsigned char *out, unsigned int outlen,
                  unsigned long long in);

/* 把 uint32 写成 4 字节, 大端 (set_keypair_addr / set_tree_index 用) */
#define u32_to_bytes SPX_NAMESPACE(u32_to_bytes)
void u32_to_bytes(unsigned char *out, uint32_t in);

/* 把 inlen 字节(大端) 读成整数; hash_message 切 tree/idx_leaf 用 */
#define bytes_to_ull SPX_NAMESPACE(bytes_to_ull)
unsigned long long bytes_to_ull(const unsigned char *in, unsigned int inlen);

/* ===== B. Merkle 算法 =================================================== */

/*
 * compute_root —— 沿 auth_path 从 leaf 重算 root (PDF §2.1 / §4.4 验证侧)
 *
 * 输入:
 *   leaf         16 字节叶子
 *   leaf_idx     该叶子的本地下标 (在子树内, ∈ [0, 2^tree_height))
 *   idx_offset   全局偏移 (FORS: i·64; hypertree: 0)
 *   auth_path    tree_height 个 N 字节 sibling
 *   tree_height  树高 (FORS=6; hypertree 子树=3)
 *   addr         ADRS 模板, 调用者已设 layer / tree / type 等;
 *                tree_height 和 tree_index 字段会被本函数循环改写
 * 输出:
 *   root         16 字节
 *
 * 验证 SPHINCS+ 签名时, 每层 hypertree 调一次, 每棵 FORS 树也调一次。
 */
#define compute_root SPX_NAMESPACE(compute_root)
void compute_root(unsigned char *root, const unsigned char *leaf,
                  uint32_t leaf_idx, uint32_t idx_offset,
                  const unsigned char *auth_path, uint32_t tree_height,
                  const spx_ctx *ctx, uint32_t addr[8]);

/*
 * treehash —— 通用 Merkle 构建 (栈式, 一种参考实现)
 *
 * 主签名/keygen 路径用的是 utilsx1.c::treehashx1; 本函数留作"备用接口",
 * 实际项目里 src/sign.c / src/fors.c 不直接调它。
 *
 * 工作方式: 遍历 idx = 0..2^tree_height-1, 每次 gen_leaf() 算一片叶子,
 * 入栈; 一旦栈顶两个节点高度相等就 thash 合并。
 *
 * 参数同 treehashx1, gen_leaf 回调由调用者提供 (FORS 传 fors_gen_leafx1,
 * hypertree 传 wots_gen_leafx1)。
 */
#define treehash SPX_NAMESPACE(treehash)
void treehash(unsigned char *root, unsigned char *auth_path,
              const spx_ctx* ctx,
              uint32_t leaf_idx, uint32_t idx_offset, uint32_t tree_height,
              void (*gen_leaf)(
                 unsigned char* /* 叶子写入位置 */,
                 const spx_ctx* /* ctx */,
                 uint32_t /* 全局下标 = idx + idx_offset */,
                 const uint32_t[8] /* tree_addr */),
              uint32_t tree_addr[8]);


#endif
