/* =====================================================================
 * utils.c —— 字节序工具 + Merkle 树两大核心函数
 *
 * 包含 5 个函数:
 *   1) ull_to_bytes   —— uint64 → 大端字节
 *   2) u32_to_bytes   —— uint32 → 大端字节
 *   3) bytes_to_ull   —— 大端字节 → uint64
 *   4) compute_root   —— Merkle 树验证: leaf + auth_path → root  (PDF §2.1, §4.4 验证侧)
 *   5) treehash       —— Merkle 树构建: 遍历所有叶子, 输出 root + auth_path
 *                        (FORS / hypertree 验证旁路用)
 *
 * 关键约束 (PDF §2.1 / §2.3 / §2.4):
 *   - "左/右子"判断: leaf_idx & 1
 *       leaf_idx 偶数 ⇒ 当前节点是左子, sibling 在右
 *       leaf_idx 奇数 ⇒ 当前节点是右子, sibling 在左
 *   - "全局编号": tree_index 字段 = leaf_idx + idx_offset, 每往上爬一层
 *     两者都 >>= 1, 保持全局编号唯一 (FORS 用; hypertree 子树 idx_offset = 0)
 * ===================================================================== */

#include <string.h>

#include "utils.h"
#include "params.h"
#include "hash.h"
#include "thash.h"
#include "address.h"

/* ---------------------------------------------------------------------
 * ull_to_bytes —— 把 uint64 写成 outlen 字节的大端形式
 * ---------------------------------------------------------------------
 * 用途:
 *   - set_tree_addr() 把 64-bit 树编号写进 ADRS 第 8..15 字节
 *   - wots_checksum() 把 csum 装进 2 字节
 *   - hash_message() 中 SPX_DGST_BYTES 切段时间接调用 bytes_to_ull 的对称版
 */
void ull_to_bytes(unsigned char *out, unsigned int outlen,
                  unsigned long long in)
{
    int i;

    /* 大端: 从最低字节开始, 从右往左写; 高位被丢掉 */
    for (i = (signed int)outlen - 1; i >= 0; i--) {
        out[i] = in & 0xff;
        in = in >> 8;
    }
}

/* u32 → 4 字节大端, 跟 ull_to_bytes 同理但写死 4 字节, 给 set_keypair_addr
 * 和 set_tree_index 用 */
void u32_to_bytes(unsigned char *out, uint32_t in)
{
    out[0] = (unsigned char)(in >> 24);
    out[1] = (unsigned char)(in >> 16);
    out[2] = (unsigned char)(in >> 8);
    out[3] = (unsigned char)in;
}

/* ---------------------------------------------------------------------
 * bytes_to_ull —— 把 inlen 字节大端解码成 uint64
 * ---------------------------------------------------------------------
 * 用途: hash_message() 把 squeeze 出来的 tree / leaf 段解码成
 *       (tree, idx_leaf) 数值。
 */
unsigned long long bytes_to_ull(const unsigned char *in, unsigned int inlen)
{
    unsigned long long retval = 0;
    unsigned int i;

    for (i = 0; i < inlen; i++) {
        retval |= ((unsigned long long)in[i]) << (8*(inlen - 1 - i));
    }
    return retval;
}

/* ---------------------------------------------------------------------
 * compute_root —— Merkle 验证: 从 (leaf + auth_path) 重算 root (PDF §2.1)
 * ---------------------------------------------------------------------
 * 输入:
 *   leaf         16 字节, 起始叶子
 *   leaf_idx     该叶子的本地下标 (在子树内)
 *   idx_offset   全局编号偏移 (FORS: i·64; hypertree: 0)
 *   auth_path    h 个 N 字节 = h·N 字节, 一路向上的 sibling
 *   tree_height  树的高度 h (FORS: 6; hypertree 子树: 3)
 *   addr         ADRS 模板, 调用者已设 layer / tree / type 等
 * 输出:
 *   root         16 字节, 重算出来的子树 root
 *
 * 算法 (PDF §2.1 demo):
 *   ① 第 0 步: 把 leaf 和 auth_path[0] 配对, 依 leaf_idx & 1 决定左右,
 *               放进 buffer[0..2N)
 *   ② 沿高度 1..h-1 循环:
 *        - leaf_idx >>= 1, idx_offset >>= 1   ← 向上爬一层
 *        - 设 ADRS.tree_height = i+1, tree_index = leaf_idx + idx_offset
 *        - 若 leaf_idx 奇 ⇒ 当前在右, 写 sibling 到 buffer[0..N), 算的
 *          新节点写到 buffer[N..2N); 反之亦然
 *   ③ 最后一步 (i = h-1): 不再拷新 sibling, thash 出 root
 *
 * "tree_height = i+1" 这种"+1"是因为 i=0 时其实是高度 1 上的节点
 * (高度 0 是叶子层, 不需要再算).
 */
void compute_root(unsigned char *root, const unsigned char *leaf,
                  uint32_t leaf_idx, uint32_t idx_offset,
                  const unsigned char *auth_path, uint32_t tree_height,
                  const spx_ctx *ctx, uint32_t addr[8])
{
    uint32_t i;
    unsigned char buffer[2 * SPX_N];   /* 缓冲一对 (left, right) 32 字节 */

    /* --- (①) 第 0 步: 叶子 + auth_path[0] 一对 -----------------------
     * leaf_idx 偶数 ⇒ 叶子是左子, sibling 在右
     * leaf_idx 奇数 ⇒ 叶子是右子, sibling 在左 */
    if (leaf_idx & 1) {
        memcpy(buffer + SPX_N, leaf,     SPX_N);   /* 右 = leaf */
        memcpy(buffer,         auth_path, SPX_N);  /* 左 = sibling */
    }
    else {
        memcpy(buffer,         leaf,     SPX_N);   /* 左 = leaf */
        memcpy(buffer + SPX_N, auth_path, SPX_N);  /* 右 = sibling */
    }
    auth_path += SPX_N;

    /* --- (②) 中间各层 1..h-1: 算 parent, 再拼下一对 ------------------ */
    for (i = 0; i < tree_height - 1; i++) {
        leaf_idx   >>= 1;
        idx_offset >>= 1;

        /* 设置 ADRS 标识本次 thash 的目标节点 (PDF §2.3 ②d 表) */
        set_tree_height(addr, i + 1);
        set_tree_index (addr, leaf_idx + idx_offset);

        /* 把 buffer (左, 右) 哈希成 parent, 并用 sibling 拼下一对 */
        if (leaf_idx & 1) {
            /* parent 是右子 → 写到 buffer[N..2N); auth_path 来的 sibling
             * 放到 buffer[0..N) 当左 */
            thash(buffer + SPX_N, buffer, 2, ctx, addr);
            memcpy(buffer, auth_path, SPX_N);
        }
        else {
            /* parent 是左子 → 写到 buffer[0..N); sibling 放右 */
            thash(buffer, buffer, 2, ctx, addr);
            memcpy(buffer + SPX_N, auth_path, SPX_N);
        }
        auth_path += SPX_N;
    }

    /* --- (③) 最顶一步: 不再有 sibling, 直接 thash 成 root ------------- */
    leaf_idx   >>= 1;
    idx_offset >>= 1;
    set_tree_height(addr, tree_height);
    set_tree_index (addr, leaf_idx + idx_offset);
    thash(root, buffer, 2, ctx, addr);
}

/* ---------------------------------------------------------------------
 * treehash —— Merkle 树构建 (PDF §2.4 / KeyGen 路径用)
 * ---------------------------------------------------------------------
 * 注: SPHINCS+ ref 还有 src/utilsx1.c::treehashx1, 是同一算法的另一种
 * 写法 (递归式而非栈式), 实际在 KeyGen / Sign / 大多数 FORS 时都走
 * treehashx1; 这里的 treehash 在某些"只想要 root, 不在意 auth"的辅助
 * 路径里可能被用到。两者算出的 root 必须一致。
 *
 * 用栈做"流式"Merkle 构建:
 *   遍历 idx = 0..2^h-1:
 *     gen_leaf() 生成叶子, 入栈
 *     while 栈顶两个元素高度相等: thash 出 parent, 弹两入一
 *     沿途记 auth_path
 */
void treehash(unsigned char *root, unsigned char *auth_path, const spx_ctx* ctx,
              uint32_t leaf_idx, uint32_t idx_offset, uint32_t tree_height,
              void (*gen_leaf)(
                 unsigned char* /* leaf */,
                 const spx_ctx* /* ctx */,
                 uint32_t /* addr_idx */, const uint32_t[8] /* tree_addr */),
              uint32_t tree_addr[8])
{
    SPX_VLA(uint8_t, stack, (tree_height+1)*SPX_N);    /* 节点栈 */
    SPX_VLA(unsigned int, heights, tree_height+1);     /* 每个栈位的高度 */
    unsigned int offset = 0;
    uint32_t idx;
    uint32_t tree_idx;

    for (idx = 0; idx < (uint32_t)(1 << tree_height); idx++) {
        /* (a) 生成第 idx 个叶子, 入栈 */
        gen_leaf(stack + offset*SPX_N, ctx, idx + idx_offset, tree_addr);
        offset++;
        heights[offset - 1] = 0;

        /* (b) 如果这片叶子是我们要的 auth_path 上的某个节点
         *      ((leaf_idx ^ 1) == idx 表示当前 idx 是 leaf_idx 的兄弟) */
        if ((leaf_idx ^ 0x1) == idx) {
            memcpy(auth_path, stack + (offset - 1)*SPX_N, SPX_N);
        }

        /* (c) 只要栈顶两个节点高度相同, 就合并 */
        while (offset >= 2 && heights[offset - 1] == heights[offset - 2]) {
            tree_idx = (idx >> (heights[offset - 1] + 1));

            set_tree_height(tree_addr, heights[offset - 1] + 1);
            set_tree_index (tree_addr,
                            tree_idx + (idx_offset >> (heights[offset-1] + 1)));

            /* 把栈顶两个 N 字节 thash 成一个 parent (覆盖到栈倒数第 2 个位置) */
            thash(stack + (offset - 2)*SPX_N,
                  stack + (offset - 2)*SPX_N, 2, ctx, tree_addr);
            offset--;
            heights[offset - 1]++;

            /* (d) 新合出来的 parent 如果在 auth_path 上, 记下来 */
            if (((leaf_idx >> heights[offset - 1]) ^ 0x1) == tree_idx) {
                memcpy(auth_path + heights[offset - 1]*SPX_N,
                       stack + (offset - 1)*SPX_N, SPX_N);
            }
        }
    }

    /* 遍历完所有叶子, 栈顶就是 root */
    memcpy(root, stack, SPX_N);
}
