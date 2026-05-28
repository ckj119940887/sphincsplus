---
title: SPHINCS+ 哈希输入差异详解
subtitle: FORS 叶子 · Hypertree WOTS+ · subroot 三处计算的输入到底差在哪
author: sphincsplus_rewrite / shake-128f, thash=simple
---

## 本文目的

SPHINCS+ 几乎所有计算最终都归结到**同两个原语**——`prf_addr`（派生
私钥）和 `thash`（压缩/哈希）。它们的"配方"始终是

```
prf_addr : SHAKE256( PUB_SEED ‖ ADRS ‖ SK_SEED, 16 )
thash    : SHAKE256( PUB_SEED ‖ ADRS ‖ 数据块,    16 )
```

既然配方固定，**唯一决定"算出来的东西不同"的，就是输入里有哪几个
字节不一样**。本文聚焦三处计算，逐字节说清"哪些字段固定、哪些字段
在变"：

1. **FORS** 里每个叶子 `l_{i,j}` 的输入差异；
2. **Hypertree** 里计算 **WOTS+**（私钥/链/公钥叶子）的输入差异；
3. **Hypertree** 里计算 **subroot**（Merkle 内部节点）的输入差异。

> 本文与主文档 `sphincs_plus_workflow.md` §2.2 / §2.3 / §2.4 配套，所有
> 字节都用同一组输入算出并经 Python(`hashlib.shake_256`) + C 参考实现
> 双向交叉验证。

---

## 0. 公共基础：两个原语 + 一张 ADRS 表

### 固定不变的两段：`PUB_SEED` 与 `SK_SEED`

```
PUB_SEED = B0 B1 B2 B3 B4 B5 B6 B7 B8 B9 BA BB BC BD BE BF   ← 公开，所有计算都一样
SK_SEED  = A0 A1 A2 A3 A4 A5 A6 A7 A8 A9 AA AB AC AD AE AF   ← 私有，只在 prf_addr 出现
```

- `PUB_SEED` 出现在**每一次** `prf_addr` 和 `thash` 里，恒定。
- `SK_SEED` **只**出现在 `prf_addr` 里（派生私钥），恒定。`thash` 不碰它。

所以在一次签名内部，能让两次哈希结果不同的，**要么是 32 字节的
`ADRS` 不同，要么是 `thash` 的"数据块"不同**。

### 唯一会变的"结构化标签"：32 字节 ADRS

ADRS 是一个 32 字节的地址，按字段切分（偏移来自
`include/shake_offsets.h`）：

```
offset:  0  1  2 [3]  4  5  6  7  [8  9 10 11 12 13 14 15]
field :  .  .  .  L    .  .  .  .   T  T  T  T  T  T  T  T

offset: 16 17 18[19][20 21 22 23][24 25 26 27][28 29 30 31]
field :  .  .  .  R    K  K  K  K    *  *  *  *    #  #  #  #
```

| 记号 | 字段 | 偏移 | 含义 |
|------|------|------|------|
| `L` | layer      | 3      | hypertree 第几层（FORS 固定 0） |
| `T` | tree       | 8..15 (8B BE) | 该层第几棵子树坐标 |
| `R` | type       | 19     | 在算哪种东西（见下表） |
| `K` | keypair    | 20..23 (4B BE) | 子树里第几个 WOTS+ 密钥对 |
| `*` | chain / tree_height | 24..27 | **复用**：WOTS 用作链号；树哈希用作高度层 |
| `#` | hash / tree_index   | 28..31 (4B BE) | **复用**：WOTS 用作链上第几步；树哈希用作节点下标 |

注意 `*` 和 `#` 两块字节是**按 type 复用**的：WOTS 系列读成
`(chain, hash)`，FORS/HASHTREE 系列读成 `(tree_height, tree_index)`。

`type` 取值：

```
0 = WOTS       (WOTS+ 链上一步 thash)
1 = WOTSPK     (把 35 个链终点压成 WOTS+ 公钥/叶子)
2 = HASHTREE   (hypertree 子树的 Merkle 内部节点)
3 = FORSTREE   (FORS 叶子 / FORS 内部节点)
4 = FORSPK     (把 33 个 FORS root 压成 pk_FORS)
5 = WOTSPRF    (派生 WOTS+ 链私钥)
6 = FORSPRF    (派生 FORS 叶子私钥)
```

### 本文统一使用的签名位置

为了三节能互相对照，全文固定同一个底层签名位置（即
`hash_message` 给出的坐标）：

```
tree     = 0x536AF7D96983C324      ← 64-bit 子树坐标（写进 ADRS 的 T 字段）
idx_leaf = 0                       ← = keypair 号 kp
（FORS 与 hypertree layer 0 共用这同一个 (tree, idx_leaf)）
```

---

## 1. FORS：每个叶子 `l_{i,j}` 的输入差异

FORS 共 33 棵树、每棵 64 个叶子，叶子计算分两步：

```
① sk_{i,j} = prf_addr( ADRS{type=6,  tree_index=i·64+j} )      ← 派生私钥
② l_{i,j}  = thash( sk_{i,j}, 1, ADRS{type=3, tree_index=i·64+j} )  ← 压一次
```

### 差异：33×64 个叶子，ADRS 只有 `tree_index` 在变

一次签名里派生全部 2112 个 `sk_{i,j}` 时，`prf_addr` 输入的 64 字节
中——`PUB_SEED`、`SK_SEED` 全固定，`ADRS` 的 `layer / tree / type /
keypair / tree_height` 也全固定，**唯一变化的是 4 字节的
`tree_index = i·64 + j`**。

```
sk_{0,0}  tree_index=0    ADRS:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 06 00 00 00 00 00 00 00 00[00 00 00 00]   ← idx=0
  ⇒ sk_{0,0} = 5F73A1BF 443AA903 879EDD3C 8436A619

sk_{0,1}  tree_index=1    （只有最后 4 字节变）
  …同上…                  [00 00 00 01]              ← idx=1
  ⇒ sk_{0,1} = 226E6813 D0E21717 3A8D4210 1E9224D3

sk_{1,0}  tree_index=64   （树 i=1 第 0 片 → 64）
  …同上…                  [00 00 00 40]              ← idx=64
  ⇒ sk_{1,0} = 90A5EF13 07DCCB66 8BD6EAC1 1F2046A4
```

第二步把 `sk` 压成叶子时，ADRS **只把 type 从 6 改成 3**，
`tree_index` 不动：

```
l_{0,0} = thash( sk_{0,0}, 1, ADRS{type=3, idx=0} )
        = B5CD2500 8FAC6993 11E93D08 62DAD38B
```

### 字段固定/变化一览（一次签名内部）

| ADRS 字段 | 取值 | 是否变 |
|-----------|------|--------|
| layer | 0 | 固定 |
| tree | 0x536AF7D96983C324 | 固定 |
| type | 6（sk）/ 3（leaf） | 两步间切换，叶子间固定 |
| keypair | idx_leaf = 0 | 固定 |
| tree_height | 0 | 固定 |
| **tree_index** | **i·64 + j** | **唯一在变** |

> **结论**：FORS 不同叶子之间，prf_addr/thash 的输入**只差 4 字节的
> `tree_index`**。"是哪棵树的哪片叶子"完全由这一个整数编码，靠
> SHAKE256 的雪崩把它放大成 2112 个互不相关的私钥/叶子。

---

## 2. Hypertree：计算 WOTS+ 的输入差异

每个 WOTS+ 密钥对要算 35 条链，再压成一个叶子。涉及三种调用：

```
① 链私钥起点  sk_c   = prf_addr( ADRS{type=5, chain=c, hash=0} )      c=0..34
② 沿链走一步  v_{c,s+1} = thash( v_{c,s}, 1, ADRS{type=0, chain=c, hash=s} )
③ 压成叶子    leaf  = thash( 35 个链终点, 35, ADRS{type=1} )
```

WOTS+ 这里用的是 ADRS 的 `(chain, hash)` 含义（占的就是 FORS 里
`(tree_height, tree_index)` 那两块字节）。

### 差异 A：同一密钥对的 35 条链——只有 `chain` 字段在变

派生 35 条链起点时，`ADRS` 的 `layer/tree/keypair/type(=5)/hash(=0)`
全固定，**只有 `chain`（偏移 27）从 0 走到 34**：

```
链 0 起点  ADRS{type=5, chain=0}:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 05 00 00 00 00 00 00 00[00]00 00 00 00   ← chain=0
  ⇒ sk_chain0 = 980C46C0 DB010F03 9AB7259A 7C8F36FC

链 1 起点  ADRS{type=5, chain=1}:
  …同上…                  00 00 00[01]…              ← chain=1
  ⇒ sk_chain1 = A36612D7 CC46194B A8298553 C823516E
```

### 差异 B：同一条链上的每一步——只有 `hash`(步数) 字段在变

把一条链从起点往前推 15 步，`thash` 的 ADRS 用 `type=0`，
`chain` 固定，**只有 `hash`（偏移 31）从 0 数到 14**：

```
链0 第0步 ADRS{type=0, chain=0, hash=0}:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00[00]   ← hash=0

链0 第1步 ADRS{type=0, chain=0, hash=1}:
  …同上…                  …00 00 00[01]              ← hash=1
```

### 差异 C：8 个密钥对之间 / 22 层之间

- 同一子树里 8 个 keypair：只有 `keypair`（偏移 20..23）从 0 到 7。
- 22 层之间：`layer`（偏移 3）和 `tree`（偏移 8..15）随层变化（坐标
  按 `idx_leaf=tree&7; tree>>=3` 演化）。

### 关键：消息 `M` 不是上面任何输入——它只决定"切刀位置"

派生私钥、走链、压叶子（上面 ①②③）**完全不含要签的消息 `M`**——它
们只吃 `SK_SEED + 坐标`。消息 `M` 唯一的作用是经
`chain_lengths(M)` 算出 35 个步数 `d_i`，决定**签名披露每条链的第
`d_i` 个节点**（即 `v_{c,d_c}`）。

```
M = pk_FORS = 9CDC3FF0 D7AFF02C 3ED814B8 16B5A6D2

d_i(32 个消息) = 9 12 13 12 3 15 15 0 13 7 10 15 15 0 2 12
                 3 14 13 8 1 4 11 8 1 6 11 5 10 6 13 2
d_i(3 个校验和) = 0 13 3

签名 sig_c = v_{c, d_c}        ← 链值由坐标定，停在哪一步由消息定
```

### 字段固定/变化一览

| 计算 | type | 固定字段 | 变化字段 | 消息参与? |
|------|------|----------|----------|-----------|
| 链私钥起点 | 5 | layer,tree,kp,hash=0 | **chain (0..34)** | 否 |
| 链上走一步 | 0 | layer,tree,kp,chain | **hash=步数 (0..14)** | 否 |
| 压成叶子 | 1 | layer,tree,kp | （只一次） | 否 |
| 选签名节点 | — | — | 由 `d_c=chain_lengths(M)` 选 `v_{c,d_c}` | **是** |

> **结论**：WOTS+ 的私钥/链/叶子计算只随 `chain`、`hash`、`keypair`、
> `layer`/`tree` 这几个**坐标字段**变化，与消息无关；消息只通过 `d_i`
> 决定签名"在每条链停在第几步"。

---

## 3. Hypertree：计算 subroot 的输入差异

subroot 是把这层 8 个 WOTS+ 公钥叶子两两 `thash` 往上合并 3 次得到的
Merkle 根。这棵树有**两种节点**，输入差异要分开看：

- **叶子层**（8 片）：每片是一个 WOTS+ 公钥，用 `type=1 (WOTSPK)` 压成；
- **内部节点**（h=1/2/3）：两两合并，用 `type=2 (HASHTREE)`。

### 叶子层差异：8 个 WOTS+ 公钥之间只差 `keypair`

每片叶子 = 把该密钥对 35 个链终点压一次：

```
leaf[kp] = thash( chain_end_0 ‖ … ‖ chain_end_34, 35, ADRS{type=1, keypair=kp} )
```

8 片叶子（`kp = 0..7`）之间，`ADRS` 的 `layer/tree/type(=1)` 全固定，
**只有 `keypair`（偏移 20..23）从 0 到 7**；同时 `thash` 的**数据块也
不同**——因为那 35 个链终点本身就是用带 `kp` 的地址派生出来的（见
§2 差异 C）：

```
leaf[0]  ADRS{type=1, keypair=0}:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 01[00 00 00 00]00 00 00 00 00 00 00 00   ← kp=0
  数据块 = kp=0 的 35 个链终点
  ⇒ leaf[0] = 71C4E72E 0A9BFCFE FF5D83DF BCDBE837

leaf[1]  ADRS{type=1, keypair=1}:   （只有 kp 字段变）
  …                    [00 00 00 01]…              ← kp=1
  数据块 = kp=1 的 35 个链终点
  ⇒ leaf[1] = 01D5D1DC 5F6CF581 A7922D62 66F2A6DE

leaf[7]  ADRS{type=1, keypair=7}:
  …                    [00 00 00 07]…              ← kp=7
  ⇒ leaf[7] = 7AA5992C B2269B7D 64B1AEEF FE29EAAD
```

也就是说：**叶子层的"压公钥"这一步，ADRS 只差 `keypair`；但叶子值
天差地别，是因为数据块（35 个链终点）由 `kp` 一路决定**。这正是
§2 WOTS+ 的产物——8 个叶子就是 8 个 WOTS+ 公钥。

### 内部节点差异：`tree_height` 与 `tree_index` 在变；数据块=两个孩子

把叶子两两往上合并时（`type=2`），用的是 ADRS 的
`(tree_height, tree_index)` 含义（与 WOTS 的 `(chain, hash)` 占同样
的字节，但 `type=2` 让它们被读成"高度/下标"）：

```
n^h_t = thash( 左孩子 ‖ 右孩子, 2, ADRS{type=2, tree_height=h, tree_index=t} )
```

同一棵子树里，`layer/tree/type(=2)/keypair` 固定，变的是：

- `tree_height`（偏移 27）：第几层，1 / 2 / 3；
- `tree_index`（偏移 28..31）：该层第几个节点；
- **`thash` 的数据块**：换成这个节点的左右两个孩子。

```
合并底层两片叶子 → h=1 节点  ADRS{type=2, tree_height=1, idx=0}:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 02 00 00 00 00 00 00 00[01][00 00 00 00]  ← h=1, idx=0
  数据块 = leaf[0] ‖ leaf[1]
         = 71C4E72E… ‖ 01D5D1DC…
  ⇒ n^1_0 = 37EA1E61 2AF5F2D2 7AD8C2A5 8A9601C8

顶层合并 → root  ADRS{type=2, tree_height=3, idx=0}:
  00 00 00 00 00 00 00 00 53 6A F7 D9 69 83 C3 24
  00 00 00 02 00 00 00 00 00 00 00[03][00 00 00 00]  ← h=3, idx=0
  数据块 = n^2_0 ‖ n^2_1
  ⇒ subroot = E61234E0 AF78790B 45C25729 586C260D
```

### 与 FORS 叶子的字节对照（同样 type≠的复用）

注意 subroot 用 `type=2`、FORS 叶子用 `type=3`，两者都把 `*`/`#`
两块读成"高度/下标"，**只差 type 一个字节**所代表的含义：

```
FORS 叶子    : ADRS{type=3, tree_height=0, tree_index=i·64+j}, 数据块 = 1 个 sk
Hypertree 节点: ADRS{type=2, tree_height=h, tree_index=t},     数据块 = 2 个孩子
```

### 字段固定/变化一览（一棵子树内部）

**叶子层（8 片 WOTS+ 公钥，`type=1`）**：

| ADRS 字段 / 输入 | 取值 | 是否变 |
|------------------|------|--------|
| layer / tree / type | 当前层 / 固定坐标 / 1 | 固定 |
| **keypair** | 0 .. 7 | **变（哪个密钥对）** |
| **数据块** | 该 kp 的 35 个链终点 | **变（由 kp 派生，互不相同）** |

**内部节点（h=1/2/3，`type=2`）**：

| ADRS 字段 / 输入 | 取值 | 是否变 |
|------------------|------|--------|
| layer / tree / type / keypair | 当前层 / 固定 / 2 / 0 | 固定 |
| **tree_height** | 1 / 2 / 3 | **变（哪一层）** |
| **tree_index** | 该层节点下标 | **变（哪个节点）** |
| **数据块** | 左孩子 ‖ 右孩子 | **变（不同节点的两个孩子）** |

> **结论**：subroot 这棵 Merkle 树里——**叶子层**之间 ADRS 只差
> `keypair`（数据块是各 kp 的 35 个链终点，故叶子值互不相同）；
> **内部节点**之间 ADRS 只差 `tree_height` 和 `tree_index`（数据块是
> 对应的两个孩子）。整棵树的输入里 **完全没有消息**；`SK_SEED` 只在
> 更底层派生 WOTS+ 链时用过，到了"压公钥 + 往上合并"这两步就只剩
> `PUB_SEED + ADRS + 公开数据`了。

---

## 4. 三处对比总览

| | **FORS 叶子** | **Hypertree WOTS+** | **Hypertree subroot** |
|---|---|---|---|
| 原语 | prf_addr + thash×1 | prf_addr + thash×15(/链) + thash×1(压) | thash×(每节点 1 次) |
| 数据块 | 1 个 sk | 链节点 / 35 个链终点 | 2 个孩子 |
| 用 SK_SEED? | 是（prf 步） | 是（prf 步） | **否** |
| 用消息 M? | 否（叶子）；选叶子靠 mhash 索引 | 否（链/叶子）；选签名节点靠 `d_i` | **否** |
| ADRS type | 6→3 | 5 / 0 / 1 | 2 |
| ADRS 固定字段 | layer,tree,kp,height | layer,tree,kp | layer,tree,kp,type |
| ADRS 变化字段 | **tree_index = i·64+j** | **chain (0..34) / hash 步 (0..14) / kp / layer,tree** | **tree_height (1..3) / tree_index** |

把"复用字节"摆在一起看最清楚——同样是偏移 24..31 那 8 个字节：

```
type=5/0 (WOTS) :  [...chain...][....hash....]   ← 链号 + 链上步数
type=2   (HASH) :  [tree_height][..tree_index.]  ← Merkle 层 + 节点下标
type=3/6 (FORS) :  [   = 0     ][..tree_index.]  ← 高度恒 0 + 全局叶号
```

---

## 5. 一句话总结

> SPHINCS+ 三处计算共用 `PUB_SEED`、共用同两个 SHAKE256 原语，**真正
> 决定结果不同的只有 32 字节 ADRS 里那几个"坐标字段"**（外加 thash
> 的数据块）：
>
> - **FORS 叶子**：只差 `tree_index = i·64+j`（哪棵树哪片叶子）。
> - **WOTS+**：只差 `chain`（哪条链）、`hash`（链上第几步）、`kp`、
>   `layer/tree`（哪个密钥对/哪层）——与消息无关，消息只定 `d_i`。
> - **subroot**：只差 `tree_height`、`tree_index`（Merkle 哪层哪个
>   节点）和两个孩子数据块——不含私钥、不含消息。
>
> 一切"不同"都收敛到 ADRS 这张 32 字节标签上，这正是 SPHINCS+ 能用
> **一个 16 字节 `SK_SEED` + 一个 `PUB_SEED`** 确定性地展开出整片
> hypertree 和 forest 的根本机制。
