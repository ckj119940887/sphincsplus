/* =====================================================================
 * params.h —— 参数集选择"分发头"
 *
 * 原始 ref/ 实现要靠 Makefile 传 `-DPARAMS=sphincs-shake-128f`, 再用宏
 * 拼接技巧把它变成 `#include "params-sphincs-shake-128f.h"`。本 rewrite
 * 把参数集**写死**在这里, 这样 CLion 里 "Open Project → Build" 就能直接
 * 编出来, 不用配 CMake 变量。
 *
 * 要切到其它参数集 (例如 shake-256s), 只需把下面这行的 include 改成对应
 * 的 params-sphincs-shake-XXX.h, 其他文件一字不用动。
 *
 * 本 rewrite 唯一支持的参数集是 shake-128f, 详见
 *   include/params-sphincs-shake-128f.h
 * 里所有 SPX_* 常量的具体取值, 以及 PDF §0 末尾的参数表。
 * ===================================================================== */
#ifndef SPX_PARAMS_DISPATCH_H
#define SPX_PARAMS_DISPATCH_H

#include "params-sphincs-shake-128f.h"

#endif /* SPX_PARAMS_DISPATCH_H */
