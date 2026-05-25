# sphincsplus_rewrite

A CLion-friendly rewrite of the SPHINCS+ reference implementation
(`ref/`, shake-128f / thash=simple) that routes every Keccak / SHAKE
operation through the user-supplied SHAKE engine from
`../sphincsplus_acc/src/main/resources/shake.c`.

```
sphincsplus_rewrite/
├── CMakeLists.txt           # CLion entry point
├── README.md
├── docs/
│   ├── sphincs_plus_workflow.md
│   └── sphincs_plus_workflow.pdf
├── include/                 # public headers
│   ├── params.h                  # selects shake-128f params
│   ├── params-sphincs-shake-128f.h
│   ├── shake_offsets.h
│   ├── fips202.h                 # drop-in API used by SPHINCS+
│   ├── shake_engine.h            # the user's Keccak engine API
│   ├── address.h api.h context.h fors.h hash.h merkle.h
│   ├── randombytes.h thash.h utils.h utilsx1.h wots.h wotsx1.h
├── src/
│   ├── shake_engine.c            # user's shake.c, demo code stripped
│   ├── shake_fips202.c           # SHAKE256 one-shot + incremental shim
│   ├── address.c utils.c utilsx1.c wots.c wotsx1.c
│   ├── fors.c merkle.c sign.c
│   ├── hash_shake.c              # PRF + message hash, calls shake256_*
│   ├── thash_shake_simple.c      # tweakable hash, calls shake256
│   └── randombytes.c
└── apps/
    └── demo.c                    # keygen + sign + verify smoke test
```

## How the SHAKE engine is wired in

The original `ref/fips202.c` is **not used**. Instead the project layers
SPHINCS+ on top of the user's primitives:

```
SPHINCS+ ref code (sign.c, fors.c, hash_shake.c, ...)
   │  calls only:  shake256(), shake256_inc_{init,absorb,finalize,squeeze}
   ▼
src/shake_fips202.c          (this rewrite)
   │  calls only:  keccak_f1600()
   ▼
src/shake_engine.c           (your shake.c, copied in)
```

`shake_fips202.c` is roughly ~120 lines of code that:

- maintains the same `uint64_t s[25]` Keccak state your engine expects;
- handles SHAKE byte-aligned padding (`0x1F … 0x80`) and the absorb /
  squeeze pumps;
- exposes exactly the names `hash_shake.c` and `thash_shake_simple.c`
  look up (`shake256`, `shake256_inc_init`, …), so **not a single line of
  the SPHINCS+ ref code had to be modified**.

## Build

```
cd sphincsplus_rewrite
cmake -S . -B build
cmake --build build -j
./build/spx_demo
```

Expected output:

```
=== SPHINCS+ shake-128f (rewrite) demo ===
  PK bytes  : 32
  SK bytes  : 64
  Sig bytes : 17088
PK  [32 bytes]: ...
SK  [64 bytes]: ...
SIG [17088 bytes]: ...
OK : verify(good) accepted
OK : verify(tampered) rejected
=== all checks passed ===
```

If verification on the tampered message succeeds (or verification on
the good message fails) the SHAKE engine is producing wrong output for
some block length; this is exactly what makes the demo a useful test.

## Parameter set

Hard-wired to `sphincs-shake-128f`, `thash=simple` (the FIPS-205 /
SLH-DSA variant). To switch to another set:

1. drop the relevant `params-sphincs-shake-XXX.h` next to the existing
   one in `include/`;
2. change the single `#include` line in `include/params.h`;
3. if you want the `robust` thash, replace `src/thash_shake_simple.c`
   with `src/thash_shake_robust.c` in `CMakeLists.txt`.

The numeric properties (PK / SK / signature size) come straight from
the chosen `params-*.h` header. See `docs/sphincs_plus_workflow.pdf`
for a description of what those parameters control.
