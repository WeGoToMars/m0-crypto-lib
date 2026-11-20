# Cortex-M0+ cycle comparison

The curve charts use the 0.4.0 release builds and a matched Cortex-M0+ cycle model. The ChaCha20-Poly1305 and BLAKE2s cycle charts use MSPM0L2228 measurements. [Curve benchmark results](curves.md#whole-call-cycle-model)

![Cortex-M0+ ChaCha20-Poly1305 Performance](charts/chacha20poly1305/cycles_summary.svg)
![Cortex-M0+ ChaCha20-Poly1305 Memory Footprint](charts/chacha20poly1305/size_summary.svg)
![Cortex-M0+ BLAKE2s-256 Performance](charts/blake2s/cycles_summary.svg)
![Cortex-M0+ BLAKE2s-256 Memory Footprint](charts/blake2s/size_summary.svg)
![Cortex-M0+ X25519 Performance](charts/x25519/cycles_summary.svg)
![Cortex-M0+ X25519 Memory Footprint](charts/x25519/size_summary.svg)
![Cortex-M0+ Ed25519 Performance](charts/ed25519/cycles_summary.svg)
![Cortex-M0+ Ed25519 Memory Footprint](charts/ed25519/size_summary.svg)

The benchmark suite builds one comparison image per release asset and evaluates each image's calls in an emulator:

- **ChaCha20-Poly1305:** one-shot ChaCha20 and ChaCha20-Poly1305 operations, comparing m0-crypto, wolfSSL, Monocypher, Mbed TLS and OpenSSL kernels.
- **BLAKE2s-256:** unkeyed hashing, comparing m0-crypto, wolfSSL, the BLAKE2 reference implementation and OpenSSL kernels. Mbed TLS has no BLAKE2s.
- **X25519:** scalar multiplication, comparing m0-crypto, Thomas Pornin's x25519-cm0, wolfSSL, Monocypher, Mbed TLS and OpenSSL kernels.
- **Ed25519:** public key, signing and verification, comparing m0-crypto's compact and fast builds, wolfSSL and Monocypher. Its cycle chart shows model counts for all comparators.

Every comparator except OpenSSL is called through its documented public API. OpenSSL is called through its internal portable C functions, its kernels: its public API, EVP, needs a hosted C library and does not build for this target. The charts name it "OpenSSL 3.5.0 kernels" and footnote it.

From the library root:

```sh
python3 bench/build.py chacha20poly1305     # or blake2s, x25519, ed25519
uv run --no-project bench/count.py chacha20poly1305
```

This needs:

- Python 3, git and `uv`
- network access on the first build
- LLVM/LLD 23.1.4 on `PATH`.

`BENCH_OPT=-O2` or `-O3` sets the C optimization level; the default is `-Os` for every C comparator. `tools/build_lib.sh` builds the m0-crypto object of the asset (for Ed25519, both builds).

Each build records wolfSSL's effective backend macros in `wolfssl-backend.txt` and `manifest.json`. No blanket assembly-disable macro is set.

- **ChaCha20-Poly1305:** on this target wolfSSL selects `POLY130532` and `WORD64_AVAILABLE`, without `WOLFSSL_W64_WRAPPER` or `WOLFSSL_ARMASM`. SP Math and Fast Math select public-key arithmetic and do not alter these ChaCha20/Poly1305 kernels.
- **BLAKE2s:** the image defines `HAVE_BLAKE2S`.
- **X25519:** the image defines `HAVE_CURVE25519`, plus `WC_NO_HASHDRBG` because the image has no random number generator. wolfSSL then uses its default 32-bit field code, `fe_operations.c`.
- **Ed25519:** the image defines `HAVE_ED25519`, `WOLFSSL_SHA512` and `WC_NO_HASHDRBG`. The effective backend shows none of `ED25519_SMALL`, `CURVED25519_SMALL`, `CURVED25519_128BIT` or `WOLFSSL_ARMASM`: wolfSSL uses its default 32-bit code, `fe_operations.c` and `ge_operations.c`, with the precomputed base-point table.

Mbed TLS 4.3.0 is built from its release archive, whose `tf-psa-crypto/` holds the cryptography and the generated PSA driver wrappers. Each image has a minimal configuration (`mbedtls/crypto_config_PRIMITIVE.h`): the `PSA_WANT_*` features of its operations, upstream's default `MBEDTLS_HAVE_ASM`, and these options for a bare-metal target (`mbedtls/crypto_config_common.h`):

- `MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG`: the image has no entropy source. The harness callback (`harness/mbedtls_platform.c`) returns fixed bytes; only X25519 draws from it, to randomize the ladder's coordinates.
- `MBEDTLS_PSA_STATIC_KEY_SLOTS` with one key slot: key material in static RAM, not on the heap.
- `MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS`: caller buffers are not shared with another party, so the PSA core does not copy them. Overlapping buffers are then unsupported, and `count.py` does not run Mbed TLS with in-place buffers.
- `MBEDTLS_PLATFORM_MEMORY` and `MBEDTLS_MEMORY_BUFFER_ALLOC_C`: Mbed TLS's own allocator over a 4,096-byte static buffer. The PSA ChaCha20 cipher context and the elliptic-curve big numbers live on this heap.
- `MBEDTLS_PLATFORM_NO_STD_FUNCTIONS`, and `MBEDTLS_NO_UDBL_DIVISION`, upstream's option for targets whose 64-bit division would be a linked software routine.

The build fetches source files pinned by revision and SHA-256 in `sources.lock.json`, the Mbed TLS release archive pinned by SHA-256 in `build.py` (extracted afresh on every build that uses it), plus a clean wolfSSL checkout pinned by commit in `build.py`. Sources and upstream licenses reside in the ignored `bench/third_party/`. Comparison images are separate from the release library.

## Code layout

- `build.py`: per-primitive configuration, source fetching, compilation, linking, code-size accounting and manifest generation.
- `count.py`: workload generation, correctness verification, and CSV/JSON output.
- `chart.py`: SVG charts of cycles, code size and peak RAM. Hatching identifies x25519-cm0 and wolfSSL’s small build.
- `armv6m.py`: Unicorn/Capstone execution harness, memory layout and instruction-cost model.
- `reference.py`: independent Python calculations used to verify every call. They cover [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) and [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032).
- `harness/`: one wrapper per implementation and operation (`run_IMPL_OP`). The wrappers share one argument block (`harness/job.h`).
- `compat/`: freestanding libc stubs and the OpenSSL declarations its unmodified sources expect.
- `mbedtls/`: the Mbed TLS configuration of each image.
- `runtime.c`, `lmul.S`, `lshift.S`: memory routines, OpenSSL's portable `CRYPTO_memcmp`, and the compiler helpers portable C needs on ARMv6-M: the ARM EABI 64-bit multiply, the 64-bit shifts that only Monocypher's SHA-512 calls, and the 32-bit unsigned division and count-leading-zeros that only Mbed TLS calls. Their execution costs are included.
- `link.ld`: comparison image linker script.

Each call is validated against the Python reference, and the reference is checked against its RFC's test vectors first. No result file is written until every call passes. Key setup, context initialization and wrapper overhead are included in every count.

## ChaCha20-Poly1305 workloads

Default lengths are 0, 64, 256, 1024 and 4096 bytes with 16-byte AAD and aligned, disjoint buffers. Each implementation runs four operations:

- ChaCha20 (counter 1)
- AEAD encrypt
- AEAD decrypt
- rejection of a modified tag.

The reference is checked against the [RFC 8439 §2.8.2](https://www.rfc-editor.org/rfc/rfc8439#section-2.8.2) vector.

```sh
# Alignment and block-boundary checks
uv run --no-project bench/count.py chacha20poly1305 \
  --lengths 0 1 15 16 17 63 64 65 --alignments a u ip
```

Buffer modes:

- `a`: aligned disjoint buffers.
- `u`: unaligned pointers (input+1, output+3).
- `ip`: exact in-place buffers (`out == in`).

`--aad-length` accepts 0..64; message lengths accept 0..4096.

Implementations:

- **m0c:** the released assembly object.
- **wolf:** wolfSSL v5.9.4-stable, portable C, one-shot public APIs.
- **mono:** Monocypher 4.0.2. ChaCha20 uses `crypto_chacha20_ietf`. Each AEAD call uses a fresh `crypto_aead_init_ietf` context; context update and wipe are included.
- **ossl:** OpenSSL 3.5.0 `ChaCha20_ctr32` and `Poly1305_*`, with [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) composition in `harness/chacha20poly1305.c`. Compatibility headers provide identity conversions; upstream kernel sources are unmodified.
- **mbed:** Mbed TLS 4.3.0 PSA API (`harness/chacha20poly1305_mbed.c`). Every call imports the key with `psa_import_key` and ends with `psa_destroy_key`; `psa_crypto_init` runs once, untimed.
  - ChaCha20: `psa_cipher_encrypt_setup`, `_set_iv`, `_update`, `_finish` with `PSA_ALG_STREAM_CIPHER`. PSA's ChaCha20 starts at block counter 0, so this call is checked against the counter-0 keystream.
  - AEAD: the multipart `psa_aead_*` calls, whose `psa_aead_finish` and `psa_aead_verify` take the separate tag buffer of the shared argument block (the one-shot `psa_aead_encrypt` appends the tag to the ciphertext). Multipart decryption releases plaintext before `psa_aead_verify` checks the tag, so on a rejected tag the wrapper clears the output, and the check expects zeros.

## BLAKE2s workloads

Default lengths are 0, 64, 256, 1024 and 4096 bytes in aligned buffers; each call produces an unkeyed 32-byte digest. Each implementation runs two operations, both from init through final on a context the wrapper holds:

- `hash`: one update call.
- `stream`: updates of 16 bytes.

The reference is checked against [RFC 7693 appendix B](https://www.rfc-editor.org/rfc/rfc7693#appendix-B).

```sh
# Alignment and block-boundary checks
uv run --no-project bench/count.py blake2s \
  --lengths 0 1 15 16 17 63 64 65 128 129 --alignments a u
```

Implementations:

- **m0c:** the released assembly object (`m0c_blake2s_init`, `_update`, `_final`).
- **wolf:** wolfSSL v5.9.4-stable `wc_InitBlake2s`, `wc_Blake2sUpdate`, `wc_Blake2sFinal`.
- **ref:** the [BLAKE2 reference implementation](https://github.com/BLAKE2/BLAKE2) `ref/blake2s-ref.c`. Its functions are renamed with a `ref_` prefix by a forced include (`compat/blake2_ref_names.h`) because wolfSSL exports the same names.
- **ossl:** OpenSSL 3.5.0 provider-internal `ossl_blake2s_init`, `_update`, `_final` from `blake2s_prov.c`, without EVP dispatch.

## X25519 workloads

The default inputs are the [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1) keys. Each implementation runs two operations:

- `shared`: Alice's scalar with Bob's public key.
- `public`: Alice's scalar with the base point.

The scalar is passed clamped and the points have bit 255 clear. X25519 clamps and masks anyway, and wolfSSL's key import requires it. The reference is checked against [RFC 7748 §5.2](https://www.rfc-editor.org/rfc/rfc7748#section-5.2) and §6.1.

```sh
# Extra seeded pseudo-random shared-secret inputs, both alignments
uv run --no-project bench/count.py x25519 --random 2 --alignments a u
```

Implementations:

- **m0c:** the released assembly object (`m0c_x25519`).
- **pornin:** [x25519-cm0](https://github.com/pornin/x25519-cm0) by Thomas Pornin (MIT), hand-written ARMv6-M assembly, `x25519()`. Its assembly file is one section, so it is linked whole. Its README reports 3,229,950 cycles measured on an Atmel SAM D20 at 8 MHz; the model gives 3,229,917 for the shared-secret call.
- **wolf:** wolfSSL v5.9.4-stable public API:
  - shared secret: `wc_curve25519_import_private_ex`, `wc_curve25519_import_public_ex` and `wc_curve25519_shared_secret_ex` on two key objects (caller-held state)
  - public key: `wc_curve25519_make_pub`.
- **mono:** Monocypher 4.0.2 `crypto_x25519` and `crypto_x25519_public_key`.
- **mbed:** Mbed TLS 4.3.0 PSA API (`harness/x25519_mbed.c`), with its default backend, the generic elliptic-curve code on heap-allocated big numbers. Every call imports the scalar as a Montgomery key pair with `psa_import_key` and ends with `psa_destroy_key`:
  - shared secret: `psa_raw_key_agreement` with `PSA_ALG_ECDH`
  - public key: `psa_export_public_key`.
- **ossl:** OpenSSL 3.5.0 `ossl_x25519` from `crypto/ec/curve25519.c`, without EVP dispatch, for both operations (the public key is `ossl_x25519` on the base point). On this 32-bit target it uses the base 2^25.5 field code.
  - Its `ossl_x25519_public_from_private` is not used. That function multiplies on the Edwards curve with a 30,720-byte precomputed table, and no build option removes the table; with the function, OpenSSL's public key took 3.8M modeled cycles and 40 KB of flash.
  - The Ed25519 functions in the same file are dropped by `--gc-sections`; their EVP declarations come from `compat/`.

## Ed25519 workloads

The key is the [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1) test 1 seed. The default message lengths are 64 and 1,024 bytes (byte i is i mod 251), in aligned buffers. Each implementation runs four operations:

- `public`: the public key of the seed.
- `sign`: the signature of each message, given the seed and the public key.
- `verify`: verification of that signature.
- `reject`: verification of the 64-byte message's signature with bit 0 of S flipped, which must fail.

The reference is checked against RFC 8032 §7.1 tests 1 to 3 and a modified signature. The wrappers map the shared argument block as: `key` the seed (public), seed ‖ public key (sign) or public key (verify); `in` the message; `out` the public key or signature; and, for verify, the signature in the `nonce` field.

```sh
# Aligned and unaligned buffers
uv run --no-project bench/count.py ed25519 --alignments a u
```

Implementations:

- **m0c:** the released compact build (`m0c_ed25519_pubkey`, `_sign`, `_verify`).
- **m0cf:** the released fast build. `build.py` renames its three exports to `m0cf_*` with `llvm-objcopy` so both builds link into one image, and checks that the renamed object's `.text` equals the release `text.bin`.
- **wolf:** wolfSSL v5.9.4-stable public API, on a key object the caller holds:
  - public key: `wc_ed25519_import_private_only` and `wc_ed25519_make_public`
  - sign: `wc_ed25519_import_private_key_ex` with `trusted = 1`, which uses the given public key as the other implementations do, and `wc_ed25519_sign_msg`
  - verify: `wc_ed25519_import_public` and `wc_ed25519_verify_msg`.
- **mono:** Monocypher 4.0.2 optional RFC 8032 Ed25519 (`src/optional/monocypher-ed25519.c`, SHA-512): `crypto_ed25519_key_pair`, `crypto_ed25519_sign` and `crypto_ed25519_check`. `crypto_ed25519_key_pair` wipes the seed it is given and writes a 64-byte secret key, so the wrapper holds a copy of the seed and that key (96 bytes of caller state).

The fixed-base multiplication (public key and sign) of each implementation reads a precomputed table:

| Implementation | Table bytes |
|---|---:|
| m0-crypto compact | 1,536 |
| m0-crypto fast | 12,288 |
| wolfSSL | 36,864 |
| Monocypher | 1,920 |

wolfSSL's `ED25519_SMALL` configuration removes the table and uses byte-wise field arithmetic. With `-Os`, aligned buffers and the same cycle model and wrappers, the small build takes 74,768,100 cycles to generate a public key (17.6× the default wolfSSL build), 75,840,301 to sign 64 bytes (17.5×), and 171,808,708 to verify 64 bytes (10.9×). This run defines `ED25519_SMALL` and compiles `ge_low_mem.c` and `fe_low_mem.c`. Verification executes 123,574,799 instructions, so reproducing the count requires raising the emulator's Ed25519 instruction limit above 100 million. For the 1,024-byte message, the small build takes 76,128,375 cycles to sign and 171,942,835 to verify. The chart labels these totals above the clipped bars.

For the [S]B term of verification, m0-crypto reads a 768-byte table of odd multiples of the base point, default wolfSSL its 1,152-byte `Bi` table, and Monocypher its 960-byte `b_window` table.

The cycle chart shows modeled public-key generation, signing, and valid verification. The axes skip intervals above the regular builds. The bars that cross those breaks show the full modeled totals in their labels. The table below gives the exact `sram_store_model_cycles` counts for the standard builds.

Results (`-Os`, aligned buffers, `sram_store_model_cycles`):

| Implementation | Public key | Sign 64 B | Sign 1,024 B | Verify 64 B | Verify 1,024 B |
|---|---:|---:|---:|---:|---:|
| m0-crypto compact | 1,228,308 | 1,311,972 | 1,593,637 | 4,061,262 | 4,226,025 |
| m0-crypto fast | 972,080 | 1,055,744 | 1,337,409 | 4,061,262 | 4,226,025 |
| wolfSSL | 4,255,156 | 4,343,392 | 4,631,498 | 15,718,345 | 15,952,338 |
| Monocypher | 5,319,591 | 5,461,144 | 5,873,094 | 18,438,241 | 18,618,891 |
| wolfSSL ED25519_SMALL | 74,768,100 | 75,840,301 | 76,128,375 | 171,808,708 | 171,942,835 |

With unaligned buffers (`--alignments u`), m0-crypto's counts are unchanged, Monocypher's rise by at most 248 cycles, and wolfSSL's by up to 16,120 (sign of 1,024 bytes).

Both m0-crypto builds take the same count for verification. Code size (linked `.text` and `.rodata`, tables included) is 18,920 bytes for the compact build and 29,672 for the fast one; at `-Os` wolfSSL's is 71,571 and Monocypher's 16,296. Peak stack is 1,060 / 1,260 / 1,764 bytes for m0-crypto public key / sign / verify in both builds, 1,480 / 1,880 / 4,104 for wolfSSL (plus a 112-byte key object), and 1,152 / 1,304 / 1,912 for Monocypher (plus 96 bytes of caller state for the public key). No implementation has static RAM. The wolfSSL small build uses 13,499 / 33,153 / 23,995 bytes of code and constants at `-Os` / `-O2` / `-O3`, respectively. Its observed `-Os` stack peaks are 1,000 / 1,632 / 1,676 bytes for key generation, signing and valid verification, plus 112 bytes of caller-held state.

These figures compare five builds on one modeled core at two message lengths; they do not establish that any implementation is the fastest or smallest possible.

Not compared:

- Mbed TLS 4.3.0 implements no EdDSA.
- x25519-cm0 implements X25519 only.
- OpenSSL 3.5.0's `ossl_ed25519_*` functions obtain SHA-512 through EVP, and the bench has no freestanding SHA-512 kernel from OpenSSL to replace it (`crypto/sha/sha512.c` is not pinned). Its base-point multiplication also uses the 30,720-byte table noted for X25519.
- libsodium is not pinned in the bench.

## Counts and artifacts

The chart commands use the pinned Apache ECharts renderer and require Node.js. Run `npm ci --prefix bench` before generating charts. Each panel takes the full figure width.

`build/bench/PRIMITIVE/` contains `bench.elf`, `bench.map`, `manifest.json`, `cycles.csv` and `cycles.json`. `count.py` writes `bench/charts/PRIMITIVE/size_summary.svg`, and for X25519 and Ed25519 also their model cycle charts `cycles_summary.svg`. The ChaCha20-Poly1305 and BLAKE2s cycle charts show board counts and come from `board/compare_summary.py --charts`.

The manifests record:

- source hashes and compiler flags
- the release text hash and the linked ELF hash
- each comparator's linked code bytes (`code_bytes`) and static RAM (`static_ram_bytes`)
- the workloads and emulator versions
- the source hashes of the counter scripts.

The CSV reports executed instructions and these measures:

- `zero_wait_cycles`: Cortex-M0+ instruction costs from [ARM DDI 0484B, table 3-1](https://documentation-service.arm.com/static/60411742ee937942ba3016f2). The model selects the single-cycle multiplier and ordinary AHB memory accesses.
- `sram_store_model_cycles`: the same total plus one cycle per store transfer, including PUSH and STM elements. With the BLAKE2s and X25519 release objects placed in SRAM (`board/build.sh ASSET sram`), the MSPM0L2228 board counts of [`board/`](board/README.md) equal this figure exactly.
- `peak_stack_bytes`: the deepest stack below the entry SP of any function the wrapper calls; the wrapper's own frame is excluded. The run fails if m0-crypto exceeds its Lean-proved bound: 320 bytes for ChaCha20-Poly1305, 160 for BLAKE2s, 516 for X25519. For Ed25519 the bound is per function: 1,060 bytes for the public key, 1,260 for signing, 1,764 for verification.
- `caller_state_bytes`: state the public API requires the caller to hold on its stack, declared as `caller_state_*` in the harness. The RAM chart stacks it on `peak_stack_bytes`. It covers:
  - `sizeof(ChaCha)` for wolfSSL ChaCha20
  - `sizeof(crypto_aead_ctx)` for Monocypher AEAD
  - the 16-byte computed tag in the OpenSSL decrypt composition
  - each BLAKE2s context (plus OpenSSL's parameter block)
  - wolfSSL's two X25519 key objects, and its Ed25519 key object
  - Monocypher's Ed25519 secret key and seed copy
  - Mbed TLS's key attributes, plus the cipher or AEAD operation object.
- `peak_heap_bytes`: the highest byte of a comparator's heap buffer (`IMPL_heap`) written during the call, as an offset from its start. Only Mbed TLS has one. The RAM chart stacks it on top and gives the reserved buffer size (`HEAP_BYTES` in `chart.py`, checked against the linked symbol) in a footnote.
- `static_ram_bytes`: the comparator's linked `.data` and `.bss` from the build manifest, excluding the harness's heap buffer. Only Mbed TLS has any: its PSA state, key slot and allocator state. The RAM chart stacks it and `peak_heap_bytes` on top.

A comparator may define `setup_IMPL`, one-time initialization (Mbed TLS: the allocator and `psa_crypto_init`). `armv6m.py` runs it, uncounted, before each call; the board image runs it once at start. Static data is linked into its own RAM region (`link.ld`), between the call's buffers and the stack, and a run fails if the stack reaches it.

`code_bytes` sums the linked `.text` and `.rodata` input sections of each comparator's own objects after `--gc-sections`, excluding the harness and the shared runtime: compiler runtime routines and initialized-data load images are not counted.

Unicorn executes the instructions and the Python hook assigns modeled costs. These metrics are instruction-cost model estimates without flash wait-states, cache or bus contention.

The ChaCha20-Poly1305 and BLAKE2s cycle charts use flash measurements on one MSPM0L2228 at its reset-default clock. The curve report includes separate flash and SRAM measurements. [Board results](curves.md#mspm0l2228-measurements)

## Licenses

The harness is MIT licensed, except two routines in `runtime.c` that follow OpenSSL and LLVM compiler-rt code under Apache-2.0 ([`THIRD_PARTY.md`](../THIRD_PARTY.md)). Fetched sources keep their upstream licenses:

- wolfSSL: GPL-3.0/commercial
- Monocypher (with its optional Ed25519): BSD-2-Clause/CC0
- OpenSSL: Apache-2.0
- Mbed TLS: Apache-2.0 / GPL-2.0-or-later
- BLAKE2 reference: CC0/OpenSSL/Apache-2.0
- x25519-cm0: MIT.

The comparison ELFs include wolfSSL; keep its license materials with any distributed comparison build. The release archive contains only m0-crypto code.
