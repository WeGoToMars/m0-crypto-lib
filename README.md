# m0-crypto

Optimized ARMv6-M assembly implementations of cryptographic primitives for Cortex-M0+ with formal verification in Lean 4.

Version 0.4.0 contains:

| Algorithm | Function | Header | Standard |
|---|---|---|---|
| [ChaCha20](https://en.wikipedia.org/wiki/ChaCha20-Poly1305) | `m0c_chacha20_xor` | [`chacha20.h`](include/m0crypto/chacha20.h) | [RFC 8439 §2.4](https://www.rfc-editor.org/rfc/rfc8439#section-2.4) |
| [ChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305) | `m0c_chacha20poly1305_encrypt` / `_decrypt` | [`chacha20poly1305.h`](include/m0crypto/chacha20poly1305.h) | [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439#section-2.8) |
| [BLAKE2s-256](https://en.wikipedia.org/wiki/BLAKE_(hash_function)#BLAKE2) | `m0c_blake2s_init` / `_update` / `_final` | [`blake2s.h`](include/m0crypto/blake2s.h) | [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) |
| [X25519](https://en.wikipedia.org/wiki/Curve25519) | `m0c_x25519` | [`x25519.h`](include/m0crypto/x25519.h) | [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748#section-5) |
| [Ed25519](https://en.wikipedia.org/wiki/EdDSA#Ed25519) | `m0c_ed25519_pubkey` / `_sign` / `_verify` | [`ed25519.h`](include/m0crypto/ed25519.h) | [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032#section-5.1) |

The headers document the buffer, aliasing and alignment rules. In short:

- **ChaCha20-Poly1305:** works in place. Decryption checks the tag before writing and leaves `out` unchanged on failure.
- **BLAKE2s-256:** `init`, `update`, `final` on a caller-held 112-byte context, which the caller wipes afterwards.
- **X25519:** `m0c_x25519(out, scalar, point)` per RFC 7748, with any alignment or overlap. It does not reject low-order points.
- **Ed25519:** pure Ed25519 (no context, no prehash), with any alignment or overlap. The secret key is `seed || pk` (64 bytes), as in libsodium, and its public half must be the seed's public key. Verification decodes the public key as in RFC 8032 §5.1.3, requires S < L, and compares the canonical encoding of the computed point with the signature’s R bytes. This gives the same verdict as the cofactorless equation with the hash reduced modulo L (RFC 8032 §6). Every accepted signature also passes RFC 8032’s cofactored check. Verification runs in variable time. The compact and fast builds share one header. The fast build speeds up key generation and signing.

## Performance

The board measurements use a [TI MSPM0L2228](https://www.ti.com/product/MSPM0L2228) (Cortex-M0+, single-cycle multiplier). The 0.4.0 curve benchmark uses a matched Cortex-M0+ cycle model.

The charts compare against portable C libraries and other optimized assembly implementations using the board or model called out for each chart (see [`bench/`](bench/README.md), [`bench/board/`](bench/board/README.md)). The C libraries are compiled with `-Os`.

### ChaCha20-Poly1305

**1.6-3.7x** fewer cycles than wolfSSL, the OpenSSL kernels, Monocypher and Mbed TLS for ChaCha20, and **2.0-2.7x** fewer for AEAD encryption.

<details>
<summary>📊 ChaCha20-Poly1305 performance and memory usage comparison</summary>

![Cortex-M0+ ChaCha20-Poly1305 Performance](bench/charts/chacha20poly1305/cycles_summary.svg)

![Cortex-M0+ ChaCha20-Poly1305 Memory Footprint](bench/charts/chacha20poly1305/size_summary.svg)

</details>

### BLAKE2s-256

**1.5-2.7x** fewer cycles than wolfSSL, the OpenSSL kernels and the BLAKE2 reference implementation.

<details>
<summary>📊 BLAKE2s-256 performance and memory usage comparison</summary>

![Cortex-M0+ BLAKE2s-256 Performance](bench/charts/blake2s/cycles_summary.svg)

![Cortex-M0+ BLAKE2s-256 Memory Footprint](bench/charts/blake2s/size_summary.svg)

</details>

### X25519

X25519 and Ed25519 share a half-delta variant of Bernstein and Yang’s safegcd inversion.

The X25519 chart uses a matched Cortex-M0+ cycle model, where 0.4.0 takes **4.01% fewer cycles** than Thomas Pornin’s assembly. The same shared-secret workload takes **4.76% fewer flash cycles** on one MSPM0L2228. [Model results](bench/curves.md#whole-call-cycle-model) · [Board results](bench/curves.md#mspm0l2228-measurements)

<details>
<summary>📊 X25519 performance and memory usage comparison</summary>

![Cortex-M0+ X25519 Performance](bench/charts/x25519/cycles_summary.svg)

![Cortex-M0+ X25519 Memory Footprint](bench/charts/x25519/size_summary.svg)

</details>

### Ed25519

The cycle and memory charts compare the compact and fast release builds with wolfSSL and Monocypher, including wolfSSL’s table-free `ED25519_SMALL` configuration. The cycle chart uses the Cortex-M0+ model. [Release-build board results](bench/curves.md#mspm0l2228-measurements)

<details>
<summary>📊 Ed25519 performance and memory usage comparison</summary>

![Cortex-M0+ Ed25519 Performance](bench/charts/ed25519/cycles_summary.svg)

![Cortex-M0+ Ed25519 Memory Footprint](bench/charts/ed25519/size_summary.svg)

</details>

## Use

Each primitive ships as its own release archive. Take the ones you need, the curve benchmark report, and `SHA256SUMS` from the [GitHub releases](https://github.com/WeGoToMars/m0-crypto-lib/releases):

| Asset | Release archive | `.text` | Max stack |
|---|---|---:|---:|
| ChaCha20, ChaCha20-Poly1305 | `m0crypto-chacha20poly1305-*.tar.gz` | 3,030 B | 176 B (ChaCha20), 320 B (AEAD) |
| BLAKE2s-256 | `m0crypto-blake2s-*.tar.gz` | 4,748 B | 160 B |
| X25519 | `m0crypto-x25519-*.tar.gz` | 9,722 B | 516 B |
| Ed25519 (compact and fast builds) | `m0crypto-ed25519-*.tar.gz` | 18,920 B / 29,672 B | 1,060 B (pubkey), 1,260 B (sign), 1,764 B (verify) |

0. Check the downloads:

   ```sh
   shasum -a 256 -c --ignore-missing SHA256SUMS    # Linux: sha256sum -c --ignore-missing SHA256SUMS
   ```

1. Unpack each archive into its own folder in your project:

   ```sh
   mkdir -p third_party/m0crypto-chacha20poly1305
   tar xzf m0crypto-chacha20poly1305-*.tar.gz --strip-components=1 -C third_party/m0crypto-chacha20poly1305
   ```

   The folder holds `include/m0crypto/*.h`, `lib/libm0crypto_chacha20poly1305.a`, `src/`, `LICENSE` and `MANIFEST.txt`, which records the build hashes and the proofs commit whose theorems state the claims. The Ed25519 archive holds two libraries, `libm0crypto_ed25519_compact.a` and `libm0crypto_ed25519_fast.a`: link one.

2. Link it. With CMake:

   ```cmake
   foreach(asset chacha20poly1305 blake2s x25519)    # the assets you unpacked
     add_library(m0crypto::${asset} STATIC IMPORTED)
     set_target_properties(m0crypto::${asset} PROPERTIES
       IMPORTED_LOCATION ${CMAKE_SOURCE_DIR}/third_party/m0crypto-${asset}/lib/libm0crypto_${asset}.a
       INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_SOURCE_DIR}/third_party/m0crypto-${asset}/include)
   endforeach()
   target_link_libraries(app PRIVATE m0crypto::chacha20poly1305)
   ```

   In another build system or IDE, add the `include/` folder to the include path and the `.a` file to the linker inputs. Build your firmware for Cortex-M0+ (`-mcpu=cortex-m0plus -mthumb`). The library needs no heap, static data, C library or relocation, so it runs from flash or SRAM.

3. Call it:

   ```c
   #include "m0crypto/chacha20poly1305.h"

   /* Encrypt in place: buf holds len bytes of plaintext, then the ciphertext. */
   m0c_chacha20poly1305_encrypt(buf, tag, buf, len, aad, aad_len, key, nonce);

   /* Decrypt in place: if the tag is wrong, buf is left unchanged. */
   if (m0c_chacha20poly1305_decrypt(buf, tag, buf, len, aad, aad_len, key, nonce) != M0C_OK) {
       /* reject the message */
   }
   ```

4. Follow the rules in each header. Leave the stack space listed above, do not let buffers partly overlap, never reuse a nonce with the same key, wipe the BLAKE2s context after use, and reject low-order X25519 points if your protocol requires it.

To assemble the code in your own build instead, use `src/m0crypto_ASSET_text.s` from the archive. Any ARM assembler (clang or GNU `as`) turns it into the same machine code. GNU `as` appends one Thumb NOP, which no call reaches, when the size is 2 mod 4.

## Build from source

```sh
tools/build_lib.sh            # all assets, or name them: tools/build_lib.sh x25519
```

The script requires clang/LLVM 23.1.4 on `PATH`, refuses any other version and writes `build/lib/ASSET/libm0crypto_ASSET.a` with its `MANIFEST.txt`. The proofs cover exactly this build: `text_sha256` in `MANIFEST.txt` must match the SHA-256 listed in [`proofs/README.md`](proofs/README.md#release-assets). The release archives contain the same build.

`tools/release.py` builds the release archives and checks them against the proofs. CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) builds the assets, runs the QEMU tests, builds the archives, runs `proofs/tools/check.sh` and `proofs/tools/comparator.sh`, and runs the three mutation scripts of `proofs/tools`.

## Test

```sh
tools/test_qemu.sh            # all assets, or name them
```

Builds a test image for each asset from its release source and runs it on QEMU's Cortex-M0 (QEMU 11.1.3) against RFC, Wycheproof, pyca/cryptography and `hashlib` vectors, including unaligned and overlapping buffers. The images that `proofs/tools/check.sh` single-steps must contain the release `.text`. It also checks callee-saved registers and stack depth, and for ChaCha20-Poly1305 and X25519 the cleared registers and stack bytes.

## Proofs and Scope

Lean 4 proofs in [`proofs/`](proofs/) cover the exact machine code of each release build. For every exported function they prove that it:

- **Is correct:** returns the result specified by RFC 8439, RFC 7693, RFC 7748 or RFC 8032 (for Ed25519 verification, the check described above), for any length, alignment and allowed buffer overlap.
- **Is memory-safe:** reads only its buffers, its code and its stack, writes only its buffers and its stack, stays within the stack size above, and restores SP and r4-r11.
- **Runs in constant time:** its instructions and memory addresses depend only on public inputs such as pointers and lengths. Ed25519 verification runs in variable time: its trace depends only on those inputs and the bytes of the signature, message and public key.
- **Leaves no secrets:** after a call that runs without interruption, no key, message or other secret stays on the stack it used or in r0-r3 and r12. For Ed25519 this covers key generation and signing; verification takes only public inputs and clears nothing. [`proofs/README.md`](proofs/README.md) lists which bytes and registers are zero.

Each header states the C caller contract and guarantees (conventions in [`docs/HEADERS.md`](docs/HEADERS.md)); [`proofs/README.md`](proofs/README.md) gives the machine-level preconditions, interrupt model and exact postconditions.

The proofs assume that the buffers are ordinary RAM that nothing else (such as DMA) writes during the call, that distinct addresses are distinct bytes (on the MSPM0L2228, reach SRAM through one of its three aliases), and that execution time depends only on the instructions and addresses, which the board tests in [`bench/board/`](bench/board/README.md) check for BLAKE2s and X25519. Theorem names and exact statements are in [`proofs/README.md`](proofs/README.md).

```sh
git clone --recurse-submodules https://github.com/WeGoToMars/m0-crypto-lib
proofs/tools/check.sh              # every asset; requires Lean v4.35.0 (elan), LLVM 23.1.4, QEMU 11.1.3
proofs/tools/check.sh blake2s      # one asset
```

`check.sh` rebuilds each object, checks its bytes against the proofs, builds the proofs, audits their axioms, checks the model's decoder against `llvm-objdump` and runs the QEMU tests. It compares the Lean model with QEMU after each instruction of whole ChaCha20-Poly1305 and BLAKE2s calls, of sampled windows of an X25519 call, and of test programs for the instruction forms Ed25519 adds.

> [!IMPORTANT]
> Physical side channels (power analysis, fault injection) are out of scope. Callers keep nonces unique per key, reject low-order X25519 points where their protocol requires it, and wipe the BLAKE2s context.

## Research references

### Arithmetic and implementation methods

- **Edwards group arithmetic.** The implementation uses the extended-coordinate formulas of Hisil et al. The proof of completeness follows the argument of Bernstein and Lange. [Bernstein and Lange, *Faster addition and doubling on elliptic curves* (2007), Theorem 3.3](https://cr.yp.to/newelliptic/newelliptic-20070906.pdf) · [Hisil et al., *Twisted Edwards Curves Revisited* (2008)](https://eprint.iacr.org/2008/522)
- **Scalar and field arithmetic.** Ed25519 verification uses width-w nonadjacent form for scalar recoding. Reduction modulo the subgroup order uses Barrett’s method as stated in Algorithm 14.42 of the Handbook of Applied Cryptography. Multiplication in the Curve25519 field uses the Karatsuba–Ofman decomposition. [Muir and Stinson, *Minimality and Other Properties of the Width-w Nonadjacent Form* (2006)](https://doi.org/10.1090/S0025-5718-05-01769-2) · [Barrett (CRYPTO ’86)](https://doi.org/10.1007/3-540-47721-7_24) · [Menezes et al., *Handbook of Applied Cryptography*, ch. 14](https://cacr.uwaterloo.ca/hac/about/chap14.pdf) · [Karatsuba and Ofman (1962)](https://www.mathnet.ru/eng/dan26729)
- **Shared field inversion.** Both curve implementations use half-delta divsteps. Bernstein and Yang introduced divsteps for constant-time modular inversion. Wuille developed the half-delta recurrence and convex-hull bounds. The pinned `uncompute` development provides a Lean reference for the recurrence and certificate construction. [Bernstein and Yang, *Fast constant-time gcd computation and modular inversion* (2019), §§8–12](https://gcd.cr.yp.to/safegcd-20190413.pdf) · [Wuille, *Bounds on divsteps iterations in safegcd*](https://github.com/sipa/safegcd-bounds) · [`uncompute` half-delta proof notes](https://github.com/andigu/uncompute/blob/64b5a13aa249f1360846657392e6c66817b26d0f/lean/divsteps/README.md)

## License

Original code is MIT licensed. Test-vector provenance and third-party license notices are documented in [THIRD_PARTY.md](THIRD_PARTY.md).
