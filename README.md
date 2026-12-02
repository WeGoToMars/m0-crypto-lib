# m0-crypto

Optimized ARMv6-M assembly implementations of cryptographic primitives for Cortex-M0+ with formal verification in Lean 4.

The library provides:

| Algorithm | Function | Header | Standard |
|---|---|---|---|
| [ChaCha20](https://en.wikipedia.org/wiki/ChaCha20-Poly1305) | `m0c_chacha20_xor` | [`chacha20.h`](include/m0crypto/chacha20.h) | [RFC 8439 §2.4](https://www.rfc-editor.org/rfc/rfc8439#section-2.4) |
| [ChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305) | `m0c_chacha20poly1305_encrypt` / `_decrypt` | [`chacha20poly1305.h`](include/m0crypto/chacha20poly1305.h) | [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439#section-2.8) |
| [BLAKE2s-256](https://en.wikipedia.org/wiki/BLAKE_(hash_function)#BLAKE2) | `m0c_blake2s_init` / `_update` / `_final` | [`blake2s.h`](include/m0crypto/blake2s.h) | [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) |
| [X25519](https://en.wikipedia.org/wiki/Curve25519) | `m0c_x25519` | [`x25519.h`](include/m0crypto/x25519.h) | [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748#section-5) |
| [Ed25519](https://en.wikipedia.org/wiki/EdDSA#Ed25519) | `m0c_ed25519_pubkey` / `_sign` / `_verify` | [`ed25519.h`](include/m0crypto/ed25519.h) | [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032#section-5.1) |

The headers document the buffer, aliasing and alignment rules. In short:

- **ChaCha20-Poly1305:** works in place. Decryption writes output only on successful authentication and leaves `out` unchanged on failure.
- **BLAKE2s-256:** `init`, `update`, `final` on a caller-held 112-byte context, which `final` zeroes.
- **X25519:** `m0c_x25519(out, scalar, point)` per RFC 7748, with any alignment or overlap. It does not reject low-order points.
- **Ed25519:** `pubkey`, `sign` and `verify` per RFC 8032, with any alignment or overlap. The 64-byte secret key is `seed || pk` from `m0c_ed25519_pubkey`, as in libsodium. Link the `compact` or the `fast` build. The `fast` build speeds up key generation and signing with precomputed tables that take more flash.

## Performance

The charts compare m0-crypto with portable C libraries and other assembly implementations. Board measurements use a [TI MSPM0L2228](https://www.ti.com/product/MSPM0L2228) (Cortex-M0+, single-cycle multiplier). The curve charts use a Cortex-M0+ cycle model. The C libraries are compiled with `-Os`. Details are in [`bench/`](bench/README.md) and [`bench/board/`](bench/board/README.md).

### ChaCha20-Poly1305

On the MSPM0L2228, wolfSSL, the OpenSSL kernels, Monocypher and Mbed TLS used **1.6–3.8×** as many cycles as m0-crypto for ChaCha20 and **2.0–2.7×** as many for AEAD encryption.

<details>
<summary>📊 ChaCha20-Poly1305 performance and memory usage comparison</summary>

![Cortex-M0+ ChaCha20-Poly1305 Performance](bench/charts/chacha20poly1305/cycles_summary.svg)

![Cortex-M0+ ChaCha20-Poly1305 Memory Footprint](bench/charts/chacha20poly1305/size_summary.svg)

</details>

### BLAKE2s-256

On the MSPM0L2228, wolfSSL, the OpenSSL kernels and the BLAKE2 reference implementation used **1.5–2.6×** as many cycles as m0-crypto.

<details>
<summary>📊 BLAKE2s-256 performance and memory usage comparison</summary>

![Cortex-M0+ BLAKE2s-256 Performance](bench/charts/blake2s/cycles_summary.svg)

![Cortex-M0+ BLAKE2s-256 Memory Footprint](bench/charts/blake2s/size_summary.svg)

</details>

### X25519

In the Cortex-M0+ cycle model, the X25519 shared secret takes **4.01% fewer cycles** than Thomas Pornin’s assembly. Running from flash on an MSPM0L2228, it takes **4.76% fewer cycles**. [Model results](bench/curves.md#whole-call-cycle-model) · [Board results](bench/curves.md#mspm0l2228-measurements)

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

Each primitive ships as its own release archive. Take the ones you need and `SHA256SUMS` from the [GitHub releases](https://github.com/WeGoToMars/m0-crypto-lib/releases):

| Asset | Release archive | `.text` | Max stack |
|---|---|---:|---:|
| ChaCha20, ChaCha20-Poly1305 | `m0crypto-chacha20poly1305-*.tar.gz` | 3,030 B | 176 B (ChaCha20), 320 B (AEAD) |
| BLAKE2s-256 | `m0crypto-blake2s-*.tar.gz` | 4,764 B | 160 B |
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

   The folder holds `include/m0crypto/*.h`, `lib/libm0crypto_chacha20poly1305.a`, `src/`, `LICENSE` and `MANIFEST.txt`, which records the build hashes and the proofs commit. The Ed25519 archive holds two libraries, `libm0crypto_ed25519_compact.a` and `libm0crypto_ed25519_fast.a`: link one.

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

4. Follow the rules in each header. In particular:
   - Reserve the stack space listed above.
   - For ChaCha20 and AEAD, use identical or disjoint input and output ranges, and never reuse a nonce with the same key.
   - Wipe a BLAKE2s context you abandon before `final`.
   - Reject low-order X25519 points if your protocol requires it.

To assemble the code in your own build instead, use the archive's `src/*_text.s` file. Clang and GNU `as` turn it into the same machine code, except that GNU `as` appends one unreachable 2-byte NOP when the size is 2 mod 4.

## Build from source

```sh
tools/build_lib.sh            # all assets, or name them: tools/build_lib.sh x25519
```

The script requires clang/LLVM 23.1.4 on `PATH`. It writes each library and its `MANIFEST.txt` to `build/lib/ASSET/`, and the two Ed25519 builds to `build/lib/ed25519/compact/` and `build/lib/ed25519/fast/`. The proofs cover exactly this build: `text_sha256` in `MANIFEST.txt` must match the SHA-256 listed in [`proofs/README.md`](proofs/README.md#release-assets). The release archives contain the same build.

`tools/release.py` builds the release archives and checks them against the proofs. CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) builds the assets and archives, runs the QEMU tests and checks the proofs of every asset.

## Test

```sh
tools/test_qemu.sh            # all assets, or name them
```

Builds a test image for each asset from its release source and runs it on QEMU's Cortex-M0 (QEMU 11.1.3) against RFC, Wycheproof, pyca/cryptography and `hashlib` vectors, with unaligned and overlapping buffers and with interrupts during the calls. The tests also check the callee-saved registers, the stack depth, and the registers, flags and memory each function clears.

## Proofs and Scope

Lean 4 proofs in [`proofs/`](proofs/) cover the exact machine code of each release build. For every exported function they prove that it:

- **Is correct:** returns the result specified by RFC 8439, RFC 7693, RFC 7748 or RFC 8032 (for Ed25519 verification, the check described in [`ed25519.h`](include/m0crypto/ed25519.h)), for any length, alignment and allowed buffer overlap.
- **Is memory-safe:** reads only its buffers, its code and its stack, writes only its buffers and its stack, stays within the stack size above, and restores the stack pointer and the callee-saved registers.
- **Runs in constant time:** its instructions and memory addresses depend only on public inputs such as pointers and lengths, and for decryption on whether the tag matched. Ed25519 verification runs in variable time, so its signature, message and public key must be public.
- **Leaves no secrets:** before it returns, every function that handles secret inputs clears the secret values it computed from its registers and its stack. Decryption still reports whether the tag matched. Copies that the processor saves when an interrupt arrives are not cleared.
- **Handles interrupts:** an interrupted call returns the same result when the handlers follow the rules in the header.

Each header states the C caller contract and these guarantees. [`proofs/README.md`](proofs/README.md) gives the theorem names and the exact state each function returns.

The proofs assume that the buffers are ordinary RAM that nothing else, such as DMA, writes during the call, and that each byte has one address. On the MSPM0L2228, reach SRAM through one of its three aliases. They also assume that execution time depends only on the instructions and addresses, which the board tests in [`bench/board/`](bench/board/README.md) check for BLAKE2s and X25519.

```sh
git clone --recurse-submodules https://github.com/WeGoToMars/m0-crypto-lib
proofs/tools/check.sh              # every asset; requires Lean v4.35.0 (elan), LLVM 23.1.4, QEMU 11.1.3
proofs/tools/check.sh blake2s      # one asset
```

`check.sh` rebuilds each object, checks its bytes against the proofs, builds the proofs and runs the QEMU tests. [`proofs/README.md`](proofs/README.md) describes each step.

## Research references

### Arithmetic and implementation methods

- **Edwards group arithmetic.** The implementation uses the extended-coordinate formulas of Hisil et al. The proof of completeness follows the argument of Bernstein and Lange. [Bernstein and Lange, *Faster addition and doubling on elliptic curves* (2007), Theorem 3.3](https://cr.yp.to/newelliptic/newelliptic-20070906.pdf) · [Hisil et al., *Twisted Edwards Curves Revisited* (2008)](https://eprint.iacr.org/2008/522)
- **Scalar and field arithmetic.** Ed25519 verification uses width-w nonadjacent form for scalar recoding. Reduction modulo the subgroup order uses Barrett’s method as stated in Algorithm 14.42 of the Handbook of Applied Cryptography. Multiplication in the Curve25519 field uses the Karatsuba–Ofman decomposition. [Muir and Stinson, *Minimality and Other Properties of the Width-w Nonadjacent Form* (2006)](https://doi.org/10.1090/S0025-5718-05-01769-2) · [Barrett (CRYPTO ’86)](https://doi.org/10.1007/3-540-47721-7_24) · [Menezes et al., *Handbook of Applied Cryptography*, ch. 14](https://cacr.uwaterloo.ca/hac/about/chap14.pdf) · [Karatsuba and Ofman (1962)](https://www.mathnet.ru/eng/dan26729)
- **Shared field inversion.** Both curve implementations use half-delta divsteps. Bernstein and Yang introduced divsteps for constant-time modular inversion. Wuille developed the half-delta recurrence and convex-hull bounds. [Bernstein and Yang, *Fast constant-time gcd computation and modular inversion* (2019), §§8–12](https://gcd.cr.yp.to/safegcd-20190413.pdf) · [Wuille, *Bounds on divsteps iterations in safegcd*](https://github.com/sipa/safegcd-bounds)

## License

Original code is MIT licensed. Test-vector provenance and third-party license notices are documented in [THIRD_PARTY.md](THIRD_PARTY.md).
