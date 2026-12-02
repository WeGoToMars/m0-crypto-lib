# Changelog

## 0.5.0

- Every function that handles secret inputs returns no secret it computed in its flags, r0 or LR. X25519 and both Ed25519 builds keep their code size.
- `m0c_blake2s_final` zeroes all 112 bytes of the context. The BLAKE2s object grows by 16 bytes to 4,764 bytes of `.text`.
- Lean proves that every signature `m0c_ed25519_verify` accepts also passes RFC 8032's cofactored check.

## 0.4.0

- Adds Ed25519 (RFC 8032) public-key generation, signing and verification. The compact build uses 18,920 bytes of `.text` and the fast build uses 29,672 bytes. They share a header and one release archive. Maximum entry stack is 1,060 bytes for key generation, 1,260 for signing and 1,764 for verification.
- Lean checks correctness, memory access, stack bounds and the interrupt guarantees for both Ed25519 builds. Key generation and signing run in constant time and clear their secret state. Verification runs in variable time over public inputs.
- X25519 and both Ed25519 builds share one safegcd inversion, proved for every input including zero. The X25519 object uses 9,722 bytes of `.text` and 516 bytes of stack.
- ChaCha20-Poly1305 and BLAKE2s retain their 0.3.3 machine code.
- CI checks each asset in its own job. The release checks run both Ed25519 builds on QEMU with RFC 8032 vectors and interrupts.

## 0.3.3

- Same machine code as 0.3.2.
- When ChaCha20 or AEAD decryption rejects an interrupted call, `out` stays unchanged, as on an uninterrupted call.
- The headers state the C caller contract and the proved guarantees in plain C terms.
- CI pins its GitHub actions to commit SHAs and the Lean toolchain manager (elan) to a release archive and its SHA-256.
- Each archive's `MANIFEST.txt` names the proofs commit that states its claims.

## 0.3.2

- Same machine code as 0.3.1.
- CI fixes: the toolchain installs every tool the scripts use, and the proof checks no longer depend on which linker build wrote an ELF file.

## 0.3.1

- Same machine code as 0.3.0: every asset keeps its `.text` and SHA-256.
- `m0crypto/status.h` is removed. `chacha20.h` and `x25519.h` define `M0C_OK` themselves, so no two archives contain the same file.
- Proved: no key, message or other secret is left on the stack or in scratch registers when a function returns.
- Proved: an interrupted call returns the same result when the handlers follow the rules in the header.
- New release archive per asset, with the prebuilt library, its headers and an assembly file that any ARM assembler turns into the same verified machine code.
- New tests: ChaCha20 at the 2^32 block-counter limit, and every function under interrupts on QEMU.
- CI on GitHub Actions.

## 0.3.0

- Adds unkeyed BLAKE2s-256 (RFC 7693): `m0c_blake2s_init`, `m0c_blake2s_update`, `m0c_blake2s_final` (`include/m0crypto/blake2s.h`). 112-byte caller context; stack 160 bytes.
- Adds X25519 (RFC 7748): `m0c_x25519(out, scalar, point)` (`include/m0crypto/x25519.h`). Stack 516 bytes; no low-order-point check.
- Each primitive is its own release asset, built and checked independently.
- Proofs: correctness, constant time, read bounds and stack bounds for every exported function of all three assets (`proofs/README.md`).
- The Poly1305 entry points are no longer exported. They never had a public header.
- Headers list the preconditions the proofs assume and say which clearing is proved.
- Benchmarks of all three assets and their comparators, in the cycle model and on an MSPM0L2228 board (`bench/`, `bench/board/`).

## 0.2.0

- Proofs: constant time, read bounds and stack bounds for all three functions (`proofs/README.md`).
- Release object unchanged: `.text` 3,030 bytes, SHA-256 `b85f137f8356ea1d290578ce03616b3e00cff08aac7cc1104b3e9fdadfc990d3`.
- Build: `tools/build_lib.sh` takes no arguments and writes to `build/lib/` (0.1.0: `tools/build_lib.sh speed`, `build/lib/speed/`).

## 0.1.0

- `m0c_chacha20_xor`, `m0c_chacha20poly1305_encrypt` and `_decrypt` (RFC 8439).
- Release object `.text`: 3,030 bytes, SHA-256 `b85f137f8356ea1d290578ce03616b3e00cff08aac7cc1104b3e9fdadfc990d3`.
- Functional-correctness proofs in `proofs/` (Lean 4).
- Pinned cycle comparison for m0-crypto, wolfSSL, Monocypher and OpenSSL kernels.
