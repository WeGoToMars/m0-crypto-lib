# Changelog

## Unreleased

- X25519 and both Ed25519 builds use shared safegcd inversion. The Lean proofs cover the fixed 602-step schedule and the linked Thumb bytes, including input zero.
- Ed25519 verification compares the computed canonical R encoding with the original signature bytes. An early check rejects noncanonical encodings of y and the forbidden sign bit when y is ±1. The cofactorless verification contract is unchanged.
- The matched Cortex-M0+ model reports 5.37% fewer cycles for X25519 and 4.69% fewer for the measured valid Ed25519 verification, with the same entry stack bounds. [Cycle, flash and stack results](bench/safegcd/README.md#whole-call-cycle-model)

## 0.4.0

- Adds Ed25519 (RFC 8032): `m0c_ed25519_pubkey`, `m0c_ed25519_sign`, `m0c_ed25519_verify` (`include/m0crypto/ed25519.h`), in a compact build (15,876 bytes of `.text`) and a fast build (26,628 bytes) that share the header and one release archive. Stack 1,060, 1,260 and 1,764 bytes.
- Proved for both builds: correctness, read and stack bounds, interrupted calls, and constant time for pubkey and sign, which leave no secrets on the stack. Verify takes only public inputs and runs in variable time.
- Same machine code for ChaCha20-Poly1305, BLAKE2s and X25519.
- New tests and benchmarks: both Ed25519 builds on QEMU with RFC 8032 vectors and interrupts, and the cycle model against wolfSSL and Monocypher.

## 0.3.3

- Same machine code as 0.3.2.
- The proof model rejects a conditional branch to the next instruction, because a trace cannot show whether it was taken. No release object contains one.
- The interrupted-call theorems of ChaCha20 and AEAD decryption also keep `out` on a call they reject.
- The headers state the C caller contract and the proved guarantees in plain C terms, and the proofs repository gives the exact machine-level conditions.
- Stricter release checks: QEMU must execute exactly the instructions a call can execute, every internal `bl` returns to a listed instruction, and release objects hold only Thumb functions in `.text`.
- CI pins its GitHub actions to commit SHAs and the Lean toolchain manager (elan) to a release archive and its SHA-256.
- Each archive's `MANIFEST.txt` names the proofs commit that states its claims.
- CI tests the constant-time proofs against deliberate timing leaks, and the mutation checks report crashes and timeouts as errors.

## 0.3.2

- Same machine code as 0.3.1.
- The proofs build without warnings, and a new warning fails the build.
- CI fixes: the toolchain installs every tool the scripts use, and the proof checks no longer depend on which linker build wrote an ELF file.

## 0.3.1

- Same machine code as 0.3.0: every asset keeps its `.text` and SHA-256.
- `m0crypto/status.h` is removed. `chacha20.h` and `x25519.h` define `M0C_OK` themselves, so no two archives contain the same file.
- Proved: no key, message or other secret is left on the stack or in scratch registers when a function returns.
- Proved: an interrupted call returns the same result, as long as the handlers restore all registers and leave the call's memory alone apart from their own stack frame. The headers give the exact conditions.
- New release archive per asset, with the prebuilt library, its headers and an assembly file that any ARM assembler turns into the same verified machine code.
- New tests: ChaCha20 at the 2^32 block-counter limit, and every function under interrupts on QEMU.
- CI on GitHub Actions.

## 0.3.0

- Adds unkeyed BLAKE2s-256 (RFC 7693): `m0c_blake2s_init`, `m0c_blake2s_update`, `m0c_blake2s_final` (`include/m0crypto/blake2s.h`). 112-byte caller context; stack 160 bytes.
- Adds X25519 (RFC 7748): `m0c_x25519(out, scalar, point)` (`include/m0crypto/x25519.h`). Stack 516 bytes; no low-order-point check.
- Each primitive is its own release asset, built and checked on its own (`tools/build_lib.sh [ASSET...]`, `proofs/tools/check.sh [ASSET...]`):

  | Asset | `.text` | SHA-256 of `.text` |
  |---|---|---|
  | ChaCha20-Poly1305 | 3,030 | `b85f137f8356ea1d290578ce03616b3e00cff08aac7cc1104b3e9fdadfc990d3` |
  | BLAKE2s-256 | 4,748 | `baf869bf5a30e81fc79956d2d61fde332555816d1cc0b0b0daede80a3dd4c68b` |
  | X25519 | 7,022 | `bb9c315f5a91a6fb35f81859c1c7562a8e084efef1bddfef2ef949dbd37fec94` |

  The ChaCha20-Poly1305 bytes are those of 0.2.0.
- Proofs: functional correctness, constant-time traces, read bounds and stack bounds for every exported function of all three assets, under one claim policy (`proofs/README.md`; review guide `proofs/docs/REVIEW.md`).
- The Poly1305 entry points are no longer exported. They never had a public header.
- Headers list the preconditions the proofs assume and say which clearing is proved.
- Benchmarks of all three assets and their comparators, in the cycle model and on an MSPM0L2228 board (`bench/`, `bench/board/`).

## 0.2.0

- Proofs: secret-independent instruction and address traces, read-address bounds and per-instruction stack-pointer bounds for all three functions (`proofs/README.md`).
- Release object unchanged: `.text` 3,030 bytes, SHA-256 `b85f137f8356ea1d290578ce03616b3e00cff08aac7cc1104b3e9fdadfc990d3`.
- Proofs: Lean modules, namespaces and theorem names follow one naming convention (see `proofs/README.md`, section Naming).
- Build: `tools/build_lib.sh` takes no arguments and writes to `build/lib/` (0.1.0: `tools/build_lib.sh speed`, `build/lib/speed/`).
- Proofs: `proofs/tools/check.sh` also runs the Lean specification on the RFC 8439, Wycheproof and pyca/cryptography vectors, and compares the machine model with QEMU after every instruction of sampled calls.

## 0.1.0

- `m0c_chacha20_xor`, `m0c_chacha20poly1305_encrypt` and `_decrypt` (RFC 8439).
- Release object `.text`: 3,030 bytes, SHA-256 `b85f137f8356ea1d290578ce03616b3e00cff08aac7cc1104b3e9fdadfc990d3`.
- Functional-correctness proofs in `proofs/` (Lean 4).
- Release checks enforce the audited theorem-statement baseline.
- Pinned cycle comparison for m0-crypto, wolfSSL, Monocypher and OpenSSL kernels.
