# Changelog

## Unreleased

- Every function that handles secret inputs returns no secret it computed in its flags, r0 or LR. They are fixed or depend only on public values and decryption's verdict, and `m0c_blake2s_init` keeps the caller's C and V flags. X25519 and both Ed25519 builds keep their code size.
- `m0c_blake2s_final` zeroes all 112 bytes of the context. The BLAKE2s object grows by 16 bytes to 4,764 bytes of `.text`.
- The decryption proofs cover more tag placements, and every call they covered before.
- Lean proves that every signature `m0c_ed25519_verify` accepts also passes RFC 8032's cofactored check.
- CI tests the proofs against deliberate errors. For each error in the BLAKE2s or ChaCha20 code, Lean's kernel checks a refutation of the named claim at the changed bytes. For each error in the specifications of the four assets, a test vector from an independent source must fail.

## 0.4.0

- Adds Ed25519 (RFC 8032) public-key generation, signing and verification. The compact build uses 18,920 bytes of `.text` and the fast build uses 29,672 bytes. They share a header and one release archive. Maximum entry stack is 1,060 bytes for key generation, 1,260 for signing and 1,764 for verification.
- Lean checks correctness, memory access and stack bounds, and the interrupt guarantees for both Ed25519 builds. Key generation and signing have secret-independent traces and clear their secret state. Verification runs in variable time over public inputs.
- X25519 and both Ed25519 builds use shared safegcd inversion. Lean checks the fixed 602-step schedule and the linked Thumb bytes, including input zero. The X25519 object uses 9,722 bytes of `.text` and 516 bytes of stack.
- ChaCha20-Poly1305 and BLAKE2s retain their 0.3.3 machine code.
- CI builds and checks each proof asset in its own job and replays the claims with Lean’s kernel. The release checks include both Ed25519 builds on QEMU with RFC 8032 vectors and interrupts.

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
- Each primitive is its own release asset, built and checked independently.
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
