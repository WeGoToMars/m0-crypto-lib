# Curve25519 safegcd proofs

The workspaces use Lean 4.35.0. Initialize the proof submodule and run the
checks from the library checkout.

```sh
git submodule update --init proofs
bench/safegcd/check.sh
```

Both proof workspaces use only the pinned Lean toolchain and repository sources.
The check assembles the four leaf routines for ARMv6-M and compares their
bytes against the Lean fixtures. It builds both proof workspaces, audits the
claims, and checks the linked instructions of the three generated candidates.
`CLANG`, `LLVM_OBJCOPY`, and `LLVM_NM` can override the tool executables.

## Results

- **Termination.** `curve25519_terminates` proves that the integer half-delta
  recurrence seeded with `(1, 2²⁵⁵ - 19, g)` has `g = 0` after 602 steps for
  every canonical input, including zero. The recurrence continues for the
  fixed schedule after reaching zero. The recurrence and convex bounds use
  the [uncompute development](https://github.com/andigu/uncompute/blob/64b5a13aa249f1360846657392e6c66817b26d0f/lean/divsteps/README.md)
  as a reference. The pilot bounds only visits to counter 1 with 16 absolute
  support directions. Lean checks 384 short return-map endpoints using
  integer arithmetic. The invariant clears the denominator in the geometric
  bound, so the same integer arithmetic covers longer returns.
- **Shared modular row.** `row_correct` proves `2¹⁴ · result = aX + bY + tp`
  for `p = 2²⁵⁵ - 19` and `t = (2587 · (aX + bY)) mod 2¹⁴`. The bound
  `|a| + |b| ≤ 2¹⁴` and the limb bounds in `Args` imply the accumulator
  is signed-32 at each arithmetic shift and the carries lie in
  `[-24576, 24576]`. The correction is `-19t` in column 0 and `32768t`
  in column 15. Each aligned vector occupies 68 bytes. Output may exactly
  alias either or both inputs, or be disjoint from each independently.
  The one-column store delay preserves unread inputs. The trace records
  instruction addresses, width and addresses of data accesses, and the
  return target. It depends only on the public pointers, code base and
  return address. The row preserves SP and writes only output bytes.

`loaded_matches` transfers the row proof to the release model's ordinary
instruction fetch with the loaded code disjoint from the output. The pilot
models the single additional instruction `BX r12` locally, including its
Thumb-state bit check. The trace result concerns the ARMv6-M execution model.
Timing on hardware additionally depends on instruction and memory latency.

## Batch and leaf results

- `one_matrix` proves exact division and the matrix row bounds for each
  14-step update. `batch_valid` proves that both folded field representatives
  preserve the modular invariants.
- `inverse_reduced_power` proves equivalence to field exponentiation for
  the integer algorithm, including input zero.
- `matrix_at`, `row_at_quotient`, and `fold_at_value` prove the leaf
  functions using the release Thumb execution model, with code offsets as
  parameters. The check tests those instruction layouts at the actual offsets
  used by X25519 and by both Ed25519 candidates.
- `run_batch` covers a full matrix call and its four row updates, including the
  rotation of the physical buffers. `forty_three` composes the three batch
  sites and the public counter branches from an initialized frame through the
  final batch. The check covers the assembled loop control in all three
  candidates.

## Whole-call cycle model

These measurements use the Cortex-M0+ SRAM-store cycle model in
`bench/armv6m.py`. The pre-safegcd development baseline is library commit `b91308df1eb6`. The runner
enters each linked Thumb routine directly and checks its return and output. All X25519 runs use the same RFC 7748
Alice-private/Bob-public exchange, aligned, disjoint buffers, the same initial
SP, and the same instruction-cost model. Pornin's assembly is pinned in
`bench/sources.lock.json` and linked with the benchmark runtime. Ed25519 uses
the seed from `bench/reference.py` and a 64-byte counting message for signing
and verification. The figures are modeled cycles. Stack is the maximum SP
descent during the call.

| Build and call | 0.4.0 cycles | safegcd/refactor cycles | Stack (bytes), both |
| --- | ---: | ---: | ---: |
| X25519 shared secret | 3,453,753 | 3,268,318 | 516 |
| Ed25519 compact pubkey | 1,414,162 | 1,228,286 | 1,060 |
| Ed25519 compact sign | 1,497,823 | 1,311,947 | 1,260 |
| Ed25519 fast pubkey | 1,157,934 | 972,058 | 1,060 |
| Ed25519 fast sign | 1,241,595 | 1,055,719 | 1,260 |
| Ed25519 verify, both builds | 4,261,062 | 4,061,238 | 1,764 |

Pornin's whole call uses 3,404,798 modeled cycles and 640 bytes of stack.
The safegcd X25519 call uses 5.37% fewer cycles than 0.4.0 and 4.01% fewer
than Pornin's pinned build. Ed25519 encode-and-compare with early R rejection
uses 4.69% fewer cycles for the measured valid signature.

| Asset | 0.4.0 .text (bytes) | safegcd/refactor .text (bytes) |
| --- | ---: | ---: |
| X25519 | 7,022 | 9,722 |
| Ed25519 compact | 15,876 | 18,920 |
| Ed25519 fast | 26,628 | 29,672 |

The invalid-R case uses the noncanonical encoding `y = p` with a valid public
key. The refactor rejects it in 294,371 cycles, versus 294,349 in 0.4.0.
A canonical off-curve encoding (`y = 2`, sign bit clear) reaches the final
comparison. In the compact build that case takes 4,037,409 cycles, versus
584,626 in 0.4.0. Both versions reject both invalid signatures.

## Original pilot receipt

Clean pilot builds on arm64 macOS, with the pinned Mathlib dependencies
already built. Peak RSS is the maximum resident set size reported by
`/usr/bin/time -l lake build`.

| Workspace | Build time | Peak RSS |
| --- | ---: | ---: |
| Termination | 9.82 s | 0.97 GiB |
| Modular row | 14.84 s | 1.91 GiB |

The complete check passed, including 14 axiom reports. All named results
depend only on subsets of `propext`, `Classical.choice`, and `Quot.sound`.
For a failed termination inequality, `shortFailure`, `seedFailure`, and
`longFailure` identify the first failing direction and, for a short return,
the excursion length parameter. A row decoding mismatch can be located
with `M0Crypto.Thumb.seqAtFailure bytes 0 body`.

The standalone `row.S` fixture uses macros to express the existing schedule.
All 544 assembled bytes match the shared sparse row in the X25519, compact
Ed25519 and fast Ed25519 prototypes. The section SHA-256 is
`7467c0f45231be00f0bf1f990323464ccfe3788cd202c6fcb04ffabd0af0423e`.
No instruction changes were needed.

The current audit also checks the complete shared inversion and its public
trace against the three candidate instruction streams. The release checks
rebuild the library objects and verify the call-site proofs against the
artifact modules extracted from those bytes.

```sh
proofs/tools/check.sh x25519 ed25519
proofs/tools/comparator.sh x25519 ed25519
```

On arm64 macOS, the rerun of `bench/safegcd/check.sh` passed in 110.96 s
with a maximum resident set size of 3.31 GiB.

The Ed25519 gate passed 10,066 native model cases, the QEMU vector and
interrupt tests for both builds, and the statement and axiom checks. The
final run on arm64 macOS took 226.03 s, including a 38 s incremental Lean
build. The gate's maximum resident set size was 2.88 GiB.
