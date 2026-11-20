# Curve benchmarks for m0-crypto 0.4.0

## Whole-call cycle model

The Cortex-M0+ model charges one additional cycle per store transfer.
The runner calls each linked Thumb routine directly and checks its output
or verdict. Buffers are aligned and disjoint. X25519 uses the RFC 7748
Alice-private/Bob-public exchange. Ed25519 uses the benchmark seed and a
64-byte counting message for signing and verification. Stack is the maximum
SP descent. The benchmark source lock pins Pornin’s X25519 assembly.

| Build and call | Modeled cycles | Stack (bytes) | Library .text (bytes) |
| --- | ---: | ---: | ---: |
| X25519 shared secret | 3,268,318 | 516 | 9,722 |
| Pornin X25519 shared secret | 3,404,798 | 640 | 8,850 |
| Ed25519 compact pubkey | 1,228,286 | 1,060 | 18,920 |
| Ed25519 compact sign | 1,311,947 | 1,260 | 18,920 |
| Ed25519 fast pubkey | 972,058 | 1,060 | 29,672 |
| Ed25519 fast sign | 1,055,719 | 1,260 | 29,672 |
| Ed25519 verify, both builds | 4,061,238 | 1,764 | 18,920 / 29,672 |

Pornin’s code size excludes the shared runtime. With a valid public key,
the compact Ed25519 build rejected a noncanonical R encoding in 294,371
modeled cycles and a canonical off-curve R encoding in 4,037,409 cycles.

## MSPM0L2228 measurements

Five identical SysTick samples per operation on one MSPM0L2228, with the
fixed call overhead subtracted. These are direct calls with aligned,
disjoint buffers in SRAM and the same workloads as the model above.
Ed25519 signing and valid verification use a 64-byte message.

| Build and call | Flash cycles | SRAM cycles |
| --- | ---: | ---: |
| X25519 0.4.0 shared secret | 3,293,036 | 3,268,315 |
| Pornin X25519 shared secret | 3,457,482 | 3,404,795 |
| Ed25519 compact pubkey | 1,257,367 | 1,228,283 |
| Ed25519 compact sign | 1,343,624 | 1,311,944 |
| Ed25519 fast pubkey | 999,039 | 972,055 |
| Ed25519 fast sign | 1,085,296 | 1,055,716 |
| Ed25519 verify, both builds | 4,104,718 | 4,061,235 |
