#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["unicorn==2.1.4", "capstone==5.0.9", "pyelftools==0.32"]
# ///
"""Check one primitive's benchmark calls and report Cortex-M0+ cycle estimates.

Run from the library root: uv run --no-project bench/count.py PRIMITIVE
(PRIMITIVE: chacha20poly1305, blake2s, x25519 or ed25519; build it first with bench/build.py)
"""

import argparse
import csv
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path

import capstone
import unicorn

from armv6m import CallResult, Counts, OUTPUT_SENTINEL, Runner
from chart import CODE_SIZES, HEAP_BYTES, M0C_STACK_BOUNDS, NAMES, count_charts
from reference import (
    ALICE_PRIVATE,
    BOB_PUBLIC,
    ED25519_SEED,
    blake2s,
    chacha,
    check_blake2s_vector,
    check_ed25519_vectors,
    check_rfc_vector,
    check_x25519_vectors,
    clamp_scalar,
    ed25519_public,
    ed25519_sign,
    ed25519_verify,
    tag_for,
    x25519,
)

ROOT = Path(__file__).resolve().parents[1]
CHACHA_IMPLEMENTATIONS = ("m0c", "wolf", "mono", "ossl", "mbed")
CHACHA_OPERATIONS = ("chacha", "encrypt", "decrypt", "reject")
BLAKE2S_IMPLEMENTATIONS = ("m0c", "wolf", "ref", "ossl")
BLAKE2S_OPERATIONS = ("hash", "stream")
X25519_IMPLEMENTATIONS = ("m0c", "wolf", "pornin", "mono", "ossl", "mbed")
X25519_INSTRUCTION_LIMIT = 200_000_000
# m0c and m0cf: the compact and fast builds of the release asset.
ED25519_IMPLEMENTATIONS = ("m0c", "m0cf", "wolf", "mono")
ED25519_INSTRUCTION_LIMIT = 100_000_000
# Proved stack bound of each m0-crypto Ed25519 entry (stackBytes in Ed25519Contract.lean).
ED25519_STACK_BOUNDS = {"public": 1060, "sign": 1260, "verify": 1764, "reject": 1764}


@dataclass(frozen=True)
class Workload:
    key: bytes
    nonce: bytes
    aad: bytes
    plaintext: bytes
    ciphertext: bytes
    tag: bytes
    # PSA's ChaCha20 stream cipher (Mbed TLS) starts at block counter 0.
    stream_counter0: bytes

    @classmethod
    def create(cls, length: int, aad_length: int) -> "Workload":
        key = bytes(range(32))
        nonce = bytes(range(12))
        aad = bytes(range(aad_length))
        plaintext = bytes(index % 251 for index in range(length))
        ciphertext = chacha(key, nonce, plaintext)
        tag = tag_for(key, nonce, aad, ciphertext)
        stream_counter0 = chacha(key, nonce, plaintext, counter=0)
        return cls(key, nonce, aad, plaintext, ciphertext, tag, stream_counter0)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "primitive", choices=("chacha20poly1305", "blake2s", "x25519", "ed25519")
    )
    parser.add_argument(
        "--lengths", type=int, nargs="+",
        help="message lengths (default 0 64 256 1024 4096; Ed25519: 64 1024)",
    )
    parser.add_argument(
        "--alignments", choices=["a", "u", "ip"], nargs="+", default=["a"]
    )
    parser.add_argument("--aad-length", type=int, default=16)
    parser.add_argument(
        "--random", type=int, default=0,
        help="X25519: extra shared-secret calls on seeded pseudo-random inputs",
    )
    arguments = parser.parse_args()
    if arguments.lengths is None:
        arguments.lengths = (
            [64, 1024] if arguments.primitive == "ed25519" else [0, 64, 256, 1024, 4096]
        )
    if arguments.primitive != "chacha20poly1305" and "ip" in arguments.alignments:
        parser.error("in-place buffers apply to ChaCha20-Poly1305 only")
    if any(length < 0 or length > 4096 for length in arguments.lengths):
        parser.error("message lengths must be 0..4096")
    if not 0 <= arguments.aad_length <= 64:
        parser.error("AAD length must be 0..64")
    return arguments


def verified_manifest(output: Path) -> dict:
    manifest = json.loads((output / "manifest.json").read_text())
    digest = hashlib.sha256((output / "bench.elf").read_bytes()).hexdigest()
    if digest != manifest["elf_sha256"]:
        raise RuntimeError("ELF differs from build manifest")
    return manifest


def check_result(
    result: CallResult,
    workload: Workload,
    implementation: str,
    operation: str,
    alignment: str,
) -> None:
    if operation == "reject":
        if result.status == 0:
            raise RuntimeError("accepted modified tag")
        # wolfSSL has a different rejected-decrypt output convention. Mbed TLS's
        # multipart decryption releases plaintext before the tag check; its wrapper
        # clears the output on failure.
        if implementation == "mbed":
            if result.output != bytes(len(workload.ciphertext)):
                raise RuntimeError("did not clear the output on authentication failure")
        elif implementation != "wolf":
            expected = OUTPUT_SENTINEL * len(workload.ciphertext)
            if alignment == "ip":
                expected = workload.ciphertext
            if result.output != expected:
                raise RuntimeError("wrote output on authentication failure")
        return

    if result.status != 0:
        raise RuntimeError(f"returned error status {result.status}")
    expected_output = (
        workload.plaintext if operation == "decrypt" else workload.ciphertext
    )
    if implementation == "mbed" and operation == "chacha":
        expected_output = workload.stream_counter0
    if result.output != expected_output:
        raise RuntimeError("output differs from the reference")
    if operation == "encrypt" and result.tag != workload.tag:
        raise RuntimeError("tag differs from the reference")


def run_case(
    runner: Runner,
    workload: Workload,
    implementation: str,
    operation: str,
    alignment: str,
) -> dict:
    message = workload.plaintext
    if operation in {"decrypt", "reject"}:
        message = workload.ciphertext
    tag = workload.tag
    if operation == "reject":
        tag = bytes([tag[0] ^ 1]) + tag[1:]
    wrapper_operation = "decrypt" if operation == "reject" else operation

    try:
        result = runner.call(
            implementation=implementation,
            operation=wrapper_operation,
            key=workload.key,
            nonce=workload.nonce,
            aad=workload.aad,
            message=message,
            tag=tag,
            alignment=alignment,
        )
        check_result(result, workload, implementation, operation, alignment)
    except RuntimeError as error:
        context = (
            f"{implementation} {operation}, {len(message)} bytes, alignment {alignment}"
        )
        raise RuntimeError(f"{context}: {error}") from error

    return {
        "impl": implementation,
        "op": operation,
        "bytes": len(message),
        "aad_bytes": len(workload.aad),
        "alignment": alignment,
        **count_columns(result.counts),
    }


def count_columns(counts: Counts) -> dict:
    return {
        "instructions": counts.instructions,
        "zero_wait_cycles": counts.zero_wait_cycles,
        "store_units": counts.store_units,
        "sram_store_model_cycles": counts.sram_store_model_cycles,
        "peak_stack_bytes": counts.peak_stack,
        "caller_state_bytes": counts.caller_state,
        "peak_heap_bytes": counts.peak_heap,
    }


def chacha_rows(runner: Runner, arguments: argparse.Namespace) -> list[dict]:
    check_rfc_vector()
    rows = []
    for length in arguments.lengths:
        workload = Workload.create(length, arguments.aad_length)
        for alignment in arguments.alignments:
            for implementation in CHACHA_IMPLEMENTATIONS:
                # MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS leaves overlapping buffers unsupported.
                if implementation == "mbed" and alignment == "ip":
                    continue
                for operation in CHACHA_OPERATIONS:
                    rows.append(
                        run_case(runner, workload, implementation, operation, alignment)
                    )
    return rows


def checked_call(runner: Runner, context: str, expected: bytes, **call) -> CallResult:
    """Run one wrapper; fail unless it returns status 0 and the expected output."""
    try:
        result = runner.call(**call, nonce=b"", aad=b"", tag=bytes(16))
        if result.status != 0:
            raise RuntimeError(f"returned error status {result.status}")
        if result.output != expected:
            raise RuntimeError("output differs from the reference")
    except RuntimeError as error:
        raise RuntimeError(f"{context}: {error}") from error
    return result


def blake2s_rows(runner: Runner, arguments: argparse.Namespace) -> list[dict]:
    check_blake2s_vector()
    rows = []
    for length in arguments.lengths:
        message = bytes(index % 251 for index in range(length))
        digest = blake2s(message)
        for alignment in arguments.alignments:
            for implementation in BLAKE2S_IMPLEMENTATIONS:
                for operation in BLAKE2S_OPERATIONS:
                    result = checked_call(
                        runner,
                        f"{implementation} {operation}, {length} bytes, alignment {alignment}",
                        digest,
                        implementation=implementation,
                        operation=operation,
                        key=bytes(32),  # unused
                        message=message,
                        alignment=alignment,
                        output_length=32,
                    )
                    rows.append({
                        "impl": implementation,
                        "op": operation,
                        "bytes": length,
                        "alignment": alignment,
                        **count_columns(result.counts),
                    })
    return rows


def x25519_inputs(count: int) -> list[tuple[str, str, bytes, bytes]]:
    """(input label, operation, scalar, point). Scalars are clamped and points have
    bit 255 clear: X25519 does both anyway, and wolfSSL's key import requires it."""
    base = bytes([9]) + bytes(31)
    inputs = [
        ("rfc7748-6.1", "shared", clamp_scalar(ALICE_PRIVATE), BOB_PUBLIC),
        ("rfc7748-6.1", "public", clamp_scalar(ALICE_PRIVATE), base),
    ]
    for index in range(count):
        seed = hashlib.sha256(f"m0c-bench-x25519-{index}".encode()).digest()
        scalar = clamp_scalar(seed)
        point = x25519(hashlib.sha256(seed).digest(), base)  # a valid public key
        inputs.append((f"random-{index}", "shared", scalar, point))
    return inputs


def x25519_rows(runner: Runner, arguments: argparse.Namespace) -> list[dict]:
    check_x25519_vectors()
    rows = []
    for label, operation, scalar, point in x25519_inputs(arguments.random):
        expected = x25519(scalar, point)
        for alignment in arguments.alignments:
            for implementation in X25519_IMPLEMENTATIONS:
                result = checked_call(
                    runner,
                    f"{implementation} {operation} ({label}), alignment {alignment}",
                    expected,
                    implementation=implementation,
                    operation=operation,
                    key=scalar,
                    message=point,
                    alignment=alignment,
                    output_length=32,
                    instruction_limit=X25519_INSTRUCTION_LIMIT,
                )
                rows.append({
                    "impl": implementation,
                    "op": operation,
                    "input": label,
                    "alignment": alignment,
                    **count_columns(result.counts),
                })
    return rows


def ed25519_rows(runner: Runner, arguments: argparse.Namespace) -> list[dict]:
    """Public key of the RFC 8032 section 7.1 test 1 seed, and sign and verify of a message
    of each length under that key. reject: verify of the first length's signature with S
    bit 0 flipped, which must return nonzero."""
    check_ed25519_vectors()
    public = ed25519_public(ED25519_SEED)
    calls = [("public", 0, dict(key=ED25519_SEED, message=b"", nonce=b""), public, 32)]
    for index, length in enumerate(arguments.lengths):
        message = bytes(i % 251 for i in range(length))
        signature = ed25519_sign(ED25519_SEED, message)
        assert ed25519_verify(signature, message, public)
        calls.append(("sign", length, dict(key=ED25519_SEED + public, message=message,
                                           nonce=b""), signature, 64))
        calls.append(("verify", length, dict(key=public, message=message, nonce=signature),
                      b"", 0))
        if index == 0:
            bad = signature[:32] + bytes([signature[32] ^ 1]) + signature[33:]
            assert not ed25519_verify(bad, message, public)
            calls.append(("reject", length, dict(key=public, message=message, nonce=bad),
                          None, 0))
    rows = []
    for operation, length, inputs, expected, output_length in calls:
        for alignment in arguments.alignments:
            for implementation in ED25519_IMPLEMENTATIONS:
                context = f"{implementation} {operation}, {length} bytes, alignment {alignment}"
                try:
                    result = runner.call(
                        implementation=implementation,
                        operation="verify" if operation == "reject" else operation,
                        aad=b"", tag=bytes(16), alignment=alignment,
                        output_length=output_length,
                        instruction_limit=ED25519_INSTRUCTION_LIMIT, **inputs,
                    )
                    if expected is None:
                        if result.status == 0:
                            raise RuntimeError("accepted a modified signature")
                    elif result.status != 0:
                        raise RuntimeError(f"returned error status {result.status}")
                    elif result.output != expected:
                        raise RuntimeError("output differs from the reference")
                except RuntimeError as error:
                    raise RuntimeError(f"{context}: {error}") from error
                bound = ED25519_STACK_BOUNDS[operation]
                if implementation.startswith("m0c") and result.counts.peak_stack > bound:
                    raise RuntimeError(f"{context}: {result.counts.peak_stack} B of stack; "
                                       f"the proved bound is {bound} B")
                rows.append({
                    "impl": implementation,
                    "op": operation,
                    "bytes": length,
                    "alignment": alignment,
                    **count_columns(result.counts),
                })
    return rows


ROWS = {
    "chacha20poly1305": chacha_rows,
    "blake2s": blake2s_rows,
    "x25519": x25519_rows,
    "ed25519": ed25519_rows,
}


def write_results(
    rows: list[dict], arguments: argparse.Namespace, manifest: dict, output: Path
) -> list[Path]:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)
    primitive = arguments.primitive
    # Render everything first: a renderer that fails leaves the previous results whole.
    svgs = count_charts(primitive, rows)

    source_hashes = {
        name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
        for name in ("count.py", "armv6m.py", "reference.py", "chart.py")
    }
    metadata = {
        "primitive": primitive,
        "elf_sha256": manifest["elf_sha256"],
        "unicorn": unicorn.__version__,
        "capstone_runtime": capstone.__version__,
        "lengths": arguments.lengths,
        "alignments": arguments.alignments,
        "aad_length": arguments.aad_length if primitive == "chacha20poly1305" else None,
        "random_inputs": arguments.random if primitive == "x25519" else None,
        "calls_checked": len(rows),
        "count_script_sha256": source_hashes["count.py"],
        "counter_sources_sha256": source_hashes,
        "model": "ARM DDI 0484B instruction cost model (zero-wait-state memory baseline)",
    }
    directory = ROOT / "bench/charts" / primitive
    directory.mkdir(parents=True, exist_ok=True)
    (output / "cycles.csv").write_text(buffer.getvalue())
    (output / "cycles.json").write_text(json.dumps(metadata, indent=2) + "\n")
    for name, svg in svgs.items():
        (directory / name).write_text(svg)
    return [directory / name for name in svgs]


def main() -> None:
    arguments = parse_arguments()
    output = ROOT / "build/bench" / arguments.primitive
    manifest = verified_manifest(output)
    runner = Runner(output / "bench.elf")
    # The RAM chart counts each comparator's whole heap buffer (IMPL_heap) from chart.HEAP_BYTES.
    heaps = {impl: runner.symbols[f"{impl}_heap"][1] for impl in NAMES if f"{impl}_heap" in runner.symbols}
    if any(HEAP_BYTES.get(impl) != size for impl, size in heaps.items()) or any(
            impl in CODE_SIZES[arguments.primitive] and impl not in heaps for impl in HEAP_BYTES):
        raise RuntimeError(f"linked heap buffers {heaps} differ from chart.HEAP_BYTES {HEAP_BYTES}")
    rows = ROWS[arguments.primitive](runner, arguments)
    # Static RAM is a property of the linked image, from the build manifest.
    for row in rows:
        row["static_ram_bytes"] = manifest["static_ram_bytes"].get(row["impl"], 0)

    bound = M0C_STACK_BOUNDS[arguments.primitive]
    m0c_stack = max(row["peak_stack_bytes"] for row in rows if row["impl"].startswith("m0c"))
    if m0c_stack > bound:
        raise RuntimeError(f"m0c used {m0c_stack} B of stack; its bound is {bound} B")

    # Publish results only after every correctness check succeeds.
    chart_paths = write_results(rows, arguments, manifest, output)
    print(f"PASS: {len(rows)} oracle-checked calls; ELF {manifest['elf_sha256']}")
    print(output / "cycles.csv")
    print(*chart_paths, sep="\n")


if __name__ == "__main__":
    main()
