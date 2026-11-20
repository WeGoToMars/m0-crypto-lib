"""Render each primitive's benchmark summary charts as standalone SVG."""

import json
import subprocess
from pathlib import Path

BASELINE = "m0c"
# Name and color follow the implementation, and this order is the bar and legend order,
# in every chart. It keeps wolfSSL and Monocypher apart, and x25519-cm0 away from
# m0-crypto: those hue pairs are too close for color-vision deficiencies when adjacent.
NAMES = {
    "m0c": ("m0-crypto (ours)", "#059669"),
    "m0cf": ("m0-crypto fast (ours)", "#34d399"),
    "wolf": ("wolfSSL 5.9.4", "#7c3aed"),
    "wolfsmall": ("wolfSSL small", "#a888ef"),
    "ossl": ("OpenSSL 3.5.0 kernels‡", "#d97706"),
    "mono": ("Monocypher 4.0.2", "#2563eb"),
    "mbed": ("Mbed TLS 4.3.0", "#475569"),
    "ref": ("BLAKE2 reference", "#0891b2"),
    "pornin": ("x25519-cm0 (Pornin)†", "#db2777"),
}
# m0-crypto's builds are bold in the legend. The first is
# BASELINE; an asset with two builds (ed25519) has m0cf, its fast build, as the second.
OURS = ("m0c", "m0cf")
# Per-primitive legend names that differ from NAMES.
LABELS = {"ed25519": {"m0c": "m0-crypto compact (ours)", "wolf": "wolfSSL 5.9.4§"}}
WOLF_TABLE_NOTE = "§ Default wolfSSL uses a 36,864 B precomputed table."

# Research implementations use hatched bars.
RESEARCH = {"pornin": ("† Hand-written ARMv6-M assembly.",)}
KERNELS = {"ossl": ("‡ OpenSSL portable C kernels, called directly.",)}


def ordered(implementations) -> tuple:
    return tuple(impl for impl in NAMES if impl in implementations)


ALIGNMENT_TEXT = {"a": "aligned buffers", "u": "unaligned buffers", "ip": "in-place buffers"}
OPT_LEVELS = ("-Os (Size)", "-O2", "-O3 (Speed)")

# Proved in Lean 4: the largest stack bound over the asset's public functions, in bytes.
M0C_STACK_BOUNDS = {"chacha20poly1305": 320, "blake2s": 160, "x25519": 516, "ed25519": 1764}

# Hand-entered; count.py does not measure code size. The BLAKE2s, X25519 and Ed25519 figures, and
# the ChaCha20-Poly1305 figures are the code_bytes of
# build/bench/PRIMITIVE/manifest.json for BENCH_OPT=-Os, -O2 and -O3: linked .text and
# .rodata of each comparator's own objects (harness and shared runtime excluded).
CODE_SIZES = {
    "chacha20poly1305": {  # Flash bytes per optimization level
        "m0c": (3030, 3030, 3030),
        "wolf": (4092, 5982, 6848),
        "mono": (2890, 5364, 6648),
        "ossl": (2020, 2092, 2100),
        "mbed": (10196, 10950, 11360),
    },
    "blake2s": {
        "m0c": (4748, 4748, 4748),
        "wolf": (7020, 7684, 7870),
        "ref": (5152, 5394, 5520),
        "ossl": (5828, 6292, 6292),
    },
    "x25519": {
        "m0c": (9722, 9722, 9722),
        "wolf": (8060, 10036, 10790),
        "pornin": (8850, 8850, 8850),
        "mono": (7258, 11778, 12434),
        "ossl": (6340, 7534, 8288),
        "mbed": (14484, 20502, 22282),
    },
    "ed25519": {
        "m0c": (18920, 18920, 18920),
        "m0cf": (29672, 29672, 29672),
        "wolf": (71571, 75095, 77241),
        "wolfsmall": (13499, 33153, 23995),
        "mono": (16296, 27494, 29362),
    },
}
# Heap buffers the harness links for a comparator (IMPL_heap), in bytes: the RAM chart's bar
# counts the bytes a call wrote and a footnote gives the reserved size. count.py checks each
# against the linked symbol.
HEAP_BYTES = {"mbed": 4096}
STACK_GROUPS = {
    "chacha20poly1305": {"AEAD Encrypt": {"encrypt"}, "AEAD Decrypt": {"decrypt", "reject"}, "ChaCha20": {"chacha"}},
    "blake2s": {"One update": {"hash"}, "16-byte updates": {"stream"}},
    "x25519": {"Shared secret": {"shared"}, "Public key": {"public"}},
    "ed25519": {"Public key": {"public"}, "Sign": {"sign"}, "Verify": {"verify", "reject"}},
}


# Segments of the RAM bars, bottom up; the third appears only where a library has
# static data or a heap (Mbed TLS).
def dashboard(title, subtitle, footer, impls, left, right=None, extra_notes=(), labels=None,
              notes=()) -> str:
    """Pass the benchmark data and formatting to the static ECharts renderer."""
    impls = ordered(impls)
    names = {impl: (labels or {}).get(impl, NAMES[impl][0]) for impl in impls}
    panels = []
    for section, unit, data, axis_break in ((left, right) if right else (left,)):
        groups = list(data[BASELINE])
        series = []
        for impl in ordered(data):
            points = []
            for group in groups:
                value = data[impl].get(group)
                if value is None:
                    points.append(None)
                    continue
                segments = list(value) if isinstance(value, tuple) else [value]
                while len(segments) > 1 and not segments[-1]:
                    segments.pop()
                total = sum(segments)
                baseline = data[BASELINE][group]
                base = sum(baseline) if isinstance(baseline, tuple) else baseline
                ratio = total / base
                if unit == "Million cycles per call":
                    label = f"{total:.{2 if total < 10 else 1}f}"
                else:
                    label = f"{total:.1f}" if total < 100 else f"{round(total):,}"
                points.append(dict(value=total, segments=segments, label=label,
                                   ratio=f"{ratio:.{2 if ratio < 1.1 else 1}f}"))
            series.append(dict(name=names[impl], color=NAMES[impl][1], points=points))
        panels.append(dict(title=section, unit=unit, break_=axis_break, groups=groups, series=series,
                           stacked=any(p and len(p["segments"]) > 1 for r in series for p in r["points"])))
    footnotes = {**RESEARCH, **KERNELS}
    paragraphs = [footer, *[line.strip() for impl in impls for line in footnotes.get(impl, ())],
                  *extra_notes, *notes]
    figure = dict(title=title, subtitle=subtitle,
                  caption=paragraphs,
                  implementations=[dict(name=names[impl], color=NAMES[impl][1]) for impl in impls],
                  panels=panels)
    renderer = Path(__file__).with_name("chart.mjs")
    return subprocess.run(["node", str(renderer)], input=json.dumps(figure), text=True,
                          check=True, stdout=subprocess.PIPE).stdout


def cycles_per_byte(rows: list[dict], impls, operation: str, alignment: str) -> dict:
    data = {impl: {} for impl in impls}
    for row in rows:
        length = int(row["bytes"])
        if row["op"] == operation and row["alignment"] == alignment and length > 0:
            data[row["impl"]][f"{length} B"] = int(row["board_cycles"]) / length
    return data


def chart_alignment(rows: list[dict]) -> str:
    alignments = [row["alignment"] for row in rows]
    return "a" if "a" in alignments else alignments[0]


def measured(rows: list[dict]) -> tuple:
    """Implementations with board counts in rows."""
    return ordered({row["impl"] for row in rows})


def chacha_cycles_chart(rows: list[dict]) -> str:
    impls = measured(rows)
    alignment = chart_alignment(rows)
    chacha = cycles_per_byte(rows, impls, "chacha", alignment)
    encrypt = cycles_per_byte(rows, impls, "encrypt", alignment)
    y_title = "Cycles / Byte (lower is better)"
    return dashboard(
        "Cortex-M0+ ChaCha20-Poly1305 Performance",
        "Cycles per byte (lower is better) · measured on one TI MSPM0L2228, code in flash",
        f"Single-cycle multiplier, {ALIGNMENT_TEXT[alignment]}, {rows[0]['aad_bytes']}-byte AAD. "
        "Multiples are relative to m0-crypto.",
        impls,
        ("ChaCha20 Stream Cipher", y_title, chacha, None),
        ("ChaCha20-Poly1305 AEAD Encrypt", y_title, encrypt, None),
        extra_notes=("OpenSSL AEAD combines the ChaCha20 and Poly1305 kernels.",),
    )


def blake2s_cycles_chart(rows: list[dict]) -> str:
    impls = measured(rows)
    alignment = chart_alignment(rows)
    one = cycles_per_byte(rows, impls, "hash", alignment)
    stream = cycles_per_byte(rows, impls, "stream", alignment)
    y_title = "Cycles / Byte (lower is better)"
    return dashboard(
        "Cortex-M0+ BLAKE2s-256 Performance",
        "Cycles per byte, init + update + final (lower is better) · measured on one TI MSPM0L2228, code in flash",
        f"Single-cycle multiplier, {ALIGNMENT_TEXT[alignment]}, unkeyed. "
        "Multiples are relative to m0-crypto.",
        impls,
        ("One Update Call", y_title, one, None),
        ("Updates of 16 Bytes", y_title, stream, None),
    )


def x25519_cycles_chart(rows: list[dict]) -> str:
    impls = measured(rows)
    alignment = chart_alignment(rows)
    groups = {"shared": "Shared secret", "public": "Public key"}
    data = {impl: {} for impl in impls}
    for row in rows:
        if row["input"] == "rfc7748-6.1" and row["alignment"] == alignment:
            data[row["impl"]][groups[row["op"]]] = int(row["sram_store_model_cycles"]) / 1000
    return dashboard(
        "Cortex-M0+ X25519 Performance",
        "Modeled Cortex-M0+ cycles with one extra cycle per store",
        f"Single-cycle multiplier, {ALIGNMENT_TEXT[alignment]}, RFC 7748 §6.1 keys. "
        "Multiples are relative to m0-crypto.",
        impls,
        ("X25519 Scalar Multiplication",
         "Thousand Cycles (lower is better)", data, None),
    )


def ed25519_cycles_chart(rows: list[dict]) -> str:
    """Plot matched modeled cycle counts, including the small-build measurements."""
    impls = measured(rows)
    alignment = chart_alignment(rows)
    sign_data, verify_data = ({impl: {} for impl in impls} for _ in range(2))
    for row in rows:
        if row["alignment"] != alignment:
            continue
        value = int(row["sram_store_model_cycles"]) / 1000
        if row["op"] == "public":
            sign_data[row["impl"]]["Public key"] = value
        elif row["op"] == "sign":
            sign_data[row["impl"]][f"Sign {int(row['bytes']):,} B"] = value
        elif row["op"] == "verify":
            verify_data[row["impl"]][f"Verify {int(row['bytes']):,} B"] = value
    small_sign = {"Public key": 74.7681, "Sign 64 B": 75.840301, "Sign 1,024 B": 76.128375}
    small_verify = {"Verify 64 B": 171.808708, "Verify 1,024 B": 171.942835}
    for panel in (sign_data, verify_data):
        for values in panel.values():
            for group in values:
                values[group] /= 1_000
    if alignment != "a":
        small_sign, small_verify = {}, {}
    sign_break = verify_break = None
    if alignment == "a":
        sign_data["wolfsmall"] = {group: n for group, n in small_sign.items() if group in sign_data[BASELINE]}
        sign_break = dict(start=9, end=74, max=78)
        if verify_data[BASELINE].keys() & small_verify.keys():
            verify_data["wolfsmall"] = {group: n for group, n in small_verify.items() if group in verify_data[BASELINE]}
            verify_break = dict(start=26, end=170, max=175)
    notes = (
        "Broken axes skip intermediate values. Labels show full counts.",
        "ED25519_SMALL uses 17.6× the cycles of default wolfSSL for key generation, "
        "17.5× for 64 B signing, and 10.9× for 64 B verification.",
    ) if alignment == "a" else ()
    return dashboard(
        "Cortex-M0+ Ed25519 Performance",
        f"Cycle model with one extra cycle per store · single-cycle multiplier · {ALIGNMENT_TEXT[alignment]}",
        "Multiples are relative to m0-crypto compact.",
        (*impls, "wolfsmall") if alignment == "a" else impls,
        ("Key generation and signing", "Million cycles per call", sign_data, sign_break),
        ("Valid verification", "Million cycles per call", verify_data, verify_break),
        extra_notes=(WOLF_TABLE_NOTE, *notes),
        labels={**LABELS["ed25519"], "wolfsmall": "wolfSSL ED25519_SMALL"},
    )


def peak_ram(primitive: str, rows: list[dict]) -> dict:
    """(library stack peak, caller-held state, static data and heap written): the largest of
    each over the runs, per implementation and group. An implementation without runs (Mbed
    TLS on in-place buffers) has no bar."""
    def worst(impl, ops, *columns):
        values = [sum(int(r.get(c, 0)) for c in columns)
                  for r in rows if r["impl"] == impl and r["op"] in ops]
        if not values:
            raise ValueError(f"{impl} has runs, but none of {sorted(ops)}")
        return max(values)

    measured = {r["impl"] for r in rows}
    return {
        impl: {
            group: (
                worst(impl, ops, "peak_stack_bytes"),
                worst(impl, ops, "caller_state_bytes"),
                worst(impl, ops, "static_ram_bytes", "peak_heap_bytes"),
            )
            for group, ops in STACK_GROUPS[primitive].items()
        }
        for impl in ordered(CODE_SIZES[primitive]) if impl in measured
    }


def heap_notes(rows: list[dict]) -> list[str]:
    """One footnote per heap buffer: its reserved size and the most of it any call wrote."""
    notes = []
    for impl, size in HEAP_BYTES.items():
        used = [int(r.get("peak_heap_bytes", 0)) for r in rows if r["impl"] == impl]
        if used:
            notes.append(f"{NAMES[impl][0]}: {size:,} B heap reserved, at most {max(used):,} B "
                         "written.")
    return notes


TITLES = {
    "chacha20poly1305": "ChaCha20-Poly1305", "blake2s": "BLAKE2s-256", "x25519": "X25519",
    "ed25519": "Ed25519",
}


def size_chart(primitive: str, rows: list[dict]) -> str:
    sizes = {
        impl: dict(zip(OPT_LEVELS, values)) for impl, values in CODE_SIZES[primitive].items()
    }
    ram = peak_ram(primitive, rows)
    notes = (f"m0-crypto proved stack bound: {M0C_STACK_BOUNDS[primitive]:,} B.",)
    if primitive == "chacha20poly1305":
        notes += ("OpenSSL AEAD combines the ChaCha20 and Poly1305 kernels.",)
    if primitive == "ed25519":
        # Aligned public-key, sign and valid verify calls from the -Os small-build run.
        ram["wolfsmall"] = dict(zip(STACK_GROUPS[primitive], (
            (1000, 112, 0), (1632, 112, 0), (1676, 112, 0),
        )))
        notes += (WOLF_TABLE_NOTE, "wolfSSL small RAM uses aligned buffers.")
    return dashboard(
        f"Cortex-M0+ {TITLES[primitive]} Memory Footprint",
        "Code size (Flash) and peak RAM usage (SRAM) in bytes · ARM Cortex-M0+ (thumbv6m-none-eabi)",
        "Flash: code and constants. RAM, dark to light: stack, caller state, static data and "
        "heap written. Multiples are relative to m0-crypto (compact for Ed25519).",
        tuple(sizes),
        ("Code Size (Flash / ROM)", "Bytes in Flash (lower is better)", sizes, None),
        ("Peak RAM Usage (SRAM)", "Bytes of RAM (lower is better)",
         ram, None),
        extra_notes=notes,
        labels=LABELS.get(primitive),
        notes=heap_notes(rows),
    )


CYCLES_CHARTS = {
    "chacha20poly1305": chacha_cycles_chart,
    "blake2s": blake2s_cycles_chart,
}


# Cycle charts drawn from count.py for matched model comparisons.
MODEL_CYCLES_CHARTS = {"x25519": x25519_cycles_chart, "ed25519": ed25519_cycles_chart}


def count_charts(primitive: str, rows: list[dict]) -> dict[str, str]:
    """The SVGs count.py writes, by file name: the size chart, and the cycles chart for an asset
    whose cycles come from the model (MODEL_CYCLES_CHARTS)."""
    charts = {"size_summary.svg": size_chart(primitive, rows)}
    if primitive in MODEL_CYCLES_CHARTS:
        charts["cycles_summary.svg"] = MODEL_CYCLES_CHARTS[primitive](rows)
    return charts


def write_cycles_chart(primitive: str, rows: list[dict], directory: Path) -> Path:
    """The cycles chart, from bench/board/compare_summary.py rows ("board_cycles")."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "cycles_summary.svg"
    path.write_text(CYCLES_CHARTS[primitive](rows))
    return path
