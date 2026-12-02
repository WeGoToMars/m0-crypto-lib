# Board measurements of the release assets and their comparators

Measures the **unmodified release objects** (`build/lib/ASSET/m0crypto_ASSET.o` from
`tools/build_lib.sh`) on an MSPM0L2228 board and compares with the Unicorn/`bench/armv6m.py`
model. It also runs the `bench/` comparison on the board, through the same wrappers that
`bench/count.py` counts. The board was a TI MSPM0L2228 LaunchPad behind the eCTF 2026
bootloader (application at 0x6000), at the reset-default clock (`PLATFORM` line in each log).
Raw board logs are not checked in.

Files
- `blake2s.c`, `x25519.c`: on-board harnesses of the release assets (correctness gate against
  known vectors, stack paint, then timing). `common.[ch]`, `firmware/` (support.S timing
  helpers, UART, linker fragments; `sections-sram.ld` runs the library object from SRAM).
- `gen_vectors.py`: writes `blake2s_vectors.h`, `x25519_vectors.h` (expected values from
  `hashlib.blake2s` and a pure-Python RFC 7748 ladder checked against the RFC vectors).
  Run without `-I` to get the extra cross-check with the `cryptography` package.
- `build.sh ASSET flash|sram`: builds `build/board/ASSET-PLACEMENT/bench.bin`, asserts the
  library `.text` is in the image exactly once and equals the MANIFEST sha256.
- `compare.c`, `gen_compare.py`, `build_compare.sh PRIMITIVE`: the comparison image. It links
  the objects `bench/build.py` compiles for the emulator with the board code and times each
  `run_IMPL_OP` wrapper on the workloads of `bench/count.py`. Code executes from flash.
- Logs: run each `bench.bin` on the board and save its UART output (115200 8N1) as the log.
  The image starts when it receives one byte and ends with an `EXIT` line.
- `model.py ASSET` (uv inline deps): modelled counts. `summarize.py DATA_DIR`: checks and
  tables. `compare_summary.py DATA_DIR [--charts]`: checks and tables of the comparison logs
  against `count.py`. The `--charts` option writes the ChaCha20-Poly1305 and BLAKE2s board
  cycle charts.

Reproduce
    bench/board/build.sh blake2s flash; bench/board/build.sh blake2s sram   # same for x25519
    # run build/board/blake2s-flash/bench.bin; save its output as build/board/logs/blake2s-flash.log
    nice uv run --no-project bench/board/model.py blake2s > build/board/logs/model-blake2s.txt
    python3 -I bench/board/summarize.py build/board/logs

    bench/board/build_compare.sh x25519                 # same for chacha20poly1305, blake2s
    # run build/board/compare-x25519/bench.bin; save its output as build/board/logs/compare-x25519.log
    nice uv run --no-project bench/count.py x25519 --random 2
    cp build/bench/x25519/cycles.csv build/board/logs/count-x25519.csv
    uv run --no-project bench/board/compare_summary.py build/board/logs --charts

Timing method: SysTick, CLKSOURCE = processor clock (1 tick = 1 CPU cycle), restarted before
each call. The fixed call overhead, measured with an empty function, is subtracted. The comparison
image times through `time_call3_wrap`, which allows one SysTick wrap (2^24 ticks): Mbed TLS's
X25519 takes about 24M cycles. A second wrap would make a count 2^24 short, so
`compare_summary.py` fails any count below the zero-wait model. A sample whose end count lies
within 32 ticks of a wrap is ambiguous and fails the run (`RESULT: FAIL timer`).
`compare_summary.py` also requires every case of the image's table exactly once, five runs
equal to the reported minimum and maximum, and the MSPM0L2228 platform line. Mbed TLS's
one-time setup (`setup_mbed`) runs once before timing. Library entry points are timed directly
through an assembly helper (`time_call3`). Rows named TOTAL, and every comparison row, go
through a C wrapper and are not library-only costs.
