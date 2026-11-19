#!/usr/bin/env python3
"""Generate the Lean artifact from the standalone kernel's ELF section."""
import sys
from pathlib import Path

row = Path(sys.argv[1]).read_bytes()
namespace = sys.argv[2] if len(sys.argv) > 2 else "SafegcdRow"
lines = [
    f"namespace {namespace}",
    "",
    "def bytes : List (BitVec 8) := [",
]
for offset in range(0, len(row), 16):
    chunk = row[offset : offset + 16]
    suffix = "," if offset + len(chunk) < len(row) else ""
    lines.append("  " + ", ".join(f"0x{byte:02x}" for byte in chunk) + suffix)
lines.extend(["]", "", f"end {namespace}", ""])
print("\n".join(lines), end="")
