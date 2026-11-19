#!/usr/bin/env python3
"""Generate a Lean check for the inversion window of an assembled artifact."""
import argparse
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("text", type=Path)
parser.add_argument("symbols", type=Path)
args = parser.parse_args()
code = args.text.read_bytes()
symbols = {
    name: (int(address, 16), int(size, 16))
    for address, size, _, name in (line.split() for line in args.symbols.read_text().splitlines())
}
first = symbols["m0c_inv_canon"][0]
fold, fold_size = symbols["m0c_inv_fold"]
end = fold + fold_size


def offset(name):
    return symbols[f"m0c_{name}"][0] - first


print("""import SafegcdTermination.CheckLink
open SafegcdTermination.LinkedInversion
set_option maxRecDepth 120000
set_option maxHeartbeats 4000000
""")
chunks = []
for start in range(0, len(code), 16384):
    chunk = code[start:start + 16384]
    name = f"bytes{len(chunks)}"
    chunks.append(name)
    print(f"def {name} : List (BitVec 8) := [")
    for i in range(0, len(chunk), 16):
        print("  " + ", ".join(f"0x{b:02x}" for b in chunk[i:i + 16]) + ",")
    print("]")
print("def artifactBytes := " + " ++ ".join(chunks))
print(f"""
def layout : Layout where
  first := {first}
  length := {end - first}
  targets := ⟨{offset('inv_matrix')}, {offset('inv_row_exact')}, {offset('inv_row_mod')},
    {offset('inv_fold')}, {offset('inv_correction')}⟩
  start := {offset('fe_inv_shared')}
  canon := {offset('inv_canon')}
  loop := {offset('inv_phase0')}
  final := {offset('inv_final')}
  sub := {offset('inv_sub')}
  select := {offset('inv_select')}

theorem linked : Checked layout artifactBytes := by check_safegcd_link

#print axioms linked
""")
