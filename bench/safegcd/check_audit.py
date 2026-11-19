#!/usr/bin/env python3
"""Apply the release proof's axiom allowlist to every requested report."""
import re
import sys
from pathlib import Path

source = Path(sys.argv[1]).read_text()
output = Path(sys.argv[2]).read_text()
allowed = {"propext", "Classical.choice", "Quot.sound"}
expected = set(re.findall(r"^#print axioms (\S+)$", source, re.MULTILINE))
shown = set()
reports = re.split(r"\n(?=')", output.strip())
for report in reports:
    match = re.fullmatch(
        r"'([^']+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^]]*)\])",
        report,
    )
    if not match:
        sys.exit(f"Malformed axiom report: {report}")
    claim, axiom_list = match.groups()
    axioms = {name.strip() for name in axiom_list.split(",")} if axiom_list else set()
    if claim in shown or claim not in expected:
        sys.exit(f"Unexpected or duplicate claim: {claim}")
    if axioms - allowed:
        sys.exit(f"{claim} uses forbidden axioms: {sorted(axioms - allowed)}")
    shown.add(claim)
if shown != expected:
    sys.exit(f"Missing axiom reports: {sorted(expected - shown)}")
print(output, end="")
