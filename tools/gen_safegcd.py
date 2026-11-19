#!/usr/bin/env python3
"""Emit the safegcd candidates for X25519 or Ed25519."""
# SPDX-License-Identifier: MIT
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_ed25519 as ed
import gen_x25519 as x

def generate(variant):
    if variant == 'x25519':
        return x.emit_all()
    return ed.emit_unit(variant)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('variant', choices=['x25519', *ed.VARIANTS])
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.write_text(generate(args.variant))


if __name__ == '__main__':
    main()
