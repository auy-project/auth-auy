#!/usr/bin/env python3
"""Gate `lints`: sincroniza [workspace.lints] com o bloco canônico e exige herança."""
from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / "tools" / "lints.toml"
WORKSPACE = ROOT / "Cargo.toml"


def load(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def main() -> int:
    expected = load(CANONICAL).get("workspace", {}).get("lints", {})
    actual = load(WORKSPACE).get("workspace", {}).get("lints", {})
    if expected != actual:
        print("ERRO: [workspace.lints] diverge de tools/lints.toml", file=sys.stderr)
        for key in sorted(set(expected) | set(actual)):
            if expected.get(key) != actual.get(key):
                print(f"  diverge: {key}", file=sys.stderr)
        return 1
    members = load(WORKSPACE).get("workspace", {}).get("members", [])
    for member in members:
        manifest = ROOT / member / "Cargo.toml"
        if not manifest.exists():
            print(f"ERRO: membro sem Cargo.toml: {member}", file=sys.stderr)
            return 1
        data = load(manifest)
        if data.get("lints", {}).get("workspace") is not True:
            print(f"ERRO: {member} nao herda [lints] workspace = true", file=sys.stderr)
            return 1
    print(f"lints: ok ({len(members)} membros herdam os lints do workspace)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
