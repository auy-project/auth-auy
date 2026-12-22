#!/usr/bin/env python3
"""Gate `links`: valida links relativos em Markdown e proíbe caminhos absolutos."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"_ref", "target", "draft", ".git"}
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def markdown_files() -> list[Path]:
    result: list[Path] = []
    for path in ROOT.rglob("*.md"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        result.append(path)
    return sorted(result)


def main() -> int:
    failures: list[str] = []
    count = 0
    for path in markdown_files():
        count += 1
        text = path.read_text(encoding="utf-8")
        for match in LINK.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            if target.startswith("/"):
                failures.append(f"{path.relative_to(ROOT)}: caminho absoluto: {target}")
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            if not (path.parent / target).exists():
                failures.append(f"{path.relative_to(ROOT)}: link morto: {target}")
    if failures:
        for line in failures:
            print(f"ERRO: {line}", file=sys.stderr)
        return 1
    print(f"links: ok ({count} arquivos Markdown)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
