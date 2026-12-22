#!/usr/bin/env python3
"""Gate `manifest`: valida o front matter do MODULE.md e o read_first real."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "MODULE.md"
REQUIRED = ("id", "token", "name", "owner", "summary", "adoption", "public", "data", "commands", "read_first", "invariants")


def parse_list(value: str) -> list[str]:
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
    return []


def main() -> int:
    if not MODULE.exists():
        print("ERRO: MODULE.md ausente", file=sys.stderr)
        return 1
    text = MODULE.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        print("ERRO: MODULE.md sem front matter", file=sys.stderr)
        return 1
    end = text.find("\n---", 4)
    if end < 0:
        print("ERRO: front matter não fechado", file=sys.stderr)
        return 1
    front = text[4:end]
    fields: dict[str, str] = {}
    current_list = None
    lines = front.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        if line.startswith("  - "):
            if current_list is not None:
                fields[current_list] = fields.get(current_list, "") + "\n" + line.strip()
            index += 1
            continue
        if ":" in line and not line.startswith(" "):
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
            current_list = None
        elif ":" in line and line.startswith("  ") and not line.startswith("    "):
            key, value = line.strip().split(":", 1)
            fields[key] = value.strip()
            if not value.strip():
                current_list = key
        index += 1
    errors: list[str] = []
    for required in REQUIRED:
        if required not in fields:
            errors.append(f"campo obrigatório ausente: {required}")
    if fields.get("id") != "auth":
        errors.append("id deve ser auth")
    if fields.get("token") != "identity":
        errors.append("token deve ser identity")
    if fields.get("adoption") != "critical":
        errors.append("adoption deve ser critical")
    read_first = parse_list(fields.get("read_first", ""))
    if not read_first:
        errors.append("read_first vazio")
    if len(read_first) > 5:
        errors.append(f"read_first tem {len(read_first)} arquivos (limite 5)")
    for item in read_first:
        candidate = ROOT / item
        if not candidate.exists():
            errors.append(f"read_first inexistente: {item}")
    if "auth.flow.single_use" not in text:
        errors.append("invariante auth.flow.single_use ausente")
    if "auth.verify.always" not in text:
        errors.append("invariante auth.verify.always ausente")
    if errors:
        for error in errors:
            print(f"ERRO: {error}", file=sys.stderr)
        return 1
    print(f"manifest: ok ({len(read_first)} arquivos em read_first)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
