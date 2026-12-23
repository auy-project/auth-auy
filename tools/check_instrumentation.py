#!/usr/bin/env python3
"""Gate `instrumentation`: telemetria opt-in, sem dependência default e sem subscriber global."""
from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLISHED = (
    "auth-auy",
    "auth-auy-recovery",
    "auth-auy-totp",
    "auth-auy-webauthn",
    "auth-auy-password",
    "auth-auy-rbac",
    "auth-auy-router",
    "auth-auy-receipts",
)
FACADE = "auth-auy-adapters"
HARNESS = "harness/auth-web"
FORBIDDEN = ("set_global_default", "tracing_subscriber")


def load_manifest(path: str) -> dict:
    with (ROOT / path / "Cargo.toml").open("rb") as handle:
        return tomllib.load(handle)


def source_text(path: str) -> str:
    parts = []
    for source in sorted((ROOT / path / "src").rglob("*.rs")):
        parts.append(source.read_text(encoding="utf-8"))
    return "\n".join(parts)


def main() -> int:
    errors: list[str] = []
    for crate in PUBLISHED:
        manifest = load_manifest(f"crates/{crate}")
        features = manifest.get("features", {})
        if features.get("default") != []:
            errors.append(f"{crate}: default precisa ser []")
        if features.get("telemetry") != ["dep:commons-auy"]:
            errors.append(f"{crate}: feature telemetry deve ser ['dep:commons-auy']")
        dependency = manifest.get("dependencies", {}).get("commons-auy")
        if not isinstance(dependency, dict) or dependency.get("optional") is not True:
            errors.append(f"{crate}: commons-auy precisa ser dependência opcional")
        text = source_text(f"crates/{crate}")
        if 'feature = "telemetry"' not in text or "commons_auy::" not in text:
            errors.append(f"{crate}: falta instrumentação guardada por feature telemetry")
        for forbidden in FORBIDDEN:
            if forbidden in text:
                errors.append(f"{crate}: não pode instalar subscriber global ({forbidden})")

    facade = load_manifest(f"crates/{FACADE}")
    telemetry = facade.get("features", {}).get("telemetry", [])
    if "auth-auy/telemetry" not in telemetry:
        errors.append(f"{FACADE}: feature telemetry precisa encaminhar auth-auy/telemetry")
    facade_text = source_text(f"crates/{FACADE}")
    for forbidden in FORBIDDEN:
        if forbidden in facade_text:
            errors.append(f"{FACADE}: fachada não pode instalar subscriber global ({forbidden})")

    harness = load_manifest(HARNESS)
    if "commons-auy" not in harness.get("dependencies", {}):
        errors.append("harness: commons-auy deve ser dependência explícita do composition root")
    harness_text = source_text(HARNESS)
    if "commons_auy::" not in harness_text or "auy_trace" not in harness_text:
        errors.append("harness: composição precisa instrumentar operações de referência")
    for forbidden in FORBIDDEN:
        if forbidden in harness_text:
            errors.append(f"harness: não pode instalar subscriber global ({forbidden})")

    if errors:
        for error in errors:
            print(f"ERRO: {error}", file=sys.stderr)
        return 1
    print(
        "instrumentation: ok "
        f"({len(PUBLISHED)} crates publicados + fachada + harness; global subscriber ausente)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
