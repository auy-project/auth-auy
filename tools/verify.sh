#!/usr/bin/env bash
# Gate local único do auth-auy. `--strict` transforma ferramenta ausente/not_run em falha.
set -uo pipefail

cd "$(dirname "$0")/.."
strict=0
for arg in "$@"; do
  case "$arg" in
    --strict) strict=1 ;;
    -h|--help)
      echo "uso: ./tools/verify.sh [--strict]"
      exit 0
      ;;
    *)
      echo "ERRO: argumento desconhecido: $arg" >&2
      exit 2
      ;;
  esac
done

failures=0
not_run=0
external_not_run=0

run() {
  local label="$1"
  shift
  printf '==> %s\n' "$label"
  if "$@"; then
    return 0
  fi
  failures=$((failures + 1))
  return 0
}

missing() {
  local label="$1" owner="$2" required="$3"
  printf '==> %s: not_run (owner=%s, required_at=%s)\n' "$label" "$owner" "$required"
  not_run=$((not_run + 1))
  if ((strict)); then
    failures=$((failures + 1))
  fi
}

run "fmt" cargo fmt --all --check
run "clippy/all-features" cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
run "clippy/no-default-features" cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings
run "test/all-features" cargo test --workspace --all-features --locked
run "test/no-default-features" cargo test --workspace --no-default-features --locked
run "doc" env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
run "links" python3 tools/check_links.py
run "llms" python3 tools/gen_llms.py --check
run "manifest" python3 tools/check_manifest.py
run "lints" python3 tools/check_lints.py
run "file-length" tools/check-file-length.sh .

run "instrumentation" python3 tools/check_instrumentation.py
run "bench-compile" cargo bench --workspace --no-run --locked

if command -v cargo >/dev/null 2>&1; then
  run "deny" cargo deny check
  run "machete" cargo machete
else
  missing "cargo" "auy-auth" "A-1"
fi
if command -v typos >/dev/null 2>&1; then
  run "typos" typos
else
  missing "typos" "auy-auth" "A-1"
fi

# Gates externos não rodam neste script; são declarados para não parecerem verdes.
for external in \
  "cargo-hack:auy-auth:A-1" \
  "cargo-audit:auy-auth:CI/supply-chain" \
  "fuzz:auy-auth:A9" \
  "mutacao:auy-auth:A9" \
  "sonarqube:CI:release" \
  "semver-checks:auy-auth:publicacao"; do
  IFS=: read -r label owner required <<<"$external"
  printf '==> %s: not_run (externo; owner=%s, required_at=%s)\n' "$label" "$owner" "$required"
  external_not_run=$((external_not_run + 1))
done

# Cada crate publicado precisa empacotar sem derivados/_ref/harness.
for crate in auth-auy auth-auy-receipts auth-auy-totp auth-auy-webauthn auth-auy-recovery auth-auy-password auth-auy-rbac auth-auy-router auth-auy-adapters; do
  run "package-list/$crate" cargo package -p "$crate" --list --allow-dirty
done

if ((failures > 0)); then
  printf 'verify: FALHOU (%d falhas, %d not_run locais, %d not_run externos)\n' \
    "$failures" "$not_run" "$external_not_run" >&2
  exit 1
fi
printf 'verify: ok (strict=%d, not_run=%d locais, external_not_run=%d)\n' \
  "$strict" "$not_run" "$external_not_run"
exit 0
