# Lote 14 — RBAC e `auth-auy-router`: validação

- **Data:** 2026-12-22
- **Escopo:** `auth-auy-rbac` e `auth-auy-router` (lote 1: sessão por cookie, RBAC
  explícito, `Authorizer::decide`, tabela de acesso e manifesto).
- **Decisão e plano:** [`../adr/0028-rbac-e-adaptador-router.md`](../adr/0028-rbac-e-adaptador-router.md),
  [`../design/23-rbac-e-adaptador-router.md`](../design/23-rbac-e-adaptador-router.md).

## Comandos e resultados

```text
cargo test -p auth-auy-rbac --all-features --locked
  rbac: 10 passed; store: 3 passed; doctest: 1 passed
cargo test -p auth-auy-rbac --no-default-features --locked
  rbac: 10 passed; store: 0 (feature std desligada); doctest: 1 passed
cargo test -p auth-auy-router --all-features --locked
  cookie: 3; authorizer: 4; confirm: 1; manifest: 2; session_lifecycle: 1; doctest: 1
cargo test -p auth-auy-router --no-default-features --locked
  mesma suíte determinística acima passou
cargo clippy -p auth-auy-rbac -p auth-auy-router --all-targets \
  --all-features --locked -- -D warnings   -> ok
cargo clippy -p auth-auy-rbac -p auth-auy-router --all-targets \
  --no-default-features --locked -- -D warnings   -> ok
RUSTDOCFLAGS='-D warnings' cargo doc -p auth-auy-rbac -p auth-auy-router \
  --no-deps --all-features --locked   -> ok
python3 tools/check_instrumentation.py   -> ok (8 crates publicados + fachada + harness)
tools/check-file-length.sh .   -> ok (limite 500)
./tools/verify.sh --strict   -> ok, duas execuções finais consecutivas
  (strict=1, not_run=0 locais, external_not_run=6)
```

`cargo package --list` foi exercitado pelo gate para os dois crates: cada pacote inclui
`README.md`, `Cargo.toml`, `src/` e o arquivo de lock gerado, sem `tests/` nem derivados.
Os gates externos continuam `not_run` por definição do `verify.sh` (`cargo-hack`,
`cargo-audit`, fuzz, mutação, Sonar e `cargo semver-checks`) e não são apresentados como
validados.

## Revisão independente e correções

Revisor somente leitura (`ReviewLote14`) encontrou quatro pontos; todos foram corrigidos
antes das execuções finais:

- **[P2]** `HttpAuthorizer::bind_app` não verificava o cookie de sessão declarado pelas
  rotas. Agora `AccessTable::bind_app_with_cookie` compara o cookie principal com o
  `SessionRuntime`, com erros `MissingSessionCookie`/`SessionCookieMismatch` e testes em
  `tests/manifest.rs`.
- **[P2]** faltavam testes de sessão expirada, revogada e com época antiga; adicionado
  `tests/session_lifecycle.rs`, todas retornando `Unauthenticated`.
- **[P3]** guia atribuía `ConfigError::MissingTenantResolver` ao builder de `AccessTable`;
  corrigido para `ConfirmationConfigured::build()` do `HttpAuthorizer`.
- **[P3]** instrumentação ausente em quatro operações públicas síncronas; adicionados
  traces `telemetry` opt-in em `RoleId::try_new`, `Grants::allows`,
  `SessionCookieName::read` e `clear_header`.

## Limites

A evidência cobre validação estática, compilação, testes determinísticos e o gate local.
Não cobre benchmark comparativo do adaptador, navegador/AT, provedores reais, store
persistente, API bearer, OIDC genérico, login/logout/CSRF completos nem carga; esses itens
permanecem fora do lote e não têm número de desempenho atribuído. A instrumentação é fina
e opt-in, sem subscriber global e sem segredo/PII nos eventos.
