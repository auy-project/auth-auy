# auth-auy — guias de uso

**Status: wiki operacional.** Responde “como eu faço isto?” com a API implementada no workspace
`0.1.0`; o que depende de navegador, aparelho, provedor real ou revisão humana continua marcado
como `manual pendente`. Em conflito, vencem [`MODULE.md`](../../MODULE.md), o rustdoc e os testes
verdes. O resumo de entrada é [`USAGE.md`](../../USAGE.md).

## Caminhos por objetivo

| Objetivo | Guia | Comandos e provas principais |
|---|---|---|
| Entender o modelo, instalar e escolher features | [`00 — Instalação e features`](00-instalacao-e-features.md) | `cargo check -p auth-auy --no-default-features --locked` |
| Sessão, autorização por requisição e caminho rápido com `AuthEngine` | [`01 — Engine e sessão`](01-engine-sessao-autorizacao.md) | `cargo run -p auth-auy --features std --example quickstart` |
| Login OIDC/OAuth, `AuthFlow`, provedores e identidade verificada | [`02 — Login e identidade`](02-login-e-identidade.md) | `cargo test -p auth-auy login`; provedores reais `manual pendente` |
| MFA, assurance, step-up, TOTP, QR, recovery e WebAuthn | [`03 — MFA e step-up`](03-mfa-assurance-step-up.md) | testes de `auth-auy-totp`, `auth-auy-webauthn`, `auth-auy-recovery` |
| Hardening antes de KDF, executor bloqueante e telemetria opt-in | [`04 — Hardening, KDF e telemetria`](04-hardening-kdf-telemetria.md) | `harness/auth-web/tests/hardening.rs`; `docs/evidence/` |
| Risco, `AuthzPolicy`, delegação, mandato e confirmação humana | [`05 — Risco e autoridade`](05-risco-autorizacao-delegacao.md) | `tests/core_contract.rs`; `harness/auth-web/tests/integration.rs` |
| Recibos de ação, BLAKE3/SHA-256, Ed25519, key ring e outbox | [`06 — Recibos de ação`](06-recibos-de-acao.md) | `cargo test -p auth-auy-receipts --all-features`; `harness/auth-web/tests/outbox.rs` |
| Router 0.5.0, template 0.5.0, html 0.4.0, cookies, CSRF e UI acessível | [`07 — Integração web`](07-integracao-web-router-template.md) | `cargo test -p auth-auy-harness`; navegador/AT `manual pendente` |
| Operação, erros, diagnóstico, desempenho e checklist de produção | [`08 — Operação e produção`](08-operacao-diagnostico-producao.md) | `./tools/verify.sh --strict`; evidência manual `pending` |
| Recuperação: senha/reset, rotação/remoção de fatores, época e reset manual confiado | [`09 — Recuperação e ciclo de vida`](09-recuperacao-e-ciclo-de-vida.md) | `cargo test -p auth-auy --test lifecycle`; `cargo test -p auth-auy-password` |
| RBAC explícito (`Permission`/papéis/tenant) e adaptador `auth-auy-router` | [`10 — RBAC e adaptador router`](10-rbac-e-adaptador-router.md) | `cargo test -p auth-auy-rbac --all-features`; `cargo test -p auth-auy-router --all-features` |

## Ordem recomendada

1. Leia [`00`](00-instalacao-e-features.md) para a fronteira entre contrato, adaptadores e root.
2. Implemente o caminho comum em [`01`](01-engine-sessao-autorizacao.md).
3. Ligue login real usando [`02`](02-login-e-identidade.md) e o adaptador do provedor.
4. Adicione MFA/step-up em [`03`](03-mfa-assurance-step-up.md) e admissão/KDF em
   [`04`](04-hardening-kdf-telemetria.md).
5. Aplique risco e autoridade em [`05`](05-risco-autorizacao-delegacao.md).
6. Emita recibos em [`06`](06-recibos-de-acao.md), feche a borda web em
   [`07`](07-integracao-web-router-template.md) e, se a aplicação precisar de permissões por
   operação, aplique RBAC e o adaptador router em [`10`](10-rbac-e-adaptador-router.md).
7. Antes de publicar, percorra o checklist de [`08`](08-operacao-diagnostico-producao.md) e feche
   senha, reset e recuperação manual em [`09`](09-recuperacao-e-ciclo-de-vida.md).

## Decisões e limites

- [`../design/`](../design/) guarda o desenho de origem e o plano executado; [`../adr/`](../adr/)
  registra as decisões datadas. Onde o desenho divergir do código, valem `MODULE.md`, rustdoc e
  testes verdes.
- [`../evidence/`](../evidence/) contém medições com ambiente e fixture; não é contrato nem
  promessa de p99.
- [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md)
  lista o que ainda depende de humano/externo e impede chamar o candidato de pronto para produção.
- Exemplos executáveis: [`crates/auth-auy/examples/quickstart.rs`](../../crates/auth-auy/examples/quickstart.rs),
  [`crates/auth-auy/tests/`](../../crates/auth-auy/tests/) e
  [`harness/auth-web/`](../../harness/auth-web/) (`publish = false`).
