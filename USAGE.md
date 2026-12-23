# auth-auy — guia de uso

`auth-auy` separa **contrato puro** (`auth-auy`) de **adaptadores opcionais** (recibos, TOTP,
WebAuthn, recovery, senha, RBAC e adaptador HTTP) e do **composition root** (sua aplicação). O
núcleo é `no_std + alloc`, sem I/O, relógio global, RNG, HTTP ou criptografia; você injeta tempo e
portas.

**Estado:** workspace candidato `0.1.0`, implementado e verificado localmente, ainda **não
publicado**. O que depende de navegador, leitor de tela, provedores ou dispositivos reais continua
`manual pendente` em
[`docs/ops/aceite-release-e-manual.md`](docs/ops/aceite-release-e-manual.md).

O guia completo por tarefa, com APIs, limites e provas de cada frente, está em
[`docs/usage/README.md`](docs/usage/README.md). Este arquivo é a entrada curta; em conflito,
vencem [`MODULE.md`](MODULE.md), o rustdoc e os testes verdes.

## Instalar

```toml
[dependencies]
auth-auy = "0.1.0"
# opcional: senha local (ou use a fachada com mfa-password)
auth-auy-password = "0.1.0"
# opcional: RBAC explícito e autorização HTTP tipada
auth-auy-rbac = "0.1.0"
auth-auy-router = "0.1.0"
# opcional: uma fachada com features explícitas
auth-auy-adapters = { version = "0.1.0", features = ["mfa-totp-qr", "mfa-password", "action-receipts"] }
```

| Crate / feature | O que habilita | Default |
|---|---|---|
| `auth-auy` `std` | `MemorySessionStore`, `SystemClock` (processo-local; o contrato segue `no_std + alloc`) | desligado |
| `auth-auy*` `telemetry` | spans/eventos DEBUG via `commons-auy`; sem subscriber não há leitura de relógio | desligado |
| `auth-auy-receipts` `blake3` | backend BLAKE3; sem a feature, `HashAlgorithm::Blake3` falha fechado | desligado |
| `auth-auy-totp` `qr` | `otpauth://` + SVG estilizado com logo/borda; liga `std` e `totp-rs/otpauth` | desligado |
| `auth-auy-webauthn` `std` / `conditional-ui` | Conditional UI no WebAuthn (`std` implica `conditional-ui`) | desligado |
| `auth-auy-password` `std` | Argon2id/getrandom com `std`; login local `ProviderKind::Local`, troca e reset token | desligado |
| `auth-auy-rbac` `std` | `MemoryGrantStore` e `std` no núcleo; papéis/grants em memória para o adaptador | desligado |
| `auth-auy-router` `telemetry` | spans/eventos DEBUG via `commons-auy`; o adaptador HTTP já exige `auth-auy/std` | desligado |
| `auth-auy-adapters` | `std`, `conditional-ui`, `mfa-totp`, `mfa-totp-qr`, `mfa-webauthn`, `mfa-recovery-codes`, `mfa-password`, `action-receipts`, `action-receipts-blake3`, `telemetry` | desligado |

O harness `auth-auy-harness` é `publish = false` e usa `openidconnect`/`oauth2` apenas como
referência de integração; não entra no pacote publicado.

## Caminho rápido: engine, sessão e autorização

Para o caso comum, `AuthEngine` compõe sessão, `SessionStore`, `AuthzPolicy` e step-up sobre
portas injetadas. O exemplo executável é
[`crates/auth-auy/examples/quickstart.rs`](crates/auth-auy/examples/quickstart.rs)
(`cargo run -p auth-auy --features std --example quickstart`).

```rust
use std::sync::Arc;
use auth_auy::{
    AccessRequest, ActionId, AssuranceLevel, AuthenticationMethod, AuthEngine,
    Decision, DenyReason, DestinationId, Duration, EffectClass, MemorySessionStore, PolicyFn,
    ProviderKind, PurposeId, RequestTarget, ResourceRef, SessionId, SessionPolicy, SubjectId,
    TenantId, TenantScope, Timestamp, VerifiedIdentity,
};

let now = Timestamp::from_unix_seconds(1_700_000_000);
let store = Arc::new(MemorySessionStore::new());
let engine = AuthEngine::builder(store)
    .policy(Arc::new(PolicyFn::new(|_context, request| {
        if request.target().action().as_str() == "orders:read" {
            Decision::Permit
        } else {
            Decision::Deny { reason: DenyReason::PolicyDenied }
        }
    })))
    // .factor(Arc::new(seu_fator)) // opcional; habilita step-up
    .build();

let identity = VerifiedIdentity::from_provider_evidence(
    ProviderKind::Google,
    SubjectId::try_new("subject-7f3a9c2d4e")?,
    AssuranceLevel::Aal2,
    AuthenticationMethod::Federated,
    None,
)?;
let session_id = SessionId::try_new("session-0123456789")?;
let session_policy = SessionPolicy::new(Duration::from_secs(3_600));
let _session = engine.sign_in(identity, session_id.clone(), &session_policy, now).await?;

let read = AccessRequest::try_new(
    RequestTarget::try_new(
        ActionId::try_new("orders:read")?,
        ResourceRef::try_new("orders:42")?,
        TenantScope::Tenant(TenantId::try_new("tenant-a")?),
        DestinationId::try_new("api-orders")?,
        PurposeId::try_new("checkout")?,
    ),
    EffectClass::ReadOnly,
);
let _decision = engine.authorize(&session_id, &read, now).await?;
engine.revoke(&session_id).await?;
```

- `AuthEngineBuilder::build` só existe depois de `.policy(...)`; sem política não compila
  (`MissingPolicy`/`PolicyConfigured`). `PolicyFn` adapta uma política pura; `DenyAllPolicy` é o
  default seguro.
- `sign_in` grava `auth_time`, registra os métodos em `AmrLedger` e persiste no `SessionStore`;
  `authorize` só autoriza sessão ativa com `Decision::Permit`; erro de store nunca vira `Permit`.
- `MemorySessionStore`/`SystemClock` são processo-local, para testes e protótipos; produção injeta
  store durável e relógio de borda. Delegação/mandato continuam no contrato de baixo nível.
- Step-up é explícito: `require_step_up` devolve `Challenge`/`EnrollmentRequired`/`NotConfigured`/
  `FactorUnavailable`/`Denied`; `Challenge { offer }` pode carregar `offer.presentation()` (ex.:
  JSON de opções WebAuthn, lido pelo root) e `complete_step_up` exige fator registrado, propósito
  `StepUp` e método igual, registra no ledger e só eleva a assurance. Recovery default é `Aal1` e
  não elegível; `with_explicit_step_up()` é opt-in do root e devolve prova `Aal2`.

## Escolher o guia por objetivo

| Objetivo | Guia |
|---|---|
| Modelo, instalação, matriz de features e limites | [`docs/usage/00`](docs/usage/00-instalacao-e-features.md) |
| Sessão, `AuthEngine`, `SessionStore` e autorização | [`docs/usage/01`](docs/usage/01-engine-sessao-autorizacao.md) |
| Login OIDC/OAuth, `AuthFlow`, provedores e identidade | [`docs/usage/02`](docs/usage/02-login-e-identidade.md) |
| MFA, step-up, TOTP/QR, recovery e WebAuthn | [`docs/usage/03`](docs/usage/03-mfa-assurance-step-up.md) |
| Hardening antes de KDF, executor bloqueante e telemetria | [`docs/usage/04`](docs/usage/04-hardening-kdf-telemetria.md) |
| Risco, autorização, delegação, mandato e confirmação | [`docs/usage/05`](docs/usage/05-risco-autorizacao-delegacao.md) |
| Recibos de ação, SHA-256/BLAKE3, Ed25519 e outbox | [`docs/usage/06`](docs/usage/06-recibos-de-acao.md) |
| Router 0.5.0, template 0.5.0, html 0.4.0, cookies, CSRF e UI | [`docs/usage/07`](docs/usage/07-integracao-web-router-template.md) |
| Erros, diagnóstico, desempenho e checklist de produção | [`docs/usage/08`](docs/usage/08-operacao-diagnostico-producao.md) |
| Recuperação: senha/reset, rotação/remoção de fatores, época e reset manual confiado | [`docs/usage/09`](docs/usage/09-recuperacao-e-ciclo-de-vida.md) |
| RBAC explícito e adaptador `auth-auy-router` | [`docs/usage/10`](docs/usage/10-rbac-e-adaptador-router.md) |

## Regras que não mudam

- Fronteira: o núcleo não fala HTTP, OIDC/OAuth, JWT/JWKS, cookies, hash, KDF nem crypto; esses
  vivem nos adaptadores opcionais e no root. Nenhum tipo de `auth-auy` entra no contrato do router.
- Identidade: `VerifiedIdentity`/`VerifiedEmail` são opacos; `SubjectId` é pseudônimo; `id_token`
  nunca vira header de API. CPF, e-mail, token, código e segredo não entram em erro/log/golden.
- Decisão: `AuthzPolicy::decide` é a única decisão por requisição; só `Decision::Permit` autoriza.
  Risco só eleva; confirmação humana de efeito consequente nunca é feita pelo agente.
- Standby de credenciais: troca/reset/remoção de credencial avança a época via
  `SessionStore::invalidate_subject` (`AuthEngine::revoke_subject`); sessões antigas deixam de
  valer. Reset manual exige `ManualTrustedVerification` emitida pelo root após autenticar/autorizar
  o administrador — nunca uma flag/string solta. Ver [`docs/usage/09`](docs/usage/09-recuperacao-e-ciclo-de-vida.md).
- Step-up: frescor estrito (`elapsed < max_age`), `auth_time` obrigatório, recovery padrão não é
  step-up, `max_age = 0` nunca satisfaz.
- Recibos: provam que o serviço decidiu/registrou uma ação; não são assinatura pessoal do usuário.
  SHA-256 é o default; BLAKE3 é opt-in e não FIPS; Ed25519 fica no adaptador; PQC não existe nesta
  versão.
- Web: o root faz a ponte `Authorizer::decide`/`ConfirmationLedger`; cookies `__Host-`, CSRF,
  origem, cache `no-store` em auth, CSP com nonce, UI acessível e `returnTo` allowlist são
  obrigatórios. Ver [`docs/usage/07`](docs/usage/07-integracao-web-router-template.md).
- Certificado digital ICP-Brasil não está integrado (`ADR-auth-012`); o provedor público anterior
  foi removido e os requisitos de certificado e disponibilidade estão em
  [`docs/design/08`](docs/design/08-certificado-digital-icp-e-disponibilidade.md).

## Verificação e limites

```bash
cd auth-auy
./tools/verify.sh --strict
./tools/verify.sh --strict
cargo bench -p auth-auy-harness --all-features --bench auth
```

`./tools/verify.sh --strict` cobre fmt, clippy all/no-default, testes all/no-default, doc com
`-D warnings`, links, manifesto, lints, instrumentação, compilação de benches, tamanho de arquivo,
deny, machete, typos e `package --list`. Gates externos (cargo-hack, audit, fuzz, mutação, Sonar,
semver-checks, dry-run/publicação) aparecem como `not_run`; evidência manual de navegador/AT/
provedores/dispositivos/LGPD/KMS/DDoS segue `pending`. Nenhum dos dois é verde por documentação.

Benchmarks e baseline: [`docs/evidence/`](docs/evidence/). Decisões:
[`ADR-auth-021`](docs/adr/0021-observabilidade-hardening-e-benchmarks.md),
[`ADR-auth-022`](docs/adr/0022-engine-ergonomico-sessao-memoria.md),
[`ADR-auth-023`](docs/adr/0023-qr-code-totp-estilizado.md),
[`ADR-auth-024`](docs/adr/0024-challenge-publico-webauthn.md),
[`ADR-auth-025`](docs/adr/0025-recovery-step-up-explicito.md),
[`ADR-auth-026`](docs/adr/0026-authflow-oauth-only-sem-nonce.md) e
[`ADR-auth-027`](docs/adr/0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md).
