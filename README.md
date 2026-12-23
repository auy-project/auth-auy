# auth-auy

> **Estado:** release `0.1.0`; evidência humana/externa `manual pendente` no [aceite](https://github.com/auy-project/auth-auy/blob/main/docs/ops/aceite-release-e-manual.md).
> Contrato: [MODULE.md](https://github.com/auy-project/auth-auy/blob/main/MODULE.md) · uso:
> [USAGE.md](https://github.com/auy-project/auth-auy/blob/main/USAGE.md) · guias:
> [docs/usage](https://github.com/auy-project/auth-auy/blob/main/docs/usage/README.md) · mapa: [docs](https://github.com/auy-project/auth-auy/blob/main/docs/README.md) · [CHANGELOG](https://github.com/auy-project/auth-auy/blob/main/CHANGELOG.md) · [ADRs](https://github.com/auy-project/auth-auy/blob/main/docs/adr/README.md).

Autenticação e identidade verificada, autorização por requisição e recibos de ação sob o MAIA.
O núcleo é `no_std + alloc`, sem I/O, relógio, RNG, HTTP, framework ou criptografia próprios:
`AuthFlow` single-use, identidades opacas, `Assurance`/`AmrLedger`/`StepUpPolicy`, risco que só
eleva, `AuthzPolicy`/`Decision`, delegação/mandato, confirmação humana, `TokenVault` e recibos
assinados (SHA-256 default, BLAKE3 opt-in, Ed25519 no adaptador; não é assinatura pessoal).

## Crates do workspace (release `0.1.0`)

| Crate | Papel |
|---|---|
| `auth-auy` | contrato puro `no_std` + engine/sessão sobre portas; features `std` e `telemetry` |
| `auth-auy-receipts` | CBOR determinístico, SHA-256/BLAKE3, Ed25519 e key ring |
| `auth-auy-totp` | TOTP RFC 6238 com replay e hardening; feature `qr` para `otpauth://` e SVG |
| `auth-auy-webauthn` | WebAuthn/passkey com RP/origem fixados no servidor |
| `auth-auy-recovery` | códigos de recuperação de uso único (Argon2id, 256 bits) |
| `auth-auy-password` | senha local com Argon2id, login local, troca e reset por token |
| `auth-auy-rbac` | RBAC explícito `no_std + alloc`: permissões, papéis, grants e `RbacPolicy` |
| `auth-auy-router` | adaptador `router-auy 0.5.0`: `HttpAuthorizer`, `AccessTable`, cookies `__Host-` |
| `auth-auy-adapters` | fachada por features explícitas (`mfa-*`, `action-receipts*`, `telemetry`) |
| `auth-auy-harness` | referência de integração (`publish = false`) |

## Uso mínimo

```toml
[dependencies]
auth-auy = { version = "0.1.0", features = ["std"] }
# opcional: auth-auy-adapters = { version = "0.1.0", features = ["mfa-password"] }
```

```rust
use std::sync::Arc;
use auth_auy::{AuthEngine, DenyAllPolicy, MemorySessionStore};

let engine = AuthEngine::builder(Arc::new(MemorySessionStore::new()))
    .policy(Arc::new(DenyAllPolicy::new()))
    // .factor(Arc::new(seu_fator)) // opcional; habilita step-up
    .build();
let _ = engine;
```

O exemplo executável é [`crates/auth-auy/examples/quickstart.rs`](https://github.com/auy-project/auth-auy/blob/main/crates/auth-auy/examples/quickstart.rs)
(`cargo run -p auth-auy --features std --example quickstart`). `MemorySessionStore`/`SystemClock`
são processo-local; produção injeta store durável e relógio de borda. RBAC e adaptador HTTP:
[`docs/usage/10-rbac-e-adaptador-router.md`](https://github.com/auy-project/auth-auy/blob/main/docs/usage/10-rbac-e-adaptador-router.md).

## Fronteira e limites
O núcleo não fala HTTP, OIDC/OAuth, JWT/JWKS, cookies, hash, KDF ou crypto; `id_token` nunca autoriza API e
`SubjectId` é pseudônimo. Não bloqueia colagem/autofill nem impõe composição ou rotação de senha.
Certificado digital ICP-Brasil não está integrado (`ADR-auth-012`); lacunas em
[`docs/design/08`](https://github.com/auy-project/auth-auy/blob/main/docs/design/08-certificado-digital-icp-e-disponibilidade.md). A integração web de
referência usa `router-auy 0.5.0`, `template-auy 0.5.0` e `html-auy 0.4.0`; material para agentes em
[`SKILL.md`](https://github.com/auy-project/auth-auy/blob/main/SKILL.md), [`llms.txt`](https://github.com/auy-project/auth-auy/blob/main/llms.txt) e [`llms-full.txt`](https://github.com/auy-project/auth-auy/blob/main/llms-full.txt).
