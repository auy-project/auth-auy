# auth-auy

> **Estado:** workspace `0.1.0` implementado e verificado localmente (`./tools/verify.sh --strict`),
> **não publicado**; evidências humanas/externas seguem `pending` em
> [`11-aceite-release-e-manual.md`](docs/implementation/11-aceite-release-e-manual.md).
> Contrato [`MODULE.md`](MODULE.md) · uso [`USAGE.md`](USAGE.md) · guias por tarefa
> [`docs/usage/`](docs/usage/README.md) · histórico [`CHANGELOG.md`](CHANGELOG.md).

Identidade verificada, política de autenticação e recibos de ação sob o MAIA. O núcleo é
`no_std + alloc`, sem I/O, relógio, RNG, HTTP, framework ou criptografia próprios.

## Duas frentes
1. **Autenticação:** provedores como política, `AuthFlow` single-use, `VerifiedIdentity`/
   `VerifiedEmail` opacos, `Assurance`, `AmrLedger`/`StepUpPolicy`, `SecondFactor`, risco que só
   eleva, `AuthzPolicy`/`Decision`, delegação/mandato, confirmação humana e `TokenVault`.
2. **Recibos de ação:** `ActionClaim`, `ReceiptBody`, `ReceiptId`, `SignedReceipt`/
   `VerifiedReceipt`; `SHA-256` default, `BLAKE3` opt-in, `Ed25519` no adaptador; não é
   assinatura pessoal/qualificada do usuário.

## Crates do workspace (nenhum publicado ainda)
| Crate | Papel |
|---|---|
| `auth-auy` | contrato puro `no_std` + engine/sessão sobre portas; features opcionais `std` (`MemorySessionStore`/`SystemClock`) e `telemetry` |
| `auth-auy-receipts` | CBOR determinístico, SHA-256/BLAKE3, Ed25519 e key ring |
| `auth-auy-totp` | TOTP RFC 6238 com replay e hardening; feature `qr` opcional para `otpauth://` e SVG estilizado com logo |
| `auth-auy-webauthn` | WebAuthn/passkey com RP/origem fixados no servidor |
| `auth-auy-recovery` | códigos de recuperação de uso único (Argon2id, 256 bits) |
| `auth-auy-password` | senha local com Argon2id, login `ProviderKind::Local`, troca, reset por token e `CredentialReset` |
| `auth-auy-adapters` | fachada por features (`std`, `conditional-ui`, `mfa-totp-qr`, `mfa-*`, `mfa-password`, `action-receipts*`, `telemetry`) |
| `auth-auy-harness` | integração de referência com `router-auy`/`template-auy`/`html-auy`; `publish = false` |

## Uso mínimo

Para o caso comum, `AuthEngine` compõe sessão, autorização e step-up sobre portas injetadas.
O exemplo executável completo está em
[`crates/auth-auy/examples/quickstart.rs`](crates/auth-auy/examples/quickstart.rs).

```toml
[dependencies]
auth-auy = { version = "0.1.0", features = ["std"] }
# opcional: uma fachada com features explícitas
auth-auy-adapters = { version = "0.1.0", features = ["action-receipts"] }
```

```rust
use std::sync::Arc;

use auth_auy::{AuthEngine, DenyAllPolicy, MemorySessionStore};

let engine = AuthEngine::builder(Arc::new(MemorySessionStore::new()))
    .policy(Arc::new(DenyAllPolicy::new()))
    // .factor(Arc::new(seu_fator)) // opcional
    .build();
let _ = engine;
```

Sem a feature `std`, injete um `SessionStore` próprio e um relógio explícito; o contrato continua
`no_std + alloc`, sem I/O ou dependência normal. A política é obrigatória no builder
(`MissingPolicy`/`PolicyConfigured`); `MemorySessionStore` é processo-local, não persistência de
produção. Fluxos completos de login, MFA/step-up, hardening/telemetria, autoridade, mandato,
recibos, adaptadores e web: [`docs/usage/`](docs/usage/README.md) (entrada curta em
[`USAGE.md`](USAGE.md)). Benchmarks e baseline:
[`docs/evidence/`](docs/evidence/); decisões:
[`ADR-auth-021`](docs/adr/0021-observabilidade-hardening-e-benchmarks.md),
[`ADR-auth-022`](docs/adr/0022-engine-ergonomico-sessao-memoria.md),
[`ADR-auth-023`](docs/adr/0023-qr-code-totp-estilizado.md),
[`ADR-auth-024`](docs/adr/0024-challenge-publico-webauthn.md),
[`ADR-auth-025`](docs/adr/0025-recovery-step-up-explicito.md),
[`ADR-auth-026`](docs/adr/0026-authflow-oauth-only-sem-nonce.md) e
[`ADR-auth-027`](docs/adr/0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md).

## Fronteira e limites
O núcleo não implementa OAuth/OIDC/JWT/JWKS, HTTP, cookies, hash, KDF ou criptografia. `id_token`
nunca autoriza API; `SubjectId` é pseudônimo; CPF/e-mail/segredo não entram em projeção, erro,
`Debug` ou golden. Não bloqueia colagem/autofill nem impõe composição/rotação de senha.
Certificado digital nativo ICP-Brasil segue adiado (`ADR-auth-012`); entra via gov.br. A
integração web de referência usa `router-auy 0.5.0`, `template-auy 0.5.0` e `html-auy 0.4.0`.

## Documentação
[`USAGE.md`](USAGE.md) · [`docs/usage/`](docs/usage/README.md) · [`MODULE.md`](MODULE.md) ·
[`docs/README.md`](docs/README.md) ·
[`SKILL.md`](SKILL.md) · [`llms.txt`](llms.txt) · [`llms-full.txt`](llms-full.txt) ·
[`CHANGELOG.md`](CHANGELOG.md) · [`docs/implementation/`](docs/implementation/README.md)
