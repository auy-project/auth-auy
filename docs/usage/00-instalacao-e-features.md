[Índice](README.md) · [Próximo →](01-engine-sessao-autorizacao.md)

# 00 — Visão geral, instalação e features

**Status: operacional.** A implementação é candidata `0.1.0`, verificada localmente e ainda
**não publicada**. O que depende de provedor, navegador, aparelho ou revisão humana está
`manual pendente` em [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

## O que a biblioteca entrega

`auth-auy` tem duas frentes independentes:

1. **Autenticação e identidade verificada** — `AuthFlow` single-use, `VerifiedIdentity`/
   `VerifiedEmail`, assurance declarada, ledger `amr`, step-up/MFA, risco monotônico,
   `AuthzPolicy`/`Decision`, delegação/mandato, confirmação humana e `TokenVault`.
2. **Recibos de ação** — `ActionClaim`, `ReceiptBody` canônico, `ReceiptId`, `SignedReceipt`/
   `VerifiedReceipt`; hash SHA-256 por padrão, BLAKE3 opt-in e assinatura Ed25519 no adaptador.

O desenho tem três camadas, e cada uma tem um dono claro:

| Camada | Decide | Não faz |
|---|---|---|
| `auth-auy` (núcleo) | tipos e invariantes do domínio, `AuthEngine` sobre portas, política pura | I/O, HTTP, OIDC/OAuth, JWT/JWKS, cookies, hash, KDF, crypto, store persistente |
| `auth-auy-{receipts,totp,webauthn,recovery,password}` (adaptadores) | protocolo/fator, canonicalização, assinatura, senha/Argon2id e verificação | decidir autorização, sessão, rota ou permissão; instalar subscriber global |
| `auth-auy-rbac` (autorização) | `Permission`, `RoleId`, `Grants`, `RbacPolicy` e `MemoryGrantStore` | sessão, cookie, rota ou persistência de produção |
| `auth-auy-router` (adaptador HTTP) | `HttpAuthorizer`, `AccessTable`, `SessionRuntime` e cookies `__Host-` sobre `router-auy 0.5.0` | regra de domínio, login/logout completos ou bearer/refresh |
| composition root (`harness/auth-web` é referência) | store, relógio, chaves, cookies, CSRF, headers, provedores HTTP e UI | esconder regra de domínio dentro do handler ou transformar cookie/header em autoridade |

`auth-auy` é `no_std + alloc`, `#![forbid(unsafe_code)]` e sem dependências normais no default.
`std` adiciona apenas conveniências (`MemorySessionStore`, `SystemClock`). O harness
`auth-auy-harness` é `publish = false` e serve como referência executável.

## Instalação

No workspace em desenvolvimento use as dependências por path; quando os crates forem publicados,
os nomes e versões serão:

```toml
[dependencies]
auth-auy = "0.1.0"

# opcional: adaptadores separados
auth-auy-receipts = { version = "0.1.0", features = ["blake3"] }
auth-auy-totp = { version = "0.1.0", features = ["std"] }
auth-auy-webauthn = "0.1.0"
auth-auy-recovery = "0.1.0"
auth-auy-password = "0.1.0"

# opcional: autorização por operação e adaptador HTTP
auth-auy-rbac = "0.1.0"
auth-auy-router = "0.1.0"

# alternativa: uma fachada com as mesmas features, explícitas
auth-auy-adapters = { version = "0.1.0", features = ["mfa-totp-qr", "action-receipts"] }
```

Para o caso comum o núcleo sozinho basta. Os adaptadores nunca são ligados por default:
uma feature ausente não ativa fallback silencioso; `HashAlgorithm::Blake3` sem a feature `blake3`
falha fechado com `ReceiptError::unsupported`.

## Matriz de features

| Crate / feature | Habilita | Default |
|---|---|---|
| `auth-auy` `std` | `MemorySessionStore`, `SystemClock`; o contrato continua `no_std + alloc` | desligado |
| `auth-auy*` `telemetry` | macros `auy_trace!`/`auy_trace_result!` via `commons-auy` (núcleo, adaptadores e fachada encaminha) | desligado |
| `auth-auy-receipts` `std` | `std` em SHA-256/BLAKE3 | desligado |
| `auth-auy-receipts` `blake3` | backend BLAKE3; sem ela o algoritmo pedido falha fechado | desligado |
| `auth-auy-totp` `std` | `std` em `totp-rs`/`getrandom` | desligado |
| `auth-auy-totp` `qr` | `otpauth://` e SVG estilizado; implica `std`, `qr-code-styling` sem raster/PDF e `totp-rs/otpauth` | desligado |
| `auth-auy-webauthn` `conditional-ui` | Conditional UI do WebAuthn | desligado |
| `auth-auy-recovery` `std` | `std` em `getrandom`/`subtle` | desligado |
| `auth-auy-password` `std` | `std` em `argon2`/`getrandom`; login local, troca, reset token e `CredentialReset` | desligado |
| `auth-auy-rbac` `std` | `MemoryGrantStore` e `std` no núcleo; papéis/grants em memória para o adaptador | desligado |
| `auth-auy-router` `telemetry` | spans/eventos DEBUG via `commons-auy`; o adaptador HTTP já exige `auth-auy/std` | desligado |
| `auth-auy-adapters` `std` | encaminha `std` ao núcleo e aos adaptadores habilitados | desligado |
| `auth-auy-adapters` `conditional-ui` | encaminha para `auth-auy-webauthn?/conditional-ui` | desligado |
| `auth-auy-adapters` `mfa-totp`, `mfa-totp-qr`, `mfa-webauthn`, `mfa-recovery-codes`, `mfa-password` | reexporta o adaptador correspondente e suas capacidades | desligado |
| `auth-auy-adapters` `action-receipts`, `action-receipts-blake3` | reexporta recibos; a segunda liga `blake3` | desligado |

`auth-auy-webauthn` liga `webauthn-rs/conditional-ui` tanto em `std` quanto em `conditional-ui`;
use uma delas para evitar surpresa em builds com `--no-default-features`.
Use `cargo tree -p auth-auy --no-default-features` para provar que o núcleo não carrega
dependências de crypto, HTTP ou runtime.

## Primeiro contato

O exemplo executável é [`crates/auth-auy/examples/quickstart.rs`](../../crates/auth-auy/examples/quickstart.rs):

```bash
cargo run -p auth-auy --features std --example quickstart
```

O caminho mínimo tem quatro passos: construir o `AuthEngine` com store e política, chamar
`sign_in` com uma `VerifiedIdentity`, chamar `authorize` com um `AccessRequest` e revogar a sessão
no logout. O guia detalhado está em [`01`](01-engine-sessao-autorizacao.md).

```rust
use std::sync::Arc;
use auth_auy::{AuthEngine, DenyAllPolicy, MemorySessionStore};

let engine = AuthEngine::builder(Arc::new(MemorySessionStore::new()))
    .policy(Arc::new(DenyAllPolicy::new()))
    // .factor(Arc::new(seu_fator)) // opcional; habilita step-up
    .build();
let _ = engine;
```

`DenyAllPolicy` nega tudo; é o ponto de partida seguro. `PolicyFn` embrulha uma política pura e
`AuthzPolicy` customizada atende regras com estado de leitura. Sem `.policy(...)`, `build()` não
existe em tempo de compilação (`MissingPolicy`/`PolicyConfigured`).

## O que escolher

| Situação | Caminho |
|---|---|
| Sessão humana, autorização por requisição e step-up comuns | `AuthEngine` + `SessionStore` + `AuthzPolicy` + `SecondFactor` |
| Login federado | `AuthFlow` no núcleo + adaptador do provedor no root (`OidcProvider`/`OAuthOnlyProvider` de referência no harness) |
| Fator TOTP com QR | `auth-auy-totp` + feature `qr` (ou fachada `mfa-totp-qr`) |
| Passkey/WebAuthn | `auth-auy-webauthn`; RP ID e origens sempre fixados no servidor |
| Códigos de recuperação | `auth-auy-recovery`; Argon2id fora do executor async em produção |
| Senha local, troca e reset por token | `auth-auy-password` (Argon2id, `ProviderKind::Local`, `PasswordResetService`) |
| Usuário perdeu todos os acessos | `ManualRecoveryEngine` + `ManualTrustedVerification` emitida pelo root; ver [`09`](09-recuperacao-e-ciclo-de-vida.md) |
| Agente ou automação agindo em nome de humano | `DelegationGrant`/`VerifiedDelegation`, `VerifiedMandate`, `ConfirmationPolicy` |
| Prova offline de uma decisão/ação | `ReceiptBody` + `auth-auy-receipts` |
| HTTP/browser | `router-auy` 0.5.0 no root; o harness mostra a ponte pronta |
| Permissões por operação/tenant em rota autenticada | `auth-auy-rbac` + `auth-auy-router` (`RbacPolicyLoader`, `AccessTable`, `HttpAuthorizer`); ver [`10`](10-rbac-e-adaptador-router.md) |

## Limites que continuam valendo

- O núcleo não autentica senha, não conversa com provedor, não guarda cookie e não cria chave; senha
  local e reset por token ficam no adaptador `auth-auy-password`, com `ProviderKind::Local` e
  senha/recovery em `Aal1`.
- `VerifiedIdentity`/`VerifiedEmail` são opacos; `SubjectId` é pseudônimo criado no adaptador com
  pepper do root. CPF, e-mail, token, código e segredo não aparecem em `Debug`, erro, log ou golden.
- O `id_token` nunca autoriza API; APIs usam `access_token` conforme o destino.
- O crate não bloqueia colagem/autofill nem impõe composição/rotação de senha, e não entrega tela
  de login (a referência de UI está no template/html e no harness).
- Certificado digital ICP-Brasil não está integrado (`ADR-auth-012`); o provedor público anterior
  foi removido e os requisitos de certificado/disponibilidade estão em
  [`design/08`](../design/08-certificado-digital-icp-e-disponibilidade.md). BLAKE3 é opt-in e não
  é FIPS; PQC/ML-DSA não está implementado (`docs/design/05`).

[Próximo →](01-engine-sessao-autorizacao.md)
