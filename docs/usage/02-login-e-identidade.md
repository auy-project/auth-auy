[← Anterior: Engine e sessão](01-engine-sessao-autorizacao.md) · [Índice](README.md) · [Próximo →](03-mfa-assurance-step-up.md)

# 02 — Login OIDC/OAuth, provedores e identidade verificada

**Status: operacional local; provedores reais `manual pendente`.** O núcleo é provado por
`crates/auth-auy/src/login.test.rs` e `tests/core_contract.rs`; o protocolo de referência é
provado no harness com HTTP dublê em `harness/auth-web/tests/providers*.rs` e
`oauth_only.rs`. Nenhum provedor real foi homologado aqui.

## Fronteira

| Quem | Faz | Não faz |
|---|---|---|
| `auth-auy::AuthFlow` | máquina de estados single-use de `state`/`nonce`/PKCE e conclusão | HTTP, troca de código, validação de JWT/JWKS |
| Adaptador do provedor (ou `OidcProvider`/`OAuthOnlyProvider` do harness) | monta URL, troca código, valida `id_token`/perfil, pseudonimiza o sujeito | decidir autorização de API, criar cookie ou sessão |
| Root | gera entropia, guarda estado transitório, chama o provedor, cria `VerifiedIdentity` e chama `sign_in` | confiar em `state`, `email` ou header sem verificação |

O harness `auth-auy-harness` é referência `publish = false`; `openidconnect`, `oauth2`,
`jsonwebtoken` e HTTP não entram nos crates publicados do núcleo.

## 1. Iniciar a tentativa no root

Gere `state`, `nonce` e o verifier PKCE com CSPRNG no root (nunca com `rand`/`now` no domínio),
valide os handles e persista o estado transitório em cookie de uso único ou store do servidor:

```rust
use auth_auy::{AuthFlow, AuthNonce, AuthState, PkceVerifier, ProviderKind, Timestamp};

let state = AuthState::try_new("state-0123456789abcdef")?;
let nonce = AuthNonce::try_new("nonce-0123456789abcdef")?;
let verifier = PkceVerifier::try_new(
    "pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz",
)?;
let expires_at = Timestamp::from_unix_seconds(1_700_000_600);

let mut flow = AuthFlow::start(
    ProviderKind::Google,
    state.clone(),
    nonce.clone(),
    verifier.clone(),
    expires_at,
)?;
```

- `AuthState`/`AuthNonce` aceitam 16..=256 bytes ASCII seguros; `PkceVerifier` aceita 43..=128
  (RFC 7636). `as_str()` é o único acesso bruto, para montar URL/cookie no adaptador.
- `AuthFlow::start` é a entrada **OIDC** (`ProviderKind::Google`, `Apple`): exige
  `AuthNonce`, rejeita provedor fora de `FlowCapability::Oidc`, `ProviderKind::Unknown` e
  expiração zero. Para `GitHub`/`Discord` (`OAuthOnly`), use
  `AuthFlow::start_oauth_only(provider, state, pkce_verifier, expires_at)?`: o fluxo não tem
  nonce e rejeita provedor OIDC ou `Unknown`.
- `Debug`/`Display` dos handles são redigidos; não logue nem grave o verifier em claro fora do
  armazenamento transitório.

## 2. Montar a URL no adaptador

O adaptador recebe `state.as_str()`, `nonce.as_str()` e `verifier.as_str()`. Com o provedor de
referência do harness:

```rust
// `provider` é OidcProvider/OAuthOnlyProvider configurado com endpoints fixos.
let url = provider.authorization_url(state.as_str(), nonce.as_str(), verifier.as_str())?;
// OAuth-only (GitHub/Discord) não usa nonce:
// let url = provider.authorization_url(state.as_str(), verifier.as_str())?;
```

`OidcProvider::authorization_url` usa code + PKCE S256, adiciona escopos e devolve o
`redirect_uri` exato configurado. `OAuthOnlyProvider` usa o mesmo esquema sem `nonce`. A URL é
dado do adaptador; nunca aceite endpoint, `redirect_uri` ou host vindos do request.

## 3. Callback: consumir `state`, trocar código e validar

A ordem recomendada no root:

1. Leia `code`/`state` da query (ou `form_post`) e responda com headers `no-store`/`no-referrer`.
2. `flow.callback(&state_recebido, now)?` consome o `state` e falha em replay/mismatch/expiração.
3. Troque o `code` no provedor com o verifier PKCE armazenado e valide `id_token`/perfil usando o
   `nonce` esperado (no harness, `OidcProvider::exchange_and_verify`). O adaptador devolve uma
   `VerifiedIdentity`.
4. OIDC: `flow.verify_nonce_and_pkce(&nonce, &verifier, now)?` consome `nonce` e PKCE locais.
   OAuth-only: `flow.verify_pkce(&verifier, now)?` consome somente o PKCE; o fluxo não tem nonce.
5. `let identity = flow.complete(identity, now)?` só conclui no estágio `Verified`, dentro da
   validade e com o mesmo provedor.

```rust
flow.callback(&state, Timestamp::from_unix_seconds(1_700_000_100))?;
// let identity = provider.exchange_and_verify(&http, code, verifier.as_str(), nonce.as_str(), now)?;
flow.verify_nonce_and_pkce(&nonce, &verifier, Timestamp::from_unix_seconds(1_700_000_101))?;
let identity = flow.complete(identity, Timestamp::from_unix_seconds(1_700_000_102))?;
```

Para OAuth-only (GitHub/Discord), a tentativa nasce sem nonce e a conclusão usa a etapa
correspondente:

```rust
let mut flow = AuthFlow::start_oauth_only(
    ProviderKind::GitHub,
    state.clone(),
    verifier.clone(),
    expires_at,
)?;
flow.callback(&state, Timestamp::from_unix_seconds(1_700_000_100))?;
// let identity = provider.exchange_and_verify(&http, code, verifier.as_str(), now)?;
flow.verify_pkce(&verifier, Timestamp::from_unix_seconds(1_700_000_101))?;
let identity = flow.complete(identity, Timestamp::from_unix_seconds(1_700_000_102))?;
```

Estágios observáveis (`flow.stage()`): `Initiated` → `CallbackReceived` → `Verified` →
`Completed`; cancelar leva a `Cancelled` e qualquer replay/mismatch/expiração a `Failed`.
Erros são `AuthError` com código `auth.flow.single_use` (ou `auth.invalid_input`), sem ecoar
handles. Não há atalho para pular `state`/PKCE; `nonce` é obrigatório apenas no fluxo OIDC e
`verify_pkce` em fluxo OIDC (ou `verify_nonce_and_pkce` em OAuth-only) falha em `Failed`.
`AuthFlow::start` rejeita provedores `OAuthOnly` e `start_oauth_only` rejeita provedores `Oidc`.

## 4. Quem é o provedor

`ProviderKind` é fechado; Gmail não é provedor separado, é política de domínio do root/adaptador.
`ProviderKind::policy()` declara a capacidade e o teto de assurance:

| `ProviderKind` | Capacidade | `id_token` | E-mail verificado | `amr` | Assurance máx. | Nonce | PKCE |
|---|---|---|---|---|---|---|---|
| `Google` | OIDC | sim | sim | sim | `Aal2` | sim | sim |
| `Apple` | OIDC | sim | sim | não | `Aal2` | sim | sim |
| `GitHub` | OAuth-only | não | sim | não | `Aal1` | não | sim |
| `Discord` | OAuth-only | não | sim | não | `Aal1` | não | sim |
| `Unknown` | desconhecido | não | não | não | `Aal1` | sim | sim |

`ProviderPolicy` expõe ainda `max_assurance`, `requires_nonce`, `requires_pkce`,
`email_domain_policy` (hoje `Any`). Regras:

- `ProviderKind::Unknown` falha fechado em `AuthFlow::start` e `AuthFlow::start_oauth_only` e
  não cria `VerifiedIdentity`.
- Apple: e-mail relay é apenas endereço; não é identidade nem `amr`.
- Certificado digital ICP-Brasil não está integrado: não há `ProviderKind`, fluxo mTLS ou
  validação X.509; requisitos pendentes em
  [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md).
- O adaptador deve fixar issuer, endpoints, `redirect_uri`, JWKS/chaves, allowlist de algoritmos
  (sem `none`) e clock skew; nunca descobrir endpoint a partir do request.

## 5. Identidade verificada e PII

`VerifiedIdentity` só é construída por evidência verificada:

```rust
use auth_auy::{
    Assurance, AssuranceLevel, AssuranceSource, AuthenticationMethod, ProviderKind,
    SubjectId, VerifiedEmail, VerifiedIdentity,
};

let email = VerifiedEmail::try_new_verified("alice@example.invalid")?;
let identity = VerifiedIdentity::from_provider_evidence(
    ProviderKind::Google,
    SubjectId::try_new("sub-6e9bd1c7")?,
    AssuranceLevel::Aal2,
    AuthenticationMethod::Federated,
    Some(email),
)?;
```

- `from_verified_flow` exige `provider != Unknown`, `method != Unknown`, assurance dentro do teto
  declarado do provedor e e-mail somente quando o provedor suporta e-mail verificado; a fonte de
  assurance é explícita (`AssuranceSource::Provider`, `Policy` ou `Evidence`).
- `VerifiedEmail::try_new_verified` só deve ser chamada pelo adaptador depois de `email_verified`
  verdadeiro. E-mail nunca é identidade; `SubjectId` é pseudônimo derivado no adaptador com pepper
  do root (mínimo 16 bytes no harness) e não pode ser e-mail, CPF ou `sub` cru.
- `VerifiedIdentity`/`VerifiedEmail` têm `Debug`/`Display` redigidos (`<redacted>`) e acesso a
  e-mail só por `email().map(VerifiedEmail::as_str)` no root; não logue o valor bruto.
- `id_token` é validado no adaptador e descartado; ele nunca vira header de API. Se o root precisar
  guardar `access_token`/`refresh_token`, use a porta `TokenVault` (`SecretBytes`, `TokenHandle`),
  nunca cookie de sessão ou `localStorage`.

## 6. Provedores de referência no harness

`OidcProvider`/`OAuthOnlyProvider` vivem em `harness/auth-web/src/` e servem de referência
executável, não de pacote publicado:

- `OidcProviderConfig` exige `kind`, `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks`,
  `redirect_uri`, `client_id`, `client_secret` opcional, `scopes`, `trusted_audiences`,
  `allowed_algs`, `assurance`, `subject_pepper`, `clock_skew_secs`, `require_response_iss` e
  `allow_loopback_http` explícitos. `OidcProvider::new` valida URLs HTTPS (loopback só por opt-in),
  rejeita userinfo/query/fragmento no endpoint, `alg: none`, pepper curto e assurance acima do
  teto do provedor.
- `exchange_and_verify` valida o `id_token` com o `nonce` esperado, `iss`, `aud`/`azp`, `exp/iat/nbf`
  com skew limitado, assinatura/JWKS, `at_hash` quando presente e `iss` da resposta RFC 9207;
  quando `require_response_iss = true`, exige o `iss`. Erros são genéricos e não repetem token,
  código ou PII.
- `OAuthOnlyProvider` não aceita `id_token` na resposta, revalida o perfil no endpoint `/user`
  fixo e devolve `VerifiedIdentity` com `Aal1`; o `access_token` não sai da função.
- `validate_pinned_discovery` confere que um discovery pré-carregado coincide exatamente com os
  endpoints já configurados; não há descoberta dinâmica por request.
- O que é manual pendente: executar os fluxos reais de Google, Apple, GitHub e Discord em
  conta de teste/sandbox, com `form_post`, relay Apple, rotação de chaves e cookies bloqueados.
  Certificado ICP-Brasil permanece fora do contrato e com lacunas em
  [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md).
  Veja [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

## Erros e não fazer

- `AuthFlow` devolve `AuthError`; replay, expiração, divergência de provedor e cancelamento negam.
- O callback não deve gravar `code`/token em log ou analytics; use os headers de callback do root
  (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`; ver [`07`](07-integracao-web-router-template.md)).
- Não use `email` como chave estável de usuário nem aceite domínio como garantia de identidade.
- Não confie em `Authorization: Bearer` de header no handler: o destino autoriza por requisição
  ([`01`](01-engine-sessao-autorizacao.md) e [`05`](05-risco-autorizacao-delegacao.md)).

## Prova local

```bash
cargo test -p auth-auy --locked login
cargo test -p auth-auy-harness --test providers --locked
cargo test -p auth-auy-harness --test providers_claims --locked
cargo test -p auth-auy-harness --test oauth_only --locked
```

[← Anterior: Engine e sessão](01-engine-sessao-autorizacao.md) · [Índice](README.md) · [Próximo →](03-mfa-assurance-step-up.md)
