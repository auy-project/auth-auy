---
name: auth-auy
description: >
  Use auth-auy for pure authentication/authorization contracts, verified identity,
  step-up/MFA, action receipts and optional Rust adapters; load when designing,
  implementing, reviewing or migrating code that consumes auth-auy.
category: rust
version: "0.1.0"
tags: [rust, authentication, authorization, mfa, webauthn, receipts]
license: "MIT OR Apache-2.0"
---

# auth-auy — uso correto

Use quando o código precisa compilar contra o contrato real do workspace `auth-auy` `0.1.0`
(ainda não publicado). A autoridade é [`MODULE.md`](MODULE.md); `USAGE.md`, `llms*.txt` e
`docs/implementation/` são derivados. Em conflito, `MODULE.md`, rustdoc e testes verdes vencem.

## Objetivos

- Manter o núcleo `auth-auy` puro: `no_std + alloc`, sem I/O, relógio global, RNG, HTTP,
  JWT/JWKS, KDF ou criptografia; tempo, stores, chaves e protocolo entram por porta/adaptador.
- Representar identidade com `VerifiedIdentity`/`VerifiedEmail` opacos e `SubjectId` pseudônimo
  (`ProviderKind` fechado; Gmail é política de domínio, não provedor).
- Consumir `AuthFlow` por capacidade: `AuthFlow::start` é OIDC (`state`/`nonce`/PKCE) e
  `AuthFlow::start_oauth_only` cobre GitHub/Discord sem nonce; `verify_nonce_and_pkce` (OIDC) e
  `verify_pkce` (OAuth-only) consomem uma vez; replay, expiração e provedor divergente negam. O
  adaptador obtém os valores brutos só por `as_str()` dos handles ao montar URL/cookie.
- Usar o caminho simples `AuthEngine::builder(store).policy(...).factor(...).build()` para
  sessão/autorização/step-up; `build` exige `PolicyConfigured` e erro de store nunca vira
  `Permit`. `MemorySessionStore`/`SystemClock` são `std` processo-local; produção injeta store
  durável. Store, política, fator e delegação customizados continuam pelas portas de baixo nível.
- Tratar MFA como elevação: `AmrLedger` + `StepUpPolicy` com frescor estrito e métodos
  explicitamente registrados; recovery padrão é `Aal1` e não é step-up; `with_explicit_step_up()`
  é opt-in explícito do root e devolve prova `Aal2`. `StepUpAction::Challenge { offer }` carrega
  `offer.presentation()` (ex.: JSON WebAuthn); em step-up use a oferta do engine e não chame
  `begin_authentication` de novo (isso criaria segunda cerimônia).
- Fazer `AuthzPolicy::decide` a única decisão por requisição; default deny; só `Decision::Permit`
  autoriza; `StepUp`/`RequireEnrollment`/`Review`/`Confirm` não são permissão.
- Separar sujeito, agente e delegação/mandato; `ConfirmationPolicy` exige humano fresco e nunca
  deixa o agente confirmar o próprio efeito.
- Emitir/verificar recibos com `ReceiptBody` canônico e `HashAlgorithm` declarado; SHA-256 é
  default, BLAKE3 é feature fail-closed, Ed25519 fica no adaptador com key ring público;
  `ReceiptBody::builder()` e `ActorSnapshot::from_human_session` são o caminho ergonômico.
- Injetar `HardeningGate` nos adaptadores e admitir antes de consumir desafio/KDF; executar
  Argon2id fora do executor async (`BlockingRecoveryKdf` de referência) e manter mesma contagem
  de KDF para sujeito inexistente/código inválido.
- Instrumentar só com `telemetry` opt-in (`auy_trace!`/`auy_trace_result!`), sem subscriber
  global e sem segredo/PII em campos; sem subscriber o caminho não lê relógio.
- Usar adaptadores opcionais por feature (`auth-auy-adapters`) em vez de trazer crypto/HTTP ao
  núcleo; fechar a fronteira com `./tools/verify.sh --strict` e medir com os benchmarks do harness.
- Para enrollment TOTP com QR, ligar `qr`/`mfa-totp-qr` e usar `TotpFactor::provisioning` ou
  `TotpProvisioning::new` + `TotpQrOptions`/`QrLogo`; o SVG contém o segredo, nunca vai para
  log/cache público, e o logo aceita apenas PNG/JPEG/WebP ≤ 1 MiB com padding/borda.
- Fechar recuperação de conta: senha local em `auth-auy-password` (`ProviderKind::Local` só
  `Aal1`, `PasswordAuthenticator`, `PasswordResetService` com token de uso único); TOTP confirma
  segredo com `confirm_enrollment_code` antes de `set_secret`; WebAuthn remove passkey;
  recovery instala/rotaciona verifier e consome no login; troca/reset/remoção de credencial avança
  a época via `SessionStore::invalidate_subject` (`AuthEngine::revoke_subject`). Reset manual de
  último recurso usa `ManualTrustedVerification` emitida pelo root após autenticar/autorizar o
  administrador, com `CredentialResetRegistry` completo; nunca uma flag/string solta.

## Não objetivos

`auth-auy` não é servidor OIDC/OAuth, cliente HTTP, gerenciador de sessão/cookies de produção,
framework web, KMS/HSM, tela de login, antivírus nem assinatura pessoal/qualificada. Certificado
digital nativo ICP-Brasil segue adiado (`ADR-auth-012`); entra via gov.br até gatilho explícito.

## Restrições duras

1. Nada de `unwrap`, `expect`, `panic`, indexação, cast, `unsafe` ou `HashMap` na decisão; erros
   fechados com `code`, `message`, `reproduce`, `hint?`, `retryable?` sem segredo/PII.
2. `ProviderKind::Unknown` e ausência de política/store/fator/chave negam ou devolvem
   `NotConfigured`/`EnrollmentRequired`; nunca fallback permissivo. `AuthEngineBuilder` sem
   `AuthzPolicy` não compila; `PolicyFn` é só adaptador de política pura, não bypass.
3. `VerifiedEmail` só com `email_verified` verdadeiro; `VerifiedIdentity` só via evidência do
   provedor; `AuthFlow::complete` exige todas as provas consumidas e provedor igual; OIDC usa
   `start` + nonce e OAuth-only usa `start_oauth_only` sem nonce (`verify_pkce`).
4. `StepUpPolicy::evaluate` exige `auth_time` presente, prova dentro do frescor estrito
   (`elapsed < max_age`), método no `MethodSet` e perfil registrado elegível; `max_age = 0` nunca
   satisfaz; prova futura além do skew é `Denied`.
5. `AccessRequest` exige alvo, tenant/escopo, audiência e propósito explícitos; `AccessContext`
   carrega `Authority::Human` ou `Authority::Delegated`; `SessionView` não tem `authorized`.
6. `Scope` não aceita wildcard/vazio; `Money` é inteiro em unidade menor + moeda; mandate expirado,
   audiência errada ou valor divergente é negado.
7. `ActionClaim`/`ReceiptBody` não carregam payload cru nem `Value`; `ReceiptId` é derivado do
   CBOR canônico sem a assinatura; `Debug` redige sujeito/segredo.
8. `Ed25519ReceiptVerifier` sem chave confiável falha fechado; `kid` duplicado/desconhecido e
   suíte divergente são rejeitados; `blake3` sem feature devolve `unsupported`.
9. TOTP: `skew_steps <= 2`, dígitos 6..=8, passo 15..=120 s; replay/consumo atômico pelo store.
   Recovery: 256 bits, Argon2id, uso único, falha uniforme – nunca reutilize código; default
   `Aal1`/não step-up, `with_explicit_step_up()` é opt-in e devolve `Aal2`.
   WebAuthn: RP ID e origens fixados no servidor; rejeite userinfo/wildcard; no step-up, o JSON
   de opções chega em `ChallengeOffer::presentation()` e não se chama `begin_authentication` de
   novo.
10. Harness `auth-auy-harness` é referência `publish = false`; provedores OIDC/OAuth reais exigem
    validação manual/evidência (ver `docs/implementation/11-aceite-release-e-manual.md`). Não
    copie `openidconnect`/`oauth2` para o núcleo. Gols/benchmarks: `cargo bench -p
    auth-auy-harness --all-features --bench auth`; evidência em `docs/evidence/`.
11. Época e recuperação: `SessionStore` customizado implementa `credential_epoch` e
    `invalidate_subject`; `SessionView` carrega a época; troca/reset/remoção de credencial chama
    `AuthEngine::revoke_subject` (ou a invalidação do serviço de reset). `PasswordResetService`
    usa token aleatório de 256 bits, Argon2id, TTL, consumo atômico e invalida sessões; falha
    após consumo nunca reabre token. Reset manual exige `TrustedAdministrator` ativo,
    `ManualTrustedVerification` não expirada/alvo distinto, `CredentialResetRegistry` não vazio
    e admin no mesmo `SessionStore`; o root autentica/autoriza o administrador antes de construir
    os objetos. Em `ProviderKind::Local`, senha/recovery são sempre `Aal1`; TOTP/passkey fortes
    podem `Aal2` dentro do teto; `Federated`/`Unknown` são rejeitados.

## Leitura recomendada

`MODULE.md` → [`docs/usage/README.md`](docs/usage/README.md) → `USAGE.md` §Caminho rápido →
`crates/auth-auy/auth.contract` → `src/engine.rs`/`src/lib.rs`/rustdoc → `tests/ui` e
`tests/core_contract.rs` → `llms-full.txt`. Em dúvida sobre um nome, leia o export real em
`src/lib.rs`; não invente helper.
