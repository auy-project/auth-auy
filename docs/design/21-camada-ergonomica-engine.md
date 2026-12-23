# auth-auy — melhoria A10: caminho ergonômico com engine e store

> **Status:** executado e verificado localmente junto com o workspace `0.1.0` candidato; sem
> publicação. Autoridade: [`../../MODULE.md`](../../MODULE.md); decisão:
> [`../adr/0022-engine-ergonomico-sessao-memoria.md`](../adr/0022-engine-ergonomico-sessao-memoria.md).

## Objetivo

Reduzir a cerimônia do consumidor sem abrir mão das portas, do fail-closed e do controle
avançado: uma aplicação comum deve conseguir abrir sessão, autorizar, exigir step-up e revogar
com o `AuthEngine`, enquanto store durável, provider OIDC e política de negócio continuam
injetados pelo root.

## Passos executados

1. **Sessão persistível por porta.** Criada `SessionStore` assíncrona (`save`/`load`/`remove`)
   em `src/engine.rs`; `HumanSession` ganhou `record_factor`; `SessionView` ganhou
   `with_assurance` e `record_factor` (sem campo `authorized`).
2. **Engine puro.** `AuthEngine` recebe `Arc<dyn SessionStore>`, `Arc<dyn AuthzPolicy>`,
   `AssurancePolicy`, `StepUpPolicy`, `second_factors` e `future_skew`; oferece `sign_in`,
   `active_session`, `authorize`, `revoke`, `require_step_up`, `complete_step_up` e acessores
   `store`/`policy`.
3. **Tipestate de política.** `AuthEngineBuilder<MissingPolicy>` não tem `build`; só
   `.policy(...)` produz `PolicyConfigured`. O fallback interno é `DenyAllPolicy`, sem bypass.
4. **`std` opcional.** `MemorySessionStore` (`Arc<Mutex<BTreeMap<SessionId, HumanSession>>>`,
   travas curtas, sem await com guarda) e `SystemClock` em `std_support`; `lib.rs` reexporta sob
   `feature = "std"`. O default continua vazio e `no_std + alloc`.
5. **Política ergonômica.** `PolicyFn` implementa `AuthzPolicy` para uma função pura; erros de
   store/política continuam negando, nunca elevando.
6. **Login e recibos.** `AuthState`/`AuthNonce`/`PkceVerifier::as_str()` para montar URL/cookie
   com `Debug`/`Display` redigidos; `ReceiptBody::builder`/`ReceiptBodyBuilder` e
   `ActorSnapshot::from_human_session`.
7. **Fachada.** `auth-auy-adapters` passou a encaminhar `std` e `conditional-ui` além de
   `telemetry`; não adiciona dependência normal, store ou subscriber global.
8. **Testes e documentação.**
   - `tests/engine.rs`: sessão/authorize/revoke, step-up com fator real de teste, política
     negando, `StepUpProof` de método/identidade divergente, store sem sessão.
   - `tests/ui/ui.engine_policy_required.rs` (+ `.stderr`) e `tests/ui-pass/engine_builder.rs`.
   - `login_handles_expose_raw_for_redirect_and_keep_debug_redacted`.
   - `examples/quickstart.rs` executável com `--features std`.
   - `MODULE.md`, `auth.contract`, `USAGE.md`, `README.md`, `CHANGELOG.md`, `SKILL.md`,
     `llms.txt`, `llms-full.txt`, `docs/README.md` e `docs/usage/README.md` alinhados.

## DoD verificável

- [x] `AuthEngine::builder(store).build()` sem `.policy(...)` falha em compilação pelo motivo
      `MissingPolicy` (fixture `.stderr` revisado); o par `ui-pass` compila com política.
- [x] `sign_in` persiste via `SessionStore`, recusa store ausente/erro; `authorize` nega sessão
      inativa/revogada e erro de store; `revoke` muda o status.
- [x] `complete_step_up` recusa método/handle/propósito divergentes, registra `AmrEntry` e só
      eleva assurance; política sem fator devolve `NotConfigured`/`EnrollmentRequired`.
- [x] `cargo run -p auth-auy --features std --example quickstart` executa sessão/authorize/revoke.
- [x] `cargo test -p auth-auy --all-features` e `--no-default-features` verdes; `cargo clippy
      -p auth-auy --all-targets --all-features --locked -- -D warnings` verde.
- [x] `./tools/verify.sh --strict` verde 2× no workspace; nenhum default de segurança afrouxado.

## Rollback

Reverter o diff de `engine.rs`/reexports/`std_support`, o `[features] std` do núcleo e a
propagação da fachada, e remover fixtures/exemplo/ADR-022; os APIs prévios (`AuthFlow`,
`AmrLedger`, `AuthzPolicy`, `SessionView`, `ReceiptBody` direto) permanecem funcionais.

## Limites

`MemorySessionStore` não é persistência de produção nem compartilhada entre processos;
`AuthEngine::authorize` cobre autoridade humana e não amplia delegação/mandato; o provider
OIDC/OAuth de referência continua no harness não publicado (ADR-auth-017).
