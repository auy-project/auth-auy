# ADR-auth-022 — Engine ergonômico, sessão e store em memória

- **Status:** aceito
- **Data:** 2026-12-22
- **Escopo:** `auth-auy` e fachada `auth-auy-adapters`

## Contexto

A revisão de usabilidade apontou que o núcleo era rigoroso, mas exigia que o consumidor
escrevesse a orquestração de sessão, step-up e autorização quase inteira: não existia
`SessionStore` nem `AuthEngine`, o `AuthFlow` não expunha os valores brutos dos handles, a
construção de `ReceiptBody` era verbosa e a feature `std` do núcleo estava vazia. A fachada
`auth-auy-adapters` apenas reexportava módulos e não encaminhava `std`/`conditional-ui`.

O controle avançado (portas próprias, store durável, fatores customizados, política de negócio)
continua sendo um requisito do projeto; a melhoria precisa ser uma camada opcional sobre o
mesmo contrato, sem esconder defaults inseguros.

## Decisão

1. Adicionar ao núcleo puro:
   - `SessionStore` como porta assíncrona `save`/`load`/`remove` de `HumanSession`;
   - `AuthEngine` + `AuthEngineBuilder` com tipestate obrigatório de `AuthzPolicy` antes de
     `build` (erro de compilação provado em `tests/ui/ui.engine_policy_required.rs`);
   - `AuthEngine::{sign_in, active_session, authorize, revoke, require_step_up,
     complete_step_up}` com sessão, ledger, autorização e step-up;
   - `SessionPolicy`, `StepUpAction`, `StepUpProof`;
   - `PolicyFn` como adaptador de política pura por função;
   - `SessionView::{with_assurance, record_factor}` e `HumanSession::record_factor`;
   - `ReceiptBody::builder`/`ReceiptBodyBuilder` e `ActorSnapshot::from_human_session`;
   - `as_str` em `AuthState`/`AuthNonce`/`PkceVerifier` para o adaptador montar URL/cookie,
     mantendo `Debug`/`Display` redigidos.
2. A feature `std` do núcleo passa a oferecer `MemorySessionStore` e `SystemClock` em
   `auth_auy::std_support` (reexportados no root quando `std` está ligada). O default continua
   `[]`, `no_std + alloc`, sem dependências normais.
3. `auth-auy-adapters` encaminha `std` e `conditional-ui` para os adaptadores opcionais; a
   fachada continua apenas reexportando, sem subscriber ou política default permissiva.
4. O caminho avançado permanece inalterado: quem precisa de store durável, provider OIDC,
   política de negócio, delegação ou fator customizado usa `AuthFlow`/`SecondFactor`/
   `AuthzPolicy`/`SessionStore` diretamente ou registra as portas no engine.
5. O provider OIDC/OAuth de referência continua no harness não publicado; a exceção de advisory
   da ADR-auth-017 não é estendida a crates publicados.

## Consequências

- Aplicações simples conseguem iniciar sessão, autorizar, exigir step-up e revogar com
  `AuthEngine::builder(store).policy(...).factor(...).build()` e `MemorySessionStore` sob
  `std`; a política continua obrigatória em compilação e o default do builder é `DenyAllPolicy`
  apenas como fallback inalcançável do tipestate.
- `AuthEngine::authorize` cobre autoridade humana (`HumanSession`); delegação/mandato continuam
  no caminho de baixo nível e não são ampliados implicitamente pelo engine.
- `MemorySessionStore` é processo-local e para testes/protótipos; produção multi-instância deve
  injetar um store durável e reconstruir `HumanSession` pelos construtores validados.
- O núcleo continua sem HTTP, OIDC, JWT/JWKS, KDF, RNG ou criptografia; o provider e a
  persistência de sessão continuam fronteiras do root/adaptador.
- Custo: mais tipos públicos no núcleo e uma feature `std` com estado em memória; ambos são
  opt-in e documentados em `MODULE.md`, `auth.contract` e `USAGE.md`.
