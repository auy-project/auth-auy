[← Anterior: Visão geral](00-instalacao-e-features.md) · [Índice](README.md) · [Próximo →](02-login-e-identidade.md)

# 01 — Caminho rápido: engine, sessão e autorização

**Status: operacional.** Provado localmente por
[`tests/engine.rs`](../../crates/auth-auy/tests/engine.rs), [`tests/ui`](../../crates/auth-auy/tests/ui)
e pelo exemplo [`quickstart.rs`](../../crates/auth-auy/examples/quickstart.rs).

## O fluxo em cinco passos

```text
root: store + AuthzPolicy + fatores opcionais
  → engine.sign_in(identidade verificada, sessão, política, agora)
  → engine.authorize(sessão, AccessRequest, agora)
  → engine.require_step_up / complete_step_up (quando a política pedir)
  → engine.revoke(sessão) no logout
```

O `AuthEngine` coordena portas injetadas; ele não fala HTTP, não conhece cookie e não lê relógio
global. `now`, `SessionId` e `VerifiedIdentity` sempre vêm de fora.

## 1. Construir o engine

```rust
use std::sync::Arc;

use auth_auy::{AuthEngine, Decision, DenyReason, MemorySessionStore, PolicyFn};

let store = Arc::new(MemorySessionStore::new());
let engine = AuthEngine::builder(store)
    .policy(Arc::new(PolicyFn::new(|_context, request| {
        match request.target().action().as_str() {
            "orders:read" => Decision::Permit,
            _ => Decision::Deny {
                reason: DenyReason::PolicyDenied,
            },
        }
    })))
    // .factor(Arc::new(totp_factor)) // opcional; a ordem de registro importa
    // .future_skew(auth_auy::Duration::from_secs(30))
    .build();
```

- `build()` só existe depois de `.policy(...)`: o tipo de estado `MissingPolicy` não tem
  `build`; tentar fechar o builder sem política é erro de compilação
  (`tests/ui/ui.engine_policy_required.rs`).
- `DenyAllPolicy::new()` é o default seguro para começar; `PolicyFn` embrulha uma função pura.
  Para regras que leiam estado somente-leitura, implemente `AuthzPolicy` diretamente.
- `.factor(...)` pode ser chamado várias vezes; `require_step_up` percorre os fatores na ordem
  registrada. Sem fator, uma política que exija step-up devolve `NotConfigured` ou
  `EnrollmentRequired`, nunca `Permit`.

## 2. Criar a sessão com `sign_in`

```rust
use auth_auy::{
    AssuranceLevel, AuthenticationMethod, Duration, ProviderKind, SessionId, SessionPolicy,
    SubjectId, Timestamp, VerifiedIdentity,
};

let now = Timestamp::from_unix_seconds(1_700_000_000);
let identity = VerifiedIdentity::from_provider_evidence(
    ProviderKind::Google,
    SubjectId::try_new("subject-7f3a9c2d4e")?,
    AssuranceLevel::Aal2,
    AuthenticationMethod::Federated,
    None,
)?;
let session_id = SessionId::try_new("session-0123456789")?;
let session_policy = SessionPolicy::new(Duration::from_secs(3_600));
let session = engine.sign_in(identity, session_id.clone(), &session_policy, now).await?;
```

O que `sign_in` faz:

1. rejeita `SessionPolicy` de duração zero e overflow na soma `now + lifetime`;
2. cria `Validity` explícita e grava `auth_time = Some(now)` no `AmrLedger`;
3. registra uma entrada `ProofPurpose::Login` para cada método declarado em `identity.methods()`;
4. persiste `HumanSession` inteira no `SessionStore` e devolve a cópia salva.

Em produção, a identidade vem do adaptador de provedor verificado ([`02`](02-login-e-identidade.md)),
não de input direto do usuário. `from_provider_evidence` e `from_verified_flow` são construtores
do contrato para o root/adaptador; não aceite campos de formulário como identidade.

## 3. Autorizar cada requisição

```rust
use auth_auy::{
    AccessRequest, ActionId, Decision, DestinationId, EffectClass, PurposeId, RequestTarget,
    ResourceRef, TenantId, TenantScope,
};

let request = AccessRequest::try_new(
    RequestTarget::try_new(
        ActionId::try_new("orders:read")?,
        ResourceRef::try_new("orders:42")?,
        TenantScope::Tenant(TenantId::try_new("tenant-a")?),
        DestinationId::try_new("api-orders")?,
        PurposeId::try_new("checkout")?,
    ),
    EffectClass::ReadOnly,
);

match engine.authorize(&session_id, &request, now).await? {
    Decision::Permit => { /* só aqui o handler executa */ }
    Decision::StepUp { policy } => { /* desafiar ou negar; ver 03 */ }
    Decision::Deny { .. } => { /* 403 sem efeito */ }
    Decision::RequireEnrollment { .. }
    | Decision::Review { .. }
    | Decision::Confirm { .. } => { /* nunca executa o efeito */ }
}
```

Regras da decisão:

- `AuthzPolicy::decide` é a única política por requisição; só `Decision::Permit` autoriza.
- `authorize` carrega somente sessão ativa e monta `Authority::Human`; sessão inexistente,
  expirada ou revogada devolve `Deny { reason: Unauthenticated }`.
- Erro de `SessionStore` é propagado como `Err`; jamais vira `Permit`.
- `authorize` cobre o caminho humano. Delegação de agente e mandato continuam no contrato de
  baixo nível (`DelegationPolicy`/`MandatePolicy`, [`05`](05-risco-autorizacao-delegacao.md)).
- `StepUp`, `RequireEnrollment`, `Review` e `Confirm` não são permissão; o handler não pode
  executar efeito até nova decisão `Permit` (e, para `Confirm`, também o ledger do router).

## 4. Revogar e inspecionar

```rust
engine.revoke(&session_id).await?;
assert!(engine.active_session(&session_id, now).await?.is_none());
```

`revoke` muda o status para `SessionStatus::Revoked` e persiste; é idempotente para sessão
inexistente. `session(&id)` carrega sem julgar tempo, útil para a UI mostrar “expirada” ou
“encerrada”; `active_session(&id, now)` só devolve a sessão ativa dentro de `[issued_at, expires_at)`.
Nunca use `session()` para autorizar.

`SessionView` não tem campo `authorized`; carrega `SessionId`, `SubjectId`, `Assurance`, `AmrLedger`,
`Validity`, `SessionStatus` e `credential_epoch`. `SessionState` (`locked`, `expiring`, `expired`,
`recovery-available`, `logged-out`) e `Lang` servem à projeção semântica do root. `HumanSession`
mantém identidade e visão coerentes: `HumanSession::try_new` rejeita subjects divergentes.

## 5. Guardar sessões em produção

`SessionStore` é uma porta assíncrona com futures boxed (`Send`). O root escolhe Redis, SQL,
cifra e serialização; o núcleo não vê backend.

```rust
use auth_auy::{
    AuthError, BoxFuture, CredentialEpoch, HumanSession, SessionId, SessionStore, SubjectId,
};

struct StoreDoSeuServico {
    // pool, prefixo de chave, TTL explícito, política de cifra
}

impl SessionStore for StoreDoSeuServico {
    fn save<'a>(&'a self, _session: &'a HumanSession) -> BoxFuture<'a, Result<(), AuthError>> {
        // O backend real persiste a sessão completa; o esqueleto falha fechado em vez
        // de devolver Ok silencioso enquanto não há implementação.
        Box::pin(async move { Err(AuthError::unavailable("session_store")) })
    }

    fn load<'a>(
        &'a self,
        _id: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<HumanSession>, AuthError>> {
        Box::pin(async move { Err(AuthError::unavailable("session_store")) })
    }

    fn remove<'a>(&'a self, _id: &'a SessionId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move { Err(AuthError::unavailable("session_store")) })
    }

    fn credential_epoch<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        Box::pin(async move { Err(AuthError::unavailable("session_store")) })
    }

    fn invalidate_subject<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        Box::pin(async move { Err(AuthError::unavailable("session_store")) })
    }
}
```

O esqueleto acima é ilustrativo e falha fechado até ser substituído pelo backend real.

Requisitos que o backend precisa cumprir:

- **Salvar a sessão inteira** (`identity` + `session`); não reconstrua `VerifiedIdentity` a partir
  de e-mail, cookie ou header.
- **`load` devolve `None`** para sessão inexistente; **`remove` é idempotente**.
- **Erros redigidos**; lock/backend indisponível deve virar `AuthError` retentável, nunca sessão
  vazia/`Permit`.
- **TTL e limpeza**: o engine já rejeita sessão fora de `Validity` pelo relógio injetado, mas o
  store deve aplicar TTL/limpeza e permitir revogação imediata.
- **Rotação**: após login, elevação, troca de conta ou reautenticação, gere um novo `SessionId`
  opaco, salve com o novo id e remova o antigo (veja `rotated_session_cookie` em [`07`](07-integracao-web-router-template.md)).
- **Thread-safety e atomicidade** para a sua concorrência; não segure lock Rust através de `.await`
  em implementações customizadas.
- **Época de credencial**: `credential_epoch` começa em `CredentialEpoch::INITIAL` e só cresce;
  `invalidate_subject` avança a época e invalida todas as sessões do sujeito atomicamente. O
  `AuthEngine` grava a época no `sign_in` e rejeita sessão de época antiga em `active_session`/
  `authorize`; `AuthEngine::revoke_subject` é o atalho. Troca/reset/remoção de credencial deve
  chamar essa invalidação. Ver [`09`](09-recuperacao-e-ciclo-de-vida.md).

`MemorySessionStore` e `SystemClock` existem só com a feature `std` e servem a testes/protótipos de
processo único (`MemorySessionStore` usa `Mutex<BTreeMap<...>>`); não são persistência de produção.

## Tempo, dados sensíveis e erros

- Injete um único relógio por requisição (`now`); em produção, `SystemClock::now()` é apenas uma
  conveniência de borda. O domínio não lê relógio global.
- Não coloque token, cookie, senha, CPF, e-mail ou `id_token` em `AccessRequest`, `Debug`, log ou
  erro. `AccessRequest` usa IDs opacos e `TenantScope` explícito.
- `AuthError` carrega `code`, `message`, `reproduce`, `hint?`, `retryable?`; `reproduce` aponta um
  comando existente e nunca inclui segredo. Mapeie na borda HTTP conforme [`08`](08-operacao-diagnostico-producao.md).

## Prova local

```bash
cargo run -p auth-auy --features std --example quickstart
cargo test -p auth-auy --features std --test engine --locked
cargo test -p auth-auy --locked   # inclui trybuild de política obrigatória
```

Em caso de dúvida sobre o contrato, leia `crates/auth-auy/src/engine.rs`, `session.rs` e os testes
`tests/engine.rs`/`tests/ui`.

[← Anterior: Visão geral](00-instalacao-e-features.md) · [Índice](README.md) · [Próximo →](02-login-e-identidade.md)
