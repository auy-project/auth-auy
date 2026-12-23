[← Anterior: Operação e produção](08-operacao-diagnostico-producao.md) · [Índice](README.md)
# 09 - Recuperação e ciclo de vida de credenciais

**Status: operacional local.** Provas: `crates/auth-auy/tests/lifecycle.rs`,
`crates/auth-auy-password/tests/password.rs`, `crates/auth-auy-totp/src/tests.rs`,
`crates/auth-auy-webauthn/src/tests.rs`, `crates/auth-auy-recovery/src/tests.rs` e a composição
integrada `harness/auth-web/tests/local_flows.rs` (login local, TOTP step-up, recovery code, reset
por token e reset manual com os adaptadores reais no registro). Envio real
de token, revisão de suporte e aparelho/fator físico continuam `manual pendente`.

## O princípio

Credencial não é “para sempre” e usuário pode perder senha, aparelho TOTP, passkey ou código de
recuperação. A lib cobre a cadeia inteira sem deixar o root inventar remendos:

| Situação | Ferramenta |
|---|---|
| Esqueceu a senha | `PasswordResetService`: token aleatório de 256 bits, verifier Argon2id, TTL, uso único e invalidação de todas as sessões |
| Quer trocar a senha | `PasswordAuthenticator::change` prova a senha atual; root chama `AuthEngine::revoke_subject` |
| Perdeu/troca TOTP | `TotpFactor`: `enroll` → `confirm_enrollment`; `rotate` substitui segredo atômico; `remove` |
| Perdeu/remove passkey | `WebauthnFactor::remove_passkey` por passkey ou `delete_passkeys` para todas |
| Perdeu/troca código de recuperação | `RecoveryFactor::issue_code` → `install_verifier` (substitui); `delete_verifier` remove |
| Logout global | `AuthEngine::revoke_subject(&subject)` avança época e invalida todas as sessões |
| Perdeu **todos** os acessos | `ManualRecoveryEngine` + `ManualTrustedVerification` construída pelo root após autorização humana |

O ponto central é a **época de credencial**: `SessionStore::invalidate_subject` avança a época
do sujeito atomicamente; qualquer sessão antiga deixa de ser aceita por `AuthEngine`, mesmo que o
backend ainda conserve o registro. `SessionView` carrega a época porque `AuthEngine::sign_in`
usa a época corrente ao criar a sessão.

## 1. Senha local (`auth-auy-password`)

O núcleo continua sem senha, hash ou KDF. O adaptador é opt-in:

```toml
[dependencies]
auth-auy = { version = "0.1.0", features = ["std"] }
auth-auy-password = { version = "0.1.0", features = ["std"] }
# ou via fachada:
# auth-auy-adapters = { version = "0.1.0", features = ["std", "mfa-password"] }
```

```rust
use std::sync::Arc;
use auth_auy::ProviderKind;
use auth_auy_password::{
    PasswordAuthenticator, PasswordHasher, PasswordParams,
};

let hasher = Arc::new(PasswordHasher::new(
    PasswordParams::recommended(), // Argon2id 19 MiB, 2 iterações, 1 lane
    pepper,                        // segredo do root/KMS, 32 bytes recomendados
)?);
let gate: Arc<dyn auth_auy::HardeningGate> = gate; // throttle/lockout antes do KDF
let password = Arc::new(PasswordAuthenticator::new(
    password_store, // Arc<dyn PasswordStore>
    hasher,
    gate,
));

// Cadastro/inicialização (uma vez; falha se já existir).
password.enroll(&subject, "uma senha longa e legível").await?;

// Login: devolve VerifiedIdentity com ProviderKind::Local, Password, Aal1.
let identity = password.authenticate(&subject, "uma senha longa e legível").await?;

// Troca: prova a senha atual; depois revogue as sessões do sujeito.
password
    .change(&subject, "senha atual", "nova senha longa")
    .await?;
let epoch = engine.revoke_subject(&subject).await?;
```

Regras do adaptador:

- Não há composição/rotação obrigatória, bloqueio de colagem/autofill nem listas de senha
  proibidas; senha vazia ou acima de 1024 bytes é `InvalidInput`, e o tamanho é medido em bytes
  UTF-8 (Unicode e espaços são válidos).
- `authenticate` usa `HardeningGate::admit` antes do KDF; sujeito inexistente roda KDF dummy e
  devolve o mesmo `InvalidProof` de senha errada. Falha de store é `Unavailable` e nunca vira
  login.
- O verifier guarda parâmetros versionados; login com parâmetros antigos re-hasheia e salva após
  sucesso. O pepper nunca é guardado no verifier e precisa ser estável por deployment.
- `PasswordStore` deve implementar `save`/`delete` atômicos; `enroll` verifica a existência
  antes de salvar, então o root precisa serializar `enroll` concorrente por sujeito (ou usar um
  store que rejeite criação concorrente) para não sobrescrever uma senha existente.
- `PasswordAuthenticator` implementa `CredentialReset` (remove a senha).

## 2. Reset de senha por token

`PasswordResetService` separa emissão e conclusão. O root entrega o token pelo canal de contato
que já controla (e-mail, SMS ou suporte); a lib não fala rede nem e-mail.

```rust
let session_port: Arc<dyn SessionStore> = session_store.clone();
let resets = Arc::new(PasswordResetService::new(
    reset_store,   // Arc<dyn PasswordResetStore>
    password_store,
    Arc::clone(&hasher),
    Arc::clone(&gate),
    PasswordResetPolicy::recommended(), // TTL de 15 minutos
    session_port,
));

let token = resets.issue(&subject, now).await?;
// token.expose_for_delivery() -> &str (256 bits em hex); Debug/Display redigem.
// O root entrega o token; NUNCA loga o valor.

// Página de definição de nova senha:
let epoch = resets
    .complete(&subject, token_input, "nova senha longa", now)
    .await?;
```

Propriedades:

- `issue` gera 32 bytes aleatórios, guarda somente o verifier Argon2id e a expiração; não
  devolve se o sujeito existe para o canal externo (o root decide não vazar enumeração).
- `complete` verifica o token com KDF, consome o registro atomicamente (`consume` devolve
  `false` para replay), invalida todas as sessões do sujeito via `invalidate_subject` e só então
  grava a nova senha. Se a gravação falhar, as sessões antigas continuam invalidadas e é preciso
  emitir novo token; o token usado nunca reabre.
- Token expirado é `Expired`, token errado/ausente é `InvalidProof` (com KDF dummy no caminho
  ausente); replay é `InvalidProof`/`Replay` e nunca sucesso.
- `revoke(&subject)` remove o registro pendente. `PasswordResetService` também implementa
  `CredentialReset` (remove token pendente e senha), então pode entrar sozinho no registro
  manual.

## 3. Ciclo de vida dos fatores

### TOTP

O `TotpFactor` real tem primitivas de enrollment/rotação explícitas; a identidade primária já
autenticada é `&VerifiedIdentity`:

```rust
let secret = TotpFactor::generate_secret()?; // 160 bits, ainda não persistido
// Mostre QR/otpauth ao usuário (ver `03` e a feature `qr`) e peça o primeiro código.
totp.confirm_enrollment_code(&secret, "123456")?; // valida contra o relógio lógico
totp.set_secret(&verified_identity, secret).await?; // instala/substitui atomicamente
```

- `confirm_enrollment_code` não persiste nem consome passo; `set_secret` só deve ser chamado
  depois de `Ok`.
- Para rotação: gere outro segredo, confirme o novo código, chame `set_secret` (substitui o
  anterior) e então `AuthEngine::revoke_subject(&subject)` para invalidar sessões antigas.
- `remove_secret(&verified_identity)` apaga o segredo; `TotpFactor` implementa
  `CredentialReset` (mesmo `delete_secret`) para o reset manual. O replay de passo
  (`consume_step`) é atômico no `TotpStore`.

### WebAuthn/passkey

- `WebauthnFactor::remove_passkey(&identity, &passkey)` remove uma passkey específica (por
  exemplo, celular perdido) e devolve `true` se existia; `delete_passkeys(&identity)` remove
  todas. Ambos recebem a `VerifiedIdentity` do sujeito.
- `WebauthnFactor` implementa `CredentialReset` chamando `delete_passkeys`; a lista de passkeys
  continua vindo de `WebauthnStore::load_passkeys`.

### Recovery codes

```rust
let hasher = Arc::new(RecoveryHasher::new(
    RecoveryParams::recommended(),
    pepper_do_root,
)?);
let kdf: Arc<dyn RecoveryKdf> = Arc::new(InlineRecoveryKdf::new(Arc::clone(&hasher)));
let factor = RecoveryFactor::new(
    recovery_store, // Arc<dyn RecoveryStore>, agora com save_verifier/delete_verifier
    kdf,
    gate,
    clock,
    120, // TTL do desafio, 1..=600 s
)?;

let (code, verifier) = hasher.issue_code()?; // 256 bits; mostre `code` uma vez
factor.install_verifier(&verified_identity, verifier).await?; // instala/rotação
```

- Há **um verifier ativo por sujeito**; instalar outro substitui o anterior (rotação). Guarde o
  código fora do serviço e mostre-o apenas ao usuário; `Debug`/`Display` redigem.
- Login sem fator primário: `factor.begin_for_subject(&subject, ProofPurpose::Login)` devolve
  `ChallengeOffer` (handle + apresentação); `factor.verify_for_subject(&subject,
  offer.handle(), FactorProof::transient_bytes(code_bytes))` valida/consome o verifier e devolve
  `FactorProofResult`, do qual o root constrói a identidade local `Aal1` (ou use o
  `SecondFactor` com `VerifiedIdentity` já existente). O código é de uso único.
- O código de recuperação padrão é `Aal1` e não é elegível para step-up; o opt-in explícito do
  root é `RecoveryFactor::with_explicit_step_up()` e continua exigindo política que aceite
  recovery (ver [`03`](03-mfa-assurance-step-up.md)).
- `delete_verifier(&subject)` e `CredentialReset` removem o verifier; após rotação, chame
  `AuthEngine::revoke_subject`.

## 4. Recuperação manual confiada (`MANUAL_TRUSTED_VERIFICATION` explícito)

Quando o usuário perdeu todos os fatores, o suporte humano precisa de um caminho de último
recurso. Na lib ele **não é uma string nem boolean**: é um objeto opaco emitido pelo root depois
de autenticar e autorizar o administrador.

```rust
use auth_auy::{
    AdministratorId, AuthError, CredentialReset, CredentialResetRegistry, EvidenceRef,
    ManualRecoveryEngine, ManualRecoveryPolicy, ManualTrustedVerification, SessionStore,
    Timestamp, TrustedAdministrator,
};

// 1. Root autentica o administrador e aplica AuthzPolicy/RBAC antes de construir o objeto.
let admin_session = engine.active_session(&admin_session_id, now).await?
    .ok_or_else(|| AuthError::new(
        "admin.session",
        "administrador sem sessão ativa",
        "cargo test -p auth-auy --test lifecycle",
    ))?;
let administrator = TrustedAdministrator::try_new(
    AdministratorId::try_new("support-op-42")?,
    &admin_session,
    now,
)?;

// 2. Autorização vinculada ao alvo, caso de auditoria e janela curta (máx. 1h).
let verification = ManualTrustedVerification::try_new(
    administrator,
    target_subject.clone(),
    EvidenceRef::try_new("case-2026-0042")?,
    now,
    &ManualRecoveryPolicy::recommended(), // 5 minutos
)?;

// 3. Registro composto com TODOS os adaptadores que guardam credenciais.
let resets = CredentialResetRegistry::try_new(vec![
    Arc::clone(&password) as Arc<dyn CredentialReset>,
    Arc::clone(&reset_service) as Arc<dyn CredentialReset>,
    Arc::clone(&totp) as Arc<dyn CredentialReset>,
    Arc::clone(&webauthn) as Arc<dyn CredentialReset>,
    Arc::clone(&recovery) as Arc<dyn CredentialReset>,
])?;
let recovery_sessions: Arc<dyn SessionStore> = session_store.clone();
let recovery = ManualRecoveryEngine::new(recovery_sessions, Arc::new(resets));
let outcome = recovery.execute(verification, now).await?;
```

O que `execute` garante:

1. validade: `issued_at <= now < expires_at` (fora disso, `err.manual_verification_expired`);
2. admin distinto do alvo;
3. sessão administrativa ainda ativa e do mesmo sujeito no `SessionStore` (se foi revogada
   depois da emissão, falha com `auth.manual_verification_admin_invalid`);
4. invalida todas as sessões do alvo (`invalidate_subject`), avançando a época;
5. executa cada `CredentialReset` na ordem registrada; `CredentialResetRegistry::try_new`
   rejeita lista vazia (`auth.credential_reset_empty`);
6. devolve `ManualRecoveryOutcome` com alvo, administrador, referência de auditoria, nova época
   e instante de conclusão. `Debug` redige alvo.

Se uma porta de reset falhar no meio, as sessões do alvo já foram invalidadas e o operador deve
repetir o fluxo com nova `ManualTrustedVerification`; o estado nunca reabre sessões antigas.
O root deve registrar o `authorization_ref`, o administrador e o resultado na trilha de
auditoria de suporte; a lib não grava log de auditoria próprio.

### Limites e responsabilidades do root

- A lib não prova quem é o administrador nem decide se ele pode resetar: a credencial
  `TrustedAdministrator` só deve ser construída depois da autenticação e da política
  administrativa do root (a doc do tipo é explícita).
- O `SessionStore` precisa ser o mesmo para administrador e alvo, senão o engine não encontra a
  sessão administrativa; se o deployment particiona stores, componha uma visão comum ou um
  adaptador que consulte o store correto.
- `CredentialResetRegistry` precisa conter **todos** os adaptadores que persistem credenciais.
  Esquecer um deixa a credencial viva; trate o registro como parte da composição testada.
- Entrega de token de reset, notificação ao usuário, retenção de evidência e aprovação de dois
  operadores são decisões do root/processo de suporte.
- O fluxo não substitui OIDC/OAuth ou certificado; apenas fecha a recuperação quando todos os
  fatores se perderam.

[Índice](README.md)
