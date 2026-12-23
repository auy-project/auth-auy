---
id: auth
token: identity
name: Autenticação e identidade verificada
owner: auy-auth
adoption: critical
summary: Compõe fluxos OIDC/OAuth2 em identidades verificadas, com assurance e autorização por requisição.
public:
  contracts: [
    AuthFlow, AuthFlowStage, AuthState, AuthNonce, PkceVerifier, ProviderKind,
    ProviderPolicy, FlowCapability, EmailDomainPolicy, VerifiedIdentity, VerifiedEmail,
    Assurance, AssuranceLevel, AssuranceSource, AuthenticationMethod, FactorProfile,
    OtpChannel, PhishingResistance, StepUpEligibility, SecondFactor, ChallengeOffer,
    ChallengePresentation, FactorProof, FactorProofResult, ChallengeHandle, AmrLedger, AmrEntry,
    ProofPurpose,
    MethodSet, FactorSet, StepUpPolicy, StepUpOutcome, DenyReason, HardeningPolicy,
    HardeningState, HardeningDecision, HardeningGate, HardeningPermit, RiskPolicy, RiskSignal,
    RiskSignalKind,
    RiskAssessment, RiskAction, RiskThresholds, ConsistencyChecker, IdentityResolution,
    IdentityEvidence, Inconsistency, InconsistencyKind, Severity, SessionView,
    HumanSession, SessionState, SessionStatus, Validity, Lang, AccessContext,
    AccessRequest, Authority, AuthzPolicy, Decision, DenyAllPolicy, RequestTarget,
    EffectClass, TenantScope, ReviewReason, DelegationPolicy, MandatePolicy,
    ConfirmationPolicy, DelegationGrant, VerifiedDelegation, VerifiedMandate,
    ConfirmedEffect, Scope, Scopes, Money, CurrencyCode, TokenVault, SecretBytes,
    ReceiptIssuer, ReceiptVerifier, ActionClaim, ReceiptBody, ReceiptBodyBuilder,
    ReceiptHeader, ReceiptEvidence,
    ReceiptContext, ReceiptId, HashAlgorithm, Digest, SignedReceipt,
    VerifiedReceipt, SignatureSuiteId, SignatureBytes, SchemaVersion,
    SessionStore, AuthEngine, AuthEngineBuilder, MissingPolicy, PolicyConfigured,
    SessionPolicy, StepUpAction, StepUpProof, PolicyFn, MemorySessionStore, SystemClock,
    CredentialEpoch, AdministratorId, CredentialReset, CredentialResetRegistry,
    TrustedAdministrator, ManualRecoveryPolicy, ManualTrustedVerification,
    ManualRecoveryEngine, ManualRecoveryOutcome
  ]
  events:
    - id: IdentityVerified
      schema: event/1
      listeners: [audit.identity-verified]
      order: 1
    - id: SessionExpired
      schema: event/1
      listeners: [ui.semantic-status]
      order: 1
data:
  tables: []
  migrations: []
commands:
  test: cargo test --workspace --all-features --locked
  verify: ./tools/verify.sh --strict
  context: cat llms-full.txt
  generate: python3 tools/gen_llms.py --check
read_first: [MODULE.md, crates/auth-auy/auth.contract, crates/auth-auy/src/engine.rs, crates/auth-auy/tests/engine.rs, crates/auth-auy/src/login.rs]
invariants:
  - id: auth.verify.always
    rule: "Toda identidade vira VerifiedIdentity somente após validação do protocolo do provedor: OIDC verifica iss, aud, exp, assinatura e nonce; OAuth-only valida state/PKCE e revalidação /user; nenhum id_token é fabricado."
    test: login_issue_rejects_issuer_audience_expiry_nonce_signature
    oracle: derived
    counterexample: "id_token forjado, issuer/audience divergente, expirado ou nonce repetido aceito como VerifiedIdentity."
  - id: auth.flow.single_use
    rule: "state, nonce e verifier PKCE ficam ligados à sessão e são descartados após uso."
    test: login_replay_is_rejected
    oracle: derived
    counterexample: "replay de state, nonce ou PKCE verifier aceito ou reutilizado."
  - id: auth.no_id_token_in_api
    rule: "id_token nunca entra em header de API; somente access_token autorizado pelo destino."
    test: github_oauth_only_revalidates_user_and_never_accepts_id_token
    oracle: derived
    counterexample: "id_token aceito como bearer de API ou enviado em header."
  - id: auth.subject.pseudonymous
    rule: "Subject id é pseudônimo interno; CPF/e-mail do provedor não vazam em golden, ctx ou log."
    test: golden_no_raw_subject
    oracle: derived
    counterexample: "CPF, e-mail ou Subject bruto aparece em golden, ctx, erro ou log."
  - id: auth.assurance.declared
    rule: "Nível de confiança (amr/selos declarados) é dado explícito no contrato, nunca inferido por presença de sessão."
    test: assurance_explicit_per_provider
    oracle: derived
    counterexample: "sessão sem fator forte vira Aal2 só por existir sessão."
  - id: auth.provider.policy_only
    rule: "Provedor novo é configuração e golden; nenhum protocolo de provedor entra no crate."
    test: provider_policy_matrix_is_closed_and_no_gmail
    oracle: derived
    counterexample: "novo provedor em código fora da política ou Gmail como ProviderKind."
  - id: auth.email.verified
    rule: "VerifiedEmail só existe com email_verified do provedor; domínio de e-mail é política, nunca identidade."
    test: identity_email_requires_verified_claim
    oracle: derived
    counterexample: "VerifiedEmail construído com email_verified=false ou domínio tratado como identidade."
  - id: auth.no_crypto_owned
    rule: "O núcleo não implementa JWT, JWKS, HTTP, KDF ou criptografia; isso fica em openidconnect/oauth2 e nos adaptadores opcionais (auth-auy-receipts etc.)."
    test: boundary_imports_core_is_pure
    oracle: derived
    counterexample: "dependência de JWT, HTTP, KDF ou criptografia no núcleo default."
  - id: auth.status.semantic
    rule: "Estados locked, expiring, expired, recovery-available e logged-out viajam no SemanticNode com lang."
    test: semantic_auth_states_exhaustive_core
    oracle: derived
    counterexample: "estado locked, expiring, expired, recovery-available ou logged-out fora do SemanticNode ou sem lang."
  - id: auth.no_password_hostile_rules
    rule: "Paste/autofill permitidos; senha ≥64 caracteres, espaços e Unicode; ≥10 tentativas; ≥2 meios; sem KBA, biometria única ou SMS único."
    test: auth_usable_credentials_form_has_no_hostile_constraints
    oracle: derived
    counterexample: "senha longa com espaços/Unicode truncada, paste bloqueado ou tentativa esgotada sem motivo/prazo."
  - id: auth.hardening.admit_before_kdf
    rule: "Adaptador consulta HardeningGate antes de consumir desafio e antes de KDF/criptografia; negação não gasta KDF nem remove desafio."
    test: saturated_gate_rejects_before_kdf_and_keeps_challenge
    oracle: derived
    counterexample: "gate negado ainda consome KDF ou apaga o desafio."
  - id: auth.recovery.kdf_uniform
    rule: "Sujeito inexistente e código inválido gastam a mesma contagem de KDF; Argon2id roda fora do executor async no root de referência."
    test: recovery_unknown_and_wrong_code_spend_same_kdf_call
    oracle: derived
    counterexample: "sujeito inexistente gasta KDF diferente de código inválido."
  - id: auth.telemetry.opt_in
    rule: "Telemetria é feature opcional sem subscriber global; desligada não lê relógio e campos emitidos ficam na allowlist sem segredo/PII."
    test: disabled_instrumentation_is_zero_clock_and_fields_are_allowlisted
    oracle: derived
    counterexample: "telemetria lê relógio com feature desligada ou emite campo fora da allowlist/segredo."
  - id: auth.engine.session_lifecycle
    rule: "AuthEngine cria sessão com auth_time e métodos, persiste via SessionStore, autoriza somente sessão ativa e revoga por status; erro de store nunca vira Permit."
    test: engine_sign_in_authorize_step_up_and_revoke
    oracle: derived
    counterexample: "sessão revogada autoriza ou erro de store vira Permit."
  - id: auth.engine.step_up
    rule: "complete_step_up exige fator registrado com propósito StepUp e método igual, registra AmrEntry e só eleva assurance; challenge escolhe fator elegível em ordem determinística."
    test: engine_sign_in_authorize_step_up_and_revoke
    oracle: derived
    counterexample: "complete_step_up aceita fator não registrado ou método divergente, ou não registra AMR/eleva assurance."
  - id: auth.engine.policy_required
    rule: "AuthEngineBuilder sem AuthzPolicy não compila; build só existe em PolicyConfigured."
    test: ui_contract_fixtures
    oracle: derived
    counterexample: "AuthEngine::builder(...).build() compila sem AuthzPolicy."
  - id: auth.credential.epoch
    rule: "Toda troca, reset ou remoção de credencial avança a época da sessão e invalida sessões antigas; revoke_subject invalida todas as sessões do sujeito e falha fechado se o store não suportar."
    test: manual_trusted_reset_revokes_target_sessions_and_runs_all_resets
    oracle: derived
    counterexample: "sessão antiga continua válida após troca, reset ou remoção de credencial."
  - id: auth.manual_verification.authorized
    rule: "Reset manual exige TrustedAdministrator ativo em sessão do mesmo store, ManualTrustedVerification não expirada, alvo distinto do administrador e CredentialResetRegistry não vazio; todos os resets registrados são executados."
    test: manual_verification_requires_distinct_admin_and_nonempty_reset_registry
    oracle: derived
    counterexample: "reset manual aceito sem administrador ativo/distinto ou com registro de reset vazio."
  - id: auth.provider.local_only
    rule: "ProviderKind::Local aceita apenas métodos locais (senha, recovery code, TOTP, passkey); Password e RecoveryCode são sempre Aal1; TOTP/Passkey fortes podem Aal2 dentro do teto do provedor."
    test: local_provider_is_explicit_and_restricted_to_local_methods
    oracle: derived
    counterexample: "ProviderKind::Local aceita método federado/externo ou eleva senha/recovery acima de Aal1."
  - id: auth.password.fail_closed
    rule: "PasswordAuthenticator só emite identidade após verificar Argon2id; sujeito inexistente e senha errada são indistinguíveis e gastam KDF equivalente."
    test: password_unknown_and_wrong_are_indistinguishable
    oracle: derived
    counterexample: "sujeito inexistente responde diferente de senha errada ou identidade é emitida sem verificar Argon2id."
---

# Autenticação e identidade verificada

## Como mudar
- Novo provedor: módulo de configuração (issuer, JWKS, escopos, capacidade OIDC/OAuth-only) + golden de `VerifiedIdentity`, sem código de protocolo novo.
- Nova regra de risco: política pura em `assurance.rs`, com teste colocalizado e dono declarado.
- Novo estado de sessão: `SemanticNode.status` existente; projeção nova exige projetor em `ProjectionKind::ALL`.
- Novo meio de autenticação (ex.: certificado): exige ADR, invariante própria e atualização de `auth.no_crypto_owned`; requisitos pendentes em `docs/design/08-certificado-digital-icp-e-disponibilidade.md`.
- Integração com o router: seguir `docs/design/07-consumo-do-router.md`; o núcleo continua sem dependência de router, HTTP, cookie ou crypto, e o root/adaptador implementa `Authorizer::decide` e `ConfirmationLedger`.
- Operação de domínio nova: instrumentar com `auy_trace!`/`auy_trace_result!` sob `#[cfg(feature = "telemetry")]`, campos allowlist sem segredo; porta cara recebe `HardeningGate` e nega antes de consumir desafio/KDF (ver `ADR-auth-021`).
- Novo fator/store/política: o caminho simples é `AuthEngine::builder(store).policy(policy).factor(factor).build()`; stores implementam `SessionStore` (`MemorySessionStore` é só `std`/processo-local); políticas puras podem usar `PolicyFn`. O controle agressivo continua pelas portas e tipos de baixo nível.
- Ciclo de vida de credenciais: `AuthEngine::revoke_subject` invalida todas as sessões do sujeito; `CredentialReset` registra cada adaptador (`PasswordAuthenticator`, `TotpFactor`, `WebauthnFactor`, `RecoveryFactor`) em `CredentialResetRegistry`, e `ManualRecoveryEngine` só aceita `ManualTrustedVerification` criada pelo root após autorizar o administrador. Qualquer nova credencial precisa de `CredentialReset` e teste de época/revogação (ver `docs/usage/09-recuperacao-e-ciclo-de-vida.md`).
- View de login/OTP/passkey: usar `template-auy` 0.5.0 + `html-auy` 0.4.0 no root (`FieldState`, `Field::input`, `Autocomplete`, `InputMode`, `EnterKeyHint`, `Autocapitalize`, `Autocorrect`, `ShellData::status_id`); a view não abre sessão, não valida credencial, não decide MFA e não emite cookie/CSRF.

## Não fazer
- Não implementar OAuth, OIDC, JWT, JWKS, HTTP ou cookies criptográficos.
- Não entregar tela de login, `accesskey`, modo acessível paralelo ou campo `security.*`.
- Não aceitar `id_token` como autorização de API nem repetir valor sensível em dica de erro.
- Não tratar presença de `AuthSession` como autoridade: contrato nomeia, adaptador valida, destino autoriza por requisição.
- Não bloquear colagem ou preenchimento automático, nem impor composição ou rotação arbitrária de senha.
- Não implementar X.509, CMS, mTLS ou validação de certificado ICP-Brasil neste crate; autenticação por certificado está fora do contrato até ADR própria, com requisitos de certificado e disponibilidade em `docs/design/08-certificado-digital-icp-e-disponibilidade.md`.
- Não tratar Gmail como provedor separado nem domínio de e-mail como identidade.
- Não transformar `auth = public` do router em permissão de efeito nem aceitar `Authorization: Bearer` de header como autoridade; só o `Grant` selado após `Authorizer::decide` chega ao handler (ver `docs/design/07-consumo-do-router.md`).
- Não usar `PolicyFn` ou `MemorySessionStore` como bypass de segurança: `AuthzPolicy` continua obrigatória e store em memória não é persistência de produção.
