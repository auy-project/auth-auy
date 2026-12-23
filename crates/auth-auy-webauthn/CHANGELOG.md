# Changelog

Todas as mudanças notáveis do `auth-auy` e dos crates do workspace, na linguagem de quem usa, na
ordem SemVer. A política está em `project-guidelines/docs/11-publicacao-semver.md`.
A versão `0.1.0` é a primeira publicação no crates.io.

## [0.1.0] - 2026-12-23

### Limites desta release

- Evidência humana/externa (navegadores e tecnologia assistiva, dispositivos WebAuthn/passkeys,
  provedores OIDC/OAuth reais, LGPD/DPO, KMS/HSM e carga/DDoS) permanece `pending`; esta é uma
  candidata de biblioteca/laboratório, sem declaração de conformidade ou produção.

### Adicionado

- Núcleo `auth-auy` `no_std + alloc` com contrato de autenticação: `AuthFlow` single-use,
  `ProviderKind`/`ProviderPolicy` fechados, `VerifiedIdentity`/`VerifiedEmail` opacos,
  `SubjectId` pseudônimo e `Assurance` declarada por fonte.
- Garantia e MFA: `AmrLedger`/`AmrEntry`, `StepUpPolicy`/`StepUpOutcome` com frescor estrito,
  `SecondFactor` object-safe, `HardeningPolicy`/`HardeningState` e perfis de fator (TOTP,
  WebAuthn, recovery, senha, federado).
- Risco e autoridade: `RiskPolicy` que só eleva, `ConsistencyChecker`/`IdentityResolution`,
  `SessionView` sem `authorized`, `AccessContext`/`AccessRequest`, `AuthzPolicy` única e
  `Decision` fechada (`Permit` é a única permissão).
- Delegação/agente: `DelegationGrant`/`VerifiedDelegation`, `MandatePolicy`/`VerifiedMandate`,
  `Money` inteiro com moeda, escopos sem wildcard, `ConfirmationPolicy`/`ConfirmedEffect` com
  humano fresco e assurance mínima.
- Recibos de ação puros: `ActionClaim`, `ReceiptBody`, `ReceiptHeader`, `ReceiptEvidence`,
  `ReceiptId`, `HashAlgorithm` (SHA-256 default, BLAKE3 opt-in), `SignedReceipt`,
  `VerifiedReceipt`, portas `ReceiptIssuer`/`ReceiptVerifier`; sem payload bruto/PII.
- Adaptador `auth-auy-receipts`: CBOR determinístico, emissor Ed25519 com seed explícita,
  verificador offline com key ring, BLAKE3 sob feature e falha fechada sem backend.
- Adaptadores `auth-auy-totp`, `auth-auy-webauthn` e `auth-auy-recovery` implementando
  `SecondFactor` com portas de store/clock injetadas, replay/uso único e redação de segredo.
- QR Code TOTP opcional em `auth-auy-totp` (`qr = ["std", "dep:qr-code-styling",
  "dep:zeroize", "totp-rs/otpauth"]`): `TotpProvisioning`/`ProvisioningUri`
  (`otpauth://totp/...` com base32/percent-encoding), `TotpFactor::provisioning`,
  `TotpQrOptions`/`QrLogo`/`QrColor`/`QrModuleShape`/`QrFinderShape`/`QrFinderCenterShape` e
  `qr_svg` em SVG autocontido com formatos de módulo/finder, cores, logo centralizado
  (PNG/JPEG/WebP ≤ 1 MiB) com padding/borda/raio e correção H quando há logo; fachada expõe
  `mfa-totp-qr`.
- Engine ergonômico: `SessionStore`, `AuthEngine`/`AuthEngineBuilder` com tipestate
  `MissingPolicy`/`PolicyConfigured` (política obrigatória em compilação), `SessionPolicy`,
  `StepUpAction`/`StepUpProof`, `PolicyFn`, reexports `std_support::{MemorySessionStore,
  SystemClock}` sob feature `std`; o controle avançado continua pelas portas de baixo nível.
- `ReceiptBody::builder`/`ReceiptBodyBuilder`, `ActorSnapshot::from_human_session` e acesso
  `as_str()` aos handles de login para o adaptador montar URL/cookie sem expor `Debug`/`Display`.
- Fachada `auth-auy-adapters` com features `std`, `conditional-ui`, `mfa-totp`, `mfa-totp-qr`,
  `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts`, `action-receipts-blake3` e `telemetry`.
- Harness não publicado `auth-auy-harness`: ponte `AuthBridge` para `router-auy 0.5.0`,
  `BridgeLedger`, cookies/CSRF/headers/cache/CORS, formulários acessíveis sem repreenchimento de
  senha/OTP único, provedores OIDC/OAuth2 de referência e outbox idempotente.
- `ChallengePresentation` e `ChallengeOffer::{with_presentation, presentation}` para dados
  públicos de desafio (ex.: JSON WebAuthn) sem acoplar o núcleo ao protocolo; `FactorError::{code,
  is_retryable}` para mapeamento fechado na borda.
- `AuthFlow::start_oauth_only` e `AuthFlow::verify_pkce` para fluxos OAuth-only sem nonce,
  mantendo `AuthFlow::start` e `verify_nonce_and_pkce` para OIDC.
- Ciclo de vida e recuperação: `SessionStore` ganhou `credential_epoch`/`invalidate_subject`,
  `SessionView` carrega a época, `AuthEngine::revoke_subject` invalida todas as sessões do
  sujeito; `ProviderKind::Local` cobre senha/recovery (`Aal1`) e TOTP/passkey locais (até `Aal2`);
  `CredentialReset`/`CredentialResetRegistry`, `TrustedAdministrator`,
  `ManualRecoveryPolicy`, `ManualTrustedVerification`, `ManualRecoveryEngine` e
  `ManualRecoveryOutcome` implementam o reset manual confiado sem flag/string solta.
- Adaptador `auth-auy-password`: Argon2id versionado com rehash e KDF dummy, `PasswordStore`,
  `PasswordAuthenticator` (login `ProviderKind::Local`, enrollment, troca, reset e remoção) e
  `PasswordResetService` com token de 256 bits, TTL, uso único e invalidação de sessões;
  `CredentialReset` cobre senha e token. Fachada ganhou `mfa-password`.
- Ciclo de vida dos fatores: TOTP persiste segredo após confirmação (`save_secret`/
  `delete_secret`, `generate_secret`, `confirm_enrollment_code`, `set_secret`,
  `remove_secret`); WebAuthn remove passkey individual/todas (`remove_passkey`/
  `delete_passkeys`); recovery guarda verifier (`save_verifier`/`delete_verifier`,
  `RecoveryHasher::issue_code`, `install_verifier`, `begin_for_subject`,
  `verify_for_subject`). Todos implementam `CredentialReset`.
- Guia [`docs/usage/09`](https://github.com/auy-project/auth-auy/blob/main/docs/usage/09-recuperacao-e-ciclo-de-vida.md) e
  [`ADR-auth-027`](https://github.com/auy-project/auth-auy/blob/main/docs/adr/0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md).
- Fixtures `trybuild` compile-fail/pass (`tests/ui`, `tests/ui-pass`) para opacidade, ausência de
  `Default`/campos públicos, política explícita e redação; catálogo real em
  `docs/design/20-provas-adversariais-e-remocao.md`.
- Gate local `tools/verify.sh` (`--strict`), scripts de links/manifesto/lints/tamanho, CI e
  documentação de implementação/aceite.
- Wiki operacional em `docs/usage/` (visão/instalação, engine/sessão, login/provedores, MFA/QR,
  hardening/KDF/telemetria, risco/autoridade, recibos, integração web e operação/diagnóstico), com
  `USAGE.md` como entrada curta e links verificados pelo gate de links.
- RBAC e adaptador HTTP: crates publicáveis `auth-auy-rbac` (`Permission`, `RoleId`,
  `Role`, `Grants`/builder por escopo global/tenant, `GrantSource`, `RbacPolicy`,
  `MemoryGrantStore` sob `std`) e `auth-auy-router` (`AccessTable`/`RouteAccess`/
  `ScopeRule`, `HttpAuthorizer` implementando `Authorizer::decide`, `SessionRuntime`,
  `PolicyLoader`/`RbacPolicyLoader`, `TenantResolver`, cookies `__Host-` com headers
  seguros, `bind_app` e erros fechados). `auth-auy-rbac` é `no_std + alloc` com `std`
  opcional; `auth-auy-router` é `std`; ambos têm instrumentação `telemetry` opt-in e
  falham fechado em sessão, assurance, tenant ou
  policy ausentes; fora do lote permanecem login/logout/CSRF completos, API bearer, OIDC e
  stores persistentes. Ver [`docs/usage/10`](https://github.com/auy-project/auth-auy/blob/main/docs/usage/10-rbac-e-adaptador-router.md) e
  [`ADR-auth-028`](https://github.com/auy-project/auth-auy/blob/main/docs/adr/0028-rbac-e-adaptador-router.md).
- Teste OIDC de referência para Apple (Aal2, e-mail de relay verificado) em
  `harness/auth-web/tests/providers_matrix.rs`, com fixture determinística.
- Testes integrados com adaptadores reais em `harness/auth-web/tests/local_flows.rs`: login local
  por senha + step-up TOTP com replay rejeitado, login por recovery code single-use, reset por
  token invalidando sessões e recuperação manual confiável compondo `PasswordAuthenticator`,
  `PasswordResetService`, `TotpFactor`, `WebauthnFactor` e `RecoveryFactor` no
  `CredentialResetRegistry`.

### Alterado

- **Breaking (0.1.0):** o provedor OIDC público anterior foi
  removido de `ProviderKind` (`ALL` passou de 7 para 6), junto com sua política, teste de
  referência e documentação; não há provedor público substituto. Requisitos pendentes de
  certificado digital e disponibilidade em
  `docs/design/08-certificado-digital-icp-e-disponibilidade.md`.
- **Breaking (0.1.0):** `SessionStore` passou a exigir
  `credential_epoch` e `invalidate_subject`; implementações customizadas precisam dos dois
  métodos. `SessionView` ganhou a época e `AuthEngine` rejeita sessão de época anterior à atual.
- `ProviderKind::Local` passou a ser explícito para métodos locais (`Password`/`RecoveryCode`
  em `Aal1`, `Totp`/`Passkey` até `Aal2`); `Federated`/`Unknown` e `Password`/`RecoveryCode`
  em provedor externo são rejeitados em `ProviderPolicy`.
- Recovery store passou a persistir o verifier explicitamente
  (`save_verifier`/`delete_verifier`), com login por subject (`begin_for_subject`/
  `verify_for_subject`); TOTP store ganhou `save_secret`/`delete_secret`; WebAuthn store ganhou
  `remove_passkey`/`delete_passkeys`.
- Feature `std` do núcleo passou a oferecer `MemorySessionStore` e `SystemClock` (processo-local,
  para testes/protótipos; sem mudar o contrato `no_std`); `AuthFlow` expõe `as_str()` nos handles
  e o exemplo `quickstart` roda o caminho session/authorize/revoke.
- `auth-auy` e todos os adaptadores publicáveis ganharam feature opt-in `telemetry`
  (`commons-auy` opcional, `default = []`; fachada encaminha), com spans/eventos DEBUG sob
  allowlist sem segredo/PII e sem subscriber global; sem subscriber não há leitura de relógio.
- Hardening virou porta no núcleo (`HardeningGate`/`HardeningPermit`,
  `HardeningDecision::check`); TOTP/WebAuthn/recovery recebem o gate no construtor e negam antes
  de consumir desafio ou rodar KDF. Recovery separa `RecoveryKdfEngine` (CPU) de `RecoveryKdf`
  (async) e o harness oferece `BlockingRecoveryKdf` (`spawn_blocking`) e `MemoryHardeningGate`.
- Harness alinhado aos crates irmãos vigentes `router-auy`/`template-auy` 0.5.0.
- Benchmarks Criterion para recibos, step-up, hardening/telemetria e KDF (com executor
  bloqueante), teste de alocação `dhat`, gate `check_instrumentation.py` e evidência em
  `docs/evidence/`; `verify.sh` compila benches e lista gates externos `not_run` com dono.
- OIDC de referência reutiliza `CoreClient`, evita clones/decodificações redundantes de payload e
  valida `nbf` no mesmo passe estrutural; `canonical_bytes` pré-aloca o buffer e o recibo serializa
  tenant por referência.
- `AuthFlow::start` agora exige provedor `Oidc`; fluxos OAuth-only usam `start_oauth_only` e
  `verify_pkce`. `StepUpAction::Challenge` preserva `ChallengeOffer::presentation()` (incluindo o
  JSON WebAuthn do fator) sem criar segunda cerimônia; `Action`/recovery explícito e guias foram
  alinhados às ADR-auth-024, 025 e 026.
- Guias de uso, referência para agentes e documentação de decisões foram alinhados ao RBAC/router:
  instalação e features de `auth-auy-rbac`/`auth-auy-router`, índice de ADRs, plano executado em
  `docs/design/` e aceite em `docs/ops/`; `llms.txt`/`llms-full.txt` agora são gerados em inglês
  por `python3 tools/gen_llms.py`.

### Corrigido

- `AuthFlow::start`/`verify_nonce_and_pkce` deixam de exigir nonce fictício em OAuth-only e
  `AuthFlow` rejeita mistura de capacidade/provedor; `complete` continua exigindo todas as provas
  consumidas e `state` single-use.
- `RecoveryFactor::with_explicit_step_up` passou a devolver prova `Aal2` coerente com o perfil
  declarado; sem o opt-in explícito o recovery permanece `Aal1` e não elegível a step-up.
- `AuthEngine` deixa de descartar o JSON de opções WebAuthn: `ChallengeOffer::presentation()`
  transporta a apresentação pública para o root no step-up.
- `AuthError::single_use` e `AuthError::step_up_required` passaram a apontar comandos
  `reproduce` com alvos/filtros existentes (`login_replay_is_rejected` e `core_contract step_up`).
- `AmrLedger::freshness_for` passa a considerar a prova mais recente do método (`.min()` das
  idades), não a mais antiga.

### Segurança

- Erros redigidos sem repetir token, código, e-mail ou sujeito; `Debug`/`Display` de handles,
  fator, segredo e recibo não expõem valor sensível. `ProvisioningUri`/`TotpProvisioning`
  redigem o segredo em `Debug`/`Display` e a URI é limpa no drop; o SVG/URI do QR TOTP é
  documentado como material sensível (contém o segredo) e o logo só aceita PNG/JPEG/WebP
  raster validado, nunca URL remota nem SVG/HTML.
- `state`/`nonce`/PKCE e provas de fator são consumidos uma vez; replay e expiração falham
  fechado. Provedores de referência fixam endpoint/issuer/redirect, rejeitam userinfo, query em
  endpoint, `iss` divergente, `alg` fora da allowlist, `kid` desconhecido e `id_token` em
  OAuth-only.
- Exceção de advisory restrita ao harness não publicado documentada em `ADR-auth-017`, com
  revisão até 2027-06-30.
