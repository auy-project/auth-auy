# auth-auy — MFA, assurance, risco e liberação de acesso

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e `../../../MAIA-manifest/manifesto/`; em divergência,
> o manifesto e o `MODULE.md` prevalecem.
> **Levantamento:** [`../ref/06-mfa-stepup-assurance.md`](../ref/06-mfa-stepup-assurance.md) e
> [`../ref/07-autorizacao-e-risco.md`](../ref/07-autorizacao-e-risco.md).
> **Integração web e empacotamento:** [`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md).
> **Consumo e expectativas do router:** [`07-consumo-do-router.md`](07-consumo-do-router.md).

## 1. Objetivo e não-objetivo

**Objetivo:** tornar 2FA/step-up, assurance, risco e camadas de liberação de acesso extensões
naturais do contrato já esboçado (`AuthFlow`, `VerifiedIdentity`, `Assurance`, `AuthzPolicy`,
`TokenVault`), sem transformar o crate em framework de protocolo nem em engine de autorização.

**Não-objetivo:** implementar OAuth2/OIDC/JWT/JWKS, TOTP/WebAuthn/criptografia, X.509/CMS/mTLS,
HTTP/cookies, banco, UI, envio de e-mail/SMS ou motor de políticas (Cedar/Casbin/OpenFGA/OPA). O
crate nomeia operações, tipos e políticas puras; adaptadores executam.

## 2. Princípios derivados das referências

1. **2FA é elevação, não modo alternativo de login.** Uma sessão nasce com assurance declarada e
   sobe quando uma prova nova é verificada; o handler não muda conforme o método escolhido.
2. **Prova é dado, política é função pura, execução é do adaptador.** `SecondFactor` verifica;
   `AmrLedger` registra; `StepUpPolicy` decide; `ChallengeStore` consome desafio.
3. **Assurance é declarada, com fonte.** `amr`/método é evidência; presença de sessão, de passkey
   cadastrada ou de claim `amr` do cliente nunca eleva nível (`auth.assurance.declared`).
4. **Frescor é por prova.** “Fez 2FA” não é suficiente; a pergunta é “provou um fator elegível há
   menos de X?”, com `auth_time` da prova mais recente.
5. **Sem downgrade.** A prova é julgada contra a força **atual** da conta; acrescentar segundo fator
   depois do login não transforma um crédito antigo de primeiro fator em acesso forte.
6. **Falha fecha.** Ausência de `auth_time`, política sem fator configurado, erro do store/engine
   ou terreno desconhecido negam ou pedem desafio; nunca `Allow` por omissão.
7. **Recuperação é fluxo separado e com margem pós-quântica simétrica.** Recovery code é
   look-up secret uso único de **256 bits** (CSPRNG injetado), verifier **Argon2id (RFC 9106)**
   com salt por código + pepper no root, comparação em tempo constante e consumo atômico; não é
   elegível a step-up por padrão e a recuperação revoga sessões existentes. ML-KEM/ML-DSA/SLH-DSA
   não substituem hash de segredo; a margem pós-quântica vem da entropia (Grover) e de primitiva
   simétrica versionada.
8. **Risco só eleva.** `RiskEngine` devolve requisito/sinal, nunca `Allow`; sinais ausentes ou
   falhos não reduzem assurance.
9. **Minimização de dados.** `RiskEngine`/`ConsistencyChecker` recebem referências e sinais
   mínimos; CPF, e-mail, telefone, documento, IP/localização crus não entram em contrato, golden,
   `ctx`, log ou dica de erro.
10. **Destino autoriza por requisição.** `AuthzPolicy::decide` é declarativa; `AuthSession` é dado,
    não autoridade; `Decision::StepUp` não é `Permit`.
11. **Erro cedo é contrato.** Omissão ou inferência perigosa falha na compilação via tipos,
    newtypes, traits seladas, campos privados e construtores sem `Default`; cada garantia tem
    fixture `tests/ui` e par `tests/ui-pass` (`project-guidelines/docs/03-testes.md` §4,
    `09-ergonomia.md` E5 e `13-otimizacao-determinismo-e-garantia.md` §1).
12. **Hardening é requisito do adaptador.** Feedback uniforme, tempo constante no segredo,
    verificação dummy para sujeito inexistente, admissão/limites antes do KDF e backpressure são
    obrigatórios; DDoS volumétrico fica na borda (proxy/CDN), não no crate.
13. **Dependência mínima no núcleo.** O núcleo puro não depende de cripto, KDF, tempo, RNG, HTTP
    ou framework; adaptadores opcionais concentram `argon2`, `subtle`/`hmac`, `totp-rs`,
    `webauthn-rs` e similares. `trybuild` é dev-dependency de prova.

## 3. Modelo puro proposto

```rust
// Nomes são rascunho; o desenho ainda não fixa assinaturas.
pub enum AssuranceLevel { Aal1, Aal2, Aal3 }

pub struct Assurance {
    pub level: AssuranceLevel,
    pub source: AssuranceSource, // Provider, Policy, Evidence(EvidenceRef)
}

pub enum AmrMethod {
    Password, Totp, WebAuthn, RecoveryCode, Otp { channel: OtpChannel },
    MagicLink, Federated, Unknown, // desconhecido não eleva nem conta como fator
}

pub struct FactorProfile {
    pub method: AmrMethod,
    pub mfa_equivalent: bool,      // pode ser fator primário forte?
    pub step_up_eligible: bool,    // default false para RecoveryCode
    pub phishing_resistant: bool,  // declarado por política/adaptador
}

pub struct AmrEntry {
    pub method: AmrMethod,
    pub level: AssuranceLevel,
    pub completed_at: Timestamp,
    pub purpose: ProofPurpose, // Login, StepUp, Enrollment
}

pub struct AmrLedger {
    pub authenticated_at: Timestamp, // login primário; não muda em step-up
    pub entries: Vec<AmrEntry>,      // ordenado; dedup por método na projeção amr
}
```

- `AmrLedger` tem operações puras: `latest_proof()`, `max_level()`, `has_method()`,
  `freshness_for(method, now)`, `amr_claim()` (dedup preservando ordem). O timestamp de frescor de
  step-up é o da prova mais recente elegível, não o login primário.
- `AmrMethod` é fechado; `Unknown` não carrega string arbitrária nem conta como segundo fator. O
  adaptador pode registrar o nome upstream em auditoria fora do contrato.
- `AssuranceSource` impede que o mesmo número `Aal2` signifique coisas incompatíveis: o consumidor
  sabe se veio do provedor, de política local ou de evidência.

## 4. Portas e políticas

### 4.1 Fator e desafio

```rust
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

pub type BoxFuture<'a, T> =
    Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait SecondFactor: Send + Sync {
    fn profile(&self) -> FactorProfile;
    fn has_enrolled<'a>(
        &'a self,
        id: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;
    fn begin<'a>(
        &'a self,
        id: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>>;
    fn verify<'a>(
        &'a self,
        id: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>>;
}
```

- `ChallengeHandle` é opaco e ligado a `subject + purpose + validade`; o estado concreto
  (challenge WebAuthn, passo TOTP, código) vive no `ChallengeStore` do adaptador e é consumido
  atomicamente uma vez. `FactorProof`/`FactorProofResult` não contêm segredo, chave nem código.
- Portas de I/O no núcleo são object-safe com futures boxed (`BoxFuture`), sem
  `async-trait` no núcleo; `no_std + alloc` é o alvo proposto, com `std` opcional apenas para
  conveniência de adaptadores (`ADR-auth-015`). Nenhuma porta segura lock/borrow através de
  `await`; cancelamento ou timeout do chamador não pode deixar desafio consumido pela metade.
- `begin`/`verify` são portas de I/O (adaptador). A decisão de qual fator oferecer, se já há prova
  suficiente e o que fazer em seguida é política pura no crate.
- Enrolamento e geração de recovery codes são operações gated: recebem `&VerifiedIdentity` (não
  `user_id` separado) e `ReproofRequirement`/`StepUpPolicy`, para evitar confusão de identidade.

### 4.2 Step-up e frescor

```rust
pub struct StepUpPolicy {
    pub min_level: AssuranceLevel,
    pub max_age: Duration,             // sem default de framework; callers escolhem
    pub allowed_methods: MethodSet,
}

pub enum StepUpOutcome {
    Satisfied,
    ChallengeRequired { policy: StepUpPolicy, eligible: Vec<AmrMethod> },
    EnrollmentRequired { eligible: Vec<AmrMethod> },
    NotConfigured,                     // política exige fator, nenhum adaptador registrado
    Denied { reason: DenyReason },
}
```

Semântica recomendada (ADR pendente):

- `now - proved_at >= max_age` é **stale** (comparação inclusiva); `max_age = 0` é significativo e
  exige prova nova.
- `auth_time`/prova ausente ou não parseável **falha fechado** (`ChallengeRequired`/`Deny`).
- Se a conta tem segundo fator, só prova de fator de força equivalente conta; prova de primeiro
  fator não satisfaz step-up. Se ainda não tem, o primeiro fator pode ser pedido no step-up (modelo
  `sui-id` RFC 154), sem transformar isso em assurance alta.
- Recovery code não é `step_up_eligible` por padrão; política que quiser aceitar precisa declarar
  explicitamente.
- `StepUpOutcome::ChallengeRequired` é sinal; o caso de uso chama `begin`/`verify` do fator
  escolhido, anexa a prova ao ledger e só então o destino reavalia a ação.

**Garantia de compilação proposta:** `StepUpPolicy` não tem `Default`; seu construtor exige
explicitamente `min_level` e `Freshness` (ou `Duration`), `Decision::StepUp` só aceita política
com frescor definido, e `Freshness::within(0)` só existe por chamada explícita. Campos são
privados; `Assurance` só nasce com `AssuranceSource`; `VerifiedIdentity`, `SessionView` e
`AmrLedger` não são construíveis pelo consumidor. Cada regra vira fixture `tests/ui` com `.stderr`
revisado e `tests/ui-pass` correspondente; a toolchain é pinada para o golden de diagnóstico.

### 4.3 Sessão

`SessionView` (derivada de `SessionStore`) contém `SessionId` opaco, `SubjectId`, `Assurance`,
`AmrLedger`, `issued_at`, `expires_at`, `status` (`Active|Expired|Revoked`), nunca
`authorized: bool`, token, cookie ou segredo. A autorização é decidida por requisição. Revogação de
credencial/fator deve invalidar sessões que dependiam dele (epoch/versão no store).

### 4.4 Risco e consistência

- `RiskSignal` (porta de coleta, pode ser assíncrona) devolve `Finding { kind, weight, source }`
  tipado; `RiskPolicy` (pura) classifica e devolve `RiskAssessment { signals, required_assurance,
  action }` com `action` fechada (`Continue`, `StepUp`, `Reauthenticate`, `Deny`, `Lock`).
- `RiskAssessment` só eleva `StepUpPolicy`/assurance; nunca reduz o mínimo da política nem vira
  `Permit`.
- `ConsistencyChecker` (opcional) recebe `IdentityEvidence` com referências opacas e devolve
  `Inconsistency { kind, severity, source, evidence_ref }`. `IdentityResolution { identity,
  assurance, inconsistencies }` não contém dado pessoal cru. Achado pode gerar `StepUp`, `Review`
  ou `Deny`; nunca `Permit` automático.
- LGPD: finalidade, necessidade, transparência e retenção ficam no composition root; o contrato
  só admite sinais minimizados e tipados. A hipótese do art. 11, II, “g” precisa de validação
  jurídica/DPO antes de produção.

### 4.5 Liberação de acesso

```rust
pub enum Authority {
    Human(HumanSession),               // VerifiedIdentity + SessionView
    Delegated(VerifiedDelegation),     // extensão de 02-integracao-ia-profunda.md
}

pub struct AccessContext {
    authority: Authority,
    mandate: Option<VerifiedMandate>,
}

pub trait AuthzPolicy {
    fn decide(&self, context: &AccessContext, request: &AccessRequest) -> Decision;
}

pub enum Decision {
    Permit,
    Deny { reason: DenyReason },
    StepUp { policy: StepUpPolicy },
    RequireEnrollment { factors: FactorSet },
    Review { reason: ReviewReason },
    Confirm { effect: EffectClass },
}
```

- Camadas: anônimo → autenticado (AAL1) → MFA/step-up (AAL2) → fator phishing-resistant/atestado
  (AAL3, só com política e evidência declaradas) → ação consequente com `Confirm`/`dry-run`. A
  camada é **política por requisição**, não propriedade da sessão.
- `AccessContext` é a única entrada de autoridade: humano e agente passam pela mesma `AuthzPolicy`;
  não existe `AgentAuthzPolicy` paralelo. `Authority::Human` carrega `VerifiedIdentity` +
  `SessionView`; `Authority::Delegated` e `VerifiedMandate` são definidos em
  [`02-integracao-ia-profunda.md`](02-integracao-ia-profunda.md), com campos privados e construtor
  do adaptador/root.
- `AccessRequest` tipado (ação, recurso, escopo `Global`/`Tenant` explícito, classe de efeito,
  atributos já normalizados); sem `Value`/string livre e tenant nunca inferido de header/query.
  Default deny; erro do adaptador ou política ausente ⇒ `Deny`.
- `AuthzPolicy` é implementável por tabela pura (`authorize(role, action)`) ou por adaptador
  opcional sobre Cedar (recomendado primeiro), OpenFGA (ReBAC), OPA (Rego institucional) ou Casbin
  (RBAC leve). Nenhuma engine/DSL entra no crate.
- No `router-auy` 0.4.0, o composition root implementa `Authorizer::decide` e traduz as variantes
  de `Decision` para `Authorization`/`Grant`/`RouteError`; o mapeamento estável (incluindo
  `StepUpRequired`, `EnrollmentRequired`, `ReviewRequired` e `Confirm` × `ConfirmationLedger`) está
  em [`07-consumo-do-router.md`](07-consumo-do-router.md).

### 4.6 Hardening, anti-enumeração e negação de serviço

**Feedback uniforme e anti-enumeração**

- Em fluxo não autenticado de credencial/fator/recovery, `UserNotFound`, `NotEnrolled` e
  `WrongSecret` não existem na superfície externa: o erro público é uniforme (por exemplo,
  `AuthFailure::Rejected`), com mesmo status, corpo, headers, redirect e sem eco do sujeito.
- Sujeito inexistente ou sem fator inscrito executa verificação dummy com o mesmo algoritmo e os
  mesmos parâmetros do caminho real (um KDF por tentativa, dummy incluído), evitando oráculo de
  tempo; o caminho autenticado pode consultar inscrição via `VerifiedIdentity`.
- Rate-limit, bloqueio e `Retry-After` também são uniformes: não distinguem alvo existente de
  inexistente. WebAuthn deve preferir credenciais discoverable ou resposta genérica, sem vazar
  `allowCredentials` de conta inexistente.
- O caminho de auditoria interna pode registrar o evento de segurança, mas sem PII, segredo ou
  diferença que reapareça em resposta pública.

**WebAuthn/passkeys: contrato de RP**

- `rp_id` e origens esperadas vêm da configuração do servidor, nunca do request nem de
  `window.location.hostname`; HTTPS é obrigatório (localhost de desenvolvimento é exceção
  explícita). A asserção/atestacão só é aceita se o desafio, RP ID, origem e cerimônia forem os
  do servidor, com desafio CSPRNG de uso único e TTL curto.
- O adaptador verifica a asserção e persiste `up`/`uv`, credencial, contador e `userHandle`; a
  política decide se `uv` é exigida para o nível/fator. Login discoverable só é aceito se a
  política permitir; step-up/reautenticação usa `allowCredentials` do usuário ativo ou, quando
  discoverable for indispensável, exige `userHandle` que resolva exatamente ao subject e à
  credencial ativa. `AAGUID`, flags de backup/sincronização e atestação são UX/sinal, nunca
  assurance; contador zero ou crescente não é prova isolada contra clone em passkey sincronizada.
- Conta inexistente ou sem passkey não recebe `allowCredentials` diferente: a resposta pública é
  uniforme. A Signal API do navegador, se adotada, é opcional, só no 404 pré-autenticação, com
  rate-limit e fallback; não substitui desafio/verificação no servidor. Detalhes de UI e detecção
  de capacidade ficam em [`06`](06-integracao-web-e-empacotamento.md).
- TOTP: segredo de entropia suficiente fica no cofre, o passo aceito é gravado atomicamente e
  rejeitado em replay, a janela de skew é explícita e limitada, e o mesmo caminho de rate-limit
  e falha uniforme se aplica. Recovery code segue a regra de 256 bits/Argon2id/uso único atômico
  e não é step-up por default.

**Tempo constante no segredo**

- Comparação de verifier/código/MAC em tempo constante (`subtle`, `Mac::verify_slice`); sem `==`
  em segredo e sem saída antecipada por diferença de bytes. `Debug` manual redige e o adaptador
  aplica `zeroize` no drop; segredo nunca entra em golden, `ctx`, log ou dica de erro.
- `Argon2id` e seus parâmetros vivem no adaptador; o núcleo não implementa KDF nem compara
  segredo. O caminho lógico deve executar o mesmo número de operações caras nas duas ramificações.
- Tempo constante no servidor não garante tempo de rede; jitter de borda fica no deploy. A prova
  automatizada conta chamadas de KDF/comparação com dublê determinístico e nunca compara tempo de
  parede; o resíduo de canal lateral físico exige revisão humana.

**DoS/DDoS**

- DDoS volumétrico (L3/L4/L7) fica na borda (Caddy/CDN/proxy); o crate não afirma pará-lo.
- Antes de parse/KDF, o adaptador/root aplica admissão: limite de corpo/campo e formato,
  rate-limit por origem+sujeito+tenant+fator, quota global, limite de concorrência, fila limitada
  com backpressure/rejeição, timeout e orçamento de CPU/memória. A verificação dummy entra no mesmo
  orçamento.
- Parâmetros de Argon2id são limitados e calibrados por medição; trabalho caro nunca nasce de
  entrada ilimitada. Challenge tem TTL curto e consumo atômico; rate-limit/estado precisa de store
  compartilhado para múltiplas instâncias.
- O núcleo puro não guarda contadores mutáveis: devolve erros tipados como
  `FactorError::Throttled`, `Locked` ou `Unavailable`; o adaptador aplica a política.

**Contrato explícito (falha em compilação)**

- `HardeningPolicy` não tem `Default`; adaptador de fator exige `HardeningPolicy` explicitamente
  na construção (ou preset nomeado chamado pelo consumidor). Omitir não compila.
- Rotas não autenticadas não expõem variante de erro que distinga existência; `EnrollmentRequired`
  só existe no caminho que recebe `VerifiedIdentity`. `StepUpPolicy` exige `Freshness`; `AuthzPolicy`
  é obrigatória no composition root, sem fallback `Permit`; `AccessRequest` exige escopo explícito
  (`global` ou `tenant`) e `Decision::Deny`/`Review` exigem `DenyReason`/`Reason`.
- Cada uma dessas regras precisa de fixture `tests/ui` com `.stderr` revisado e par
  `tests/ui-pass`; o texto do diagnóstico é contrato e resolve em ≤ 2 passos.

**Dependências e determinismo**

- O núcleo puro não depende de cripto, KDF, tempo, RNG, HTTP ou framework; adaptadores opcionais em
  crates separados concentram essas dependências; features `default = []`; `trybuild` é apenas
  dev-dependency.
- Relógio, RNG, ids e store entram por porta; testes congelam tempo/seed e usam KDF fake para
  contagem de operações. Nenhum `now`, `rand`, `env` ou `Instant` no núcleo.

## 5. 2FA opcional e flags por fator

O contrato deve compilar sem nenhum fator concreto e sem dependência criptográfica:

- **Núcleo `auth-auy`:** tipos e políticas acima, zero dependência de TOTP/WebAuthn. `StepUpPolicy`
  que exige fator sem adaptador registrado retorna `NotConfigured`/`Deny`, nunca passa.
- **Adaptadores de fator (fora do núcleo):** `totp-rs` para TOTP (o adaptador grava o passo aceito
  atomicamente), `webauthn-rs` para RP WebAuthn (o adaptador guarda e consome o estado da
  cerimônia), crate dedicada de recovery codes (256 bits de CSPRNG, Argon2id RFC 9106 com salt por
  código + pepper/chave no root, parâmetros versionados, comparação em tempo constante e consumo
  atômico). `passkey-rs` é autenticador/cliente CTAP2, não biblioteca de servidor.
- **Features de projeção:** `mfa-totp`, `mfa-webauthn`, `mfa-recovery-codes` na superfície ou crate
  adaptadora, `default = []`; ligar feature só reexporta/registra capacidade opcional, nunca muda
  default de segurança. O `Cargo.toml` do núcleo não ganha `dep:totp-rs`/`dep:webauthn-rs` sem ADR
  de costura; se forem adicionados, ficam em crate/feature de adaptador, não em regra pura.
- **Pós-quântico:** ML-KEM/ML-DSA/SLH-DSA (FIPS 203/204/205) são KEM/assinaturas, não hash de
  recovery code. O código é segredo simétrico: 256 bits de entropia dão margem contra busca de
  Grover (~128 bits de trabalho quântico) e Argon2id/hash simétrico não dependem de primitiva
  clássica quebrável por Shor. Cifra assimétrica, TLS PQC ou envelope de segredo pertencem ao
  adaptador/root, nunca ao núcleo.

## 6. Provedores opcionais e certificado digital

- Google/Gmail, Apple, Discord e gov.br continuam `ProviderKind` + configuração OIDC no adaptador
  (`openidconnect`/`oauth2`); GitHub é OAuth-only + `/user`; nada disso muda com MFA.
- Certificado digital ICP-Brasil continua **adiado** por [`03-provedores-e-meios.md`](03-provedores-e-meios.md):
  usuários entram via gov.br; fluxo nativo X.509/CMS/mTLS exige consumidor real, dono de PKI e
  `ADR-auth-012`, e bibliotecas potenciais (`x509-cert`, `rustls-webpki`, `openssl`/bindings)
  ficam fora do crate até esse gatilho.

## 7. Fronteira de confiança

| Camada | Possui | Autoridade |
|---|---|---|
| Contrato `auth-auy` | Tipos puros, `StepUpPolicy`, `AuthzPolicy`, `AmrLedger`, `Decision` fechada, erros | Nomeia regras; não executa, não valida protocolo, não concede acesso |
| Adaptador de fator/protocolo | TOTP/WebAuthn/OIDC/JWT/JWKS, store, challenge, contadores, rate-limit, hash/cifra | Verifica a prova e devolve fato tipado; não decide autorização final |
| Composition root | Escolhe adaptadores, políticas, clock/ids, tenant, retenção, cookies, chaves | Monta `VerifiedIdentity`/`SessionView`; nunca fabrica assurance de header |
| Destino da requisição | Avalia `Decision` por requisição e executa o efeito | Autoriza com menor privilégio; `StepUp`/`Review` não executam efeito |

## 8. Invariantes e provas propostas (não ativos)

| ID proposto | Regra | Teste proposto |
|---|---|---|
| `auth.stepup.freshness` | Prova só satisfaz dentro da janela; `>=` e `max_age=0` inclusivos | `step_up.freshness_inclusive` |
| `auth.stepup.fail_closed` | Ausência de `auth_time`/fator configurado falha fechado | `step_up.auth_time_missing_fails_closed` |
| `auth.stepup.no_downgrade` | Prova antiga de fator fraco não conta após a conta ganhar fator forte | `step_up.no_downgrade_after_factor_added` |
| `auth.recovery.single_use` | Recovery code é uso único e consumo atômico | `recovery.single_use_atomic` |
| `auth.recovery.not_step_up` | Recovery code não satisfaz step-up por default | `step_up.recovery_code_not_accepted_by_default` |
| `auth.factor.totp_replay` | Passo TOTP usado é rejeitado | `totp.replay_rejected` |
| `auth.factor.webauthn_single_use` | Cerimônia é consumida uma vez e ligada ao sujeito | `webauthn.ceremony_single_use` |
| `auth.factor.webauthn_rp_uv` | RP ID/origem vêm do servidor; `uv` é verificado e persistido; step-up usa credencial do usuário ativo; AAGUID não eleva assurance | `webauthn.rp_id_server_fixed`, `webauthn.uv_server_persisted`, `webauthn.step_up_allowlist_active_user`, `webauthn.aaguid_not_security` |
| `auth.factor.webauthn_discoverable` | Login discoverable só quando a política permite; `userHandle` resolve ao subject/credencial ativa; desafio ligado a RP/origem/cerimônia | `webauthn.discoverable_login_policy`, `webauthn.user_handle_matches_subject`, `webauthn.challenge_binding` |
| `auth.factor.webauthn_signal_api` | Signal API é opcional, só 404 pré-auth, com rate-limit e fallback | `webauthn.signal_api_preauth_404`, `webauthn.signal_api_ratelimited` |
| `auth.risk.only_raises` | Sinal ausente/erro não reduz assurance | `risk.only_raises_requirement` |
| `auth.assurance.no_inference` | Sessão/`amr` não eleva assurance sem fonte declarada | `assurance.never_inferred_from_session` |
| `auth.authz.deny_by_default` | Ação não coberta nega; `StepUp` não é `Permit` | `authz.deny_by_default`, `authz.step_up_not_permit` |
| `auth.privacy.minimize` | `ctx`/golden/log/erro sem PII/segredo | `risk.no_pii_in_projection`, `consistency.no_raw_pii`, `errors.no_secret_in_hint` |
| `auth.compile.explicit_policy` | Omissão de frescor, hardening, authz ou escopo de tenant falha na compilação | fixtures `tests/ui/*` + `tests/ui-pass/*` (`trybuild`) |
| `auth.compile.opaque_identity` | `Assurance` exige fonte; `VerifiedIdentity`/`SessionView`/`AmrLedger` não são fabricáveis pelo consumidor | `ui.assurance_requires_source`, `ui.identity_not_forgeable` |
| `auth.recovery.pq_entropy` | Recovery code tem 256 bits de CSPRNG e verifier Argon2id com salt/pepper versionado | `recovery.code_256_bits`, `recovery.verifier_uses_argon2id` |
| `auth.hardening.uniform` | Sujeito inexistente e código errado têm mesmo erro público e mesmo custo lógico | `hardening.unknown_subject_uniform_failure`, `hardening.same_kdf_call_count` |
| `auth.hardening.dos` | Entrada excedente/limite é recusada antes do KDF; concorrência é limitada | `hardening.rejects_before_kdf`, `hardening.global_budget` |

Nenhum teste existe ainda; a tabela é backlog de prova, não resultado.

## 9. Decisões abertas (ADRs a reservar)

1. Escala de `AssuranceLevel` (NIST AAL, ISO 29115/LoA, eIDAS) e mapeamento por provedor.
2. Limite de frescor (inclusivo) e política de clock skew para `auth_time` futuro.
3. Persistência do `AmrLedger`/sessão e revogação por credencial (epoch/version).
4. `RiskEngine`/`ConsistencyChecker`: sinais permitidos, base legal LGPD, retenção e quem
   aprova mudanças de política.
5. Adaptador de autorização inicial (Cedar recomendado) e contrato de tenant/escopo.
6. Forma do `Decision::Confirm`/`EffectClass` para efeitos consequentes (ligado a `02-integracao-ia-profunda.md`).
7. Layout do contrato vs orçamento de 5 arquivos e fixtures de compilação no `verify`.

**Decidido nesta rodada de desenho (registrar em ADR/contrato quando o crate nascer):**

- **Recovery code:** 256 bits de CSPRNG, Argon2id (RFC 9106) com salt/pepper versionado, uso único
  atômico e step-up apenas por opt-in explícito; ML-KEM/ML-DSA/SLH-DSA não são hash de recovery
  code.
- **Hardening de fator:** feedback uniforme e anti-enumeração (incluindo verificação dummy para
  sujeito inexistente), tempo constante no segredo, admissão/limites antes do KDF e backpressure;
  DDoS volumétrico fica na borda.
- **Regra transversal:** omissão ou inferência perigosa falha em compilação via tipos, campos
  privados, newtypes e construtores sem `Default`; cada garantia tem `tests/ui` + `.stderr` e
  `tests/ui-pass`. Relógio/RNG/ids/store entram por porta; o núcleo não depende de cripto, KDF,
  tempo, RNG, HTTP ou framework.
- **Adaptadores e features:** núcleo puro; `auth-auy-totp`/`auth-auy-webauthn`/recovery em crates
  separados, reexportados por `mfa-totp`/`mfa-webauthn`/`mfa-recovery-codes` com `default = []`;
  `StepUpPolicy` sem adaptador retorna `NotConfigured`/`Deny`. Portas assíncronas do núcleo usam
  futures boxed (`BoxFuture`), sem `async-trait` no núcleo, com `no_std + alloc` proposto
  (`ADR-auth-015`).
- **WebAuthn/passkeys:** RP ID/origem no servidor, desafio single-use, `up`/`uv` verificados e
  persistidos, `allowCredentials`/`userHandle` restritos ao usuário ativo no step-up, AAGUID só
  UX; Signal API opcional e apenas no 404 pré-auth com rate-limit (`06:2.2`).

## 10. Bibliotecas de referência — escolha recomendada

Levantamento completo em [`06`](../ref/06-mfa-stepup-assurance.md) e [`07`](../ref/07-autorizacao-e-risco.md).
Em resumo:

| Linguagem | Projeto | Papel no desenho | Uso recomendado |
|---|---|---|---|
| Rust | `authkestra` | Motor de auth + features por fator + reproof/step-up | Referência conceitual; evitar `Identity.attributes` stringly e continuação sem estado |
| Rust | `garrison` | Ledger `AmrEntry`, `RequiredActionProvider`, recovery | Referência de ledger; rejeitar estado global e defaults fail-open |
| Rust | `sui-id` | Regra de step-up reavaliada na transação, `authorize` puro | Referência de frescor/força atual e política pura; rejeitar assurance inferida de método |
| Rust | `keyring` | Assurance, `RequireFreshVerification`, risk/actions | Referência de política de frescor/risco; multi-linguagem (PHP/Go/Rust) |
| Rust | `kirino` | MFA policy/journey, RBAC/dynamic risk | Referência de política pura e “risco só eleva” |
| Rust | `totp-rs` | TOTP/HOTP upstream | Adotar em adaptador; persistir passo aceito |
| Rust | `webauthn-rs` | RP WebAuthn/passkeys | Adotar em adaptador; estado de cerimônia no servidor |
| Rust | `passkey-rs` | Autenticador/cliente CTAP2 | Só se o produto for autenticador/cliente; não é RP server |
| Rust | `kanidm` | IDP/identidade central | Referência de domínio ou IDP externo; não embutir como lib |
| Rust | `cedar` | Política declarativa Rust | Primeiro adaptador opcional de `AuthzPolicy` |
| Rust | `casbin-rs` | ACL/RBAC/ABAC | Alternativa leve; cuidar de validação e default allow |
| Go | `kratos`, `zitadel`, `authelia`, `hanko`, `openfga`, `opa` | IDP/MFA/ReBAC/política | Referências de produção e serviços externos opcionais |
| Java | `keycloak`, `supertokens-core` | IDP/MFA/sessão | Referências e provedores externos OIDC |
| Python | `django-otp`, `authentik` | MFA/throttle/flows | Referências de throttle/lote e integração |
| TS/JS | `better-auth`, `next-auth`, `lucia`, `SimpleWebAuthn`, `jose`, `openid-client` | Auth framework/OIDC/JOSE | Referências de adapter/sessão e WebAuthn |
| Elixir/PHP | `pow`, `keyring` | Sessão/assurance multi-linguagem | Referências conceituais |

Candidatas futuras para certificado digital, somente após o gatilho de `03`: `x509-cert`,
`rustls-webpki`, `openssl`/bindings e bibliotecas de CMS; nenhuma entra hoje.

## 11. Limites honestos

- Nada aqui foi implementado, compilado, medido ou homologado; os nomes de tipos/testes são
  proposta.
- O levantamento das referências é leitura estática de commits rasos; alegações de runtime e
  segurança de bibliotecas upstream não foram auditadas.
- A equivalência entre `AssuranceLevel`, selos gov.br, NIST AAL, ISO LoA e eIDAS depende de decisão
  humana; o crate declara, não certifica.
- LGPD/privacidade e ICP-Brasil exigem validação jurídica, de segurança e de produto; este
  documento não é parecer legal.
- Tempo constante no segredo é desenho + revisão + contagem lógica de operações; não prova
  ausência de canal lateral físico e não substitui revisão criptográfica/teste de penetração.
- DDoS volumétrico, disponibilidade de borda e calibração real de Argon2id não são garantidos
  pelo crate; exigem proxy/CDN/operador e medição no ambiente. Não existe hash "pós-quântico"
  dedicado a recovery code; a margem é simétrica (256 bits de entropia) e será reavaliada.
- A compatibilidade real de WebAuthn/passkeys entre navegadores, autenticadores e provedores de
  sincronização não foi homologada; RP ID/origem, UV, backup/sincronização e Signal API só são
  verdade após teste em dispositivos e revisão de segurança, não por esta descrição.
