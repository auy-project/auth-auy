# Referências: MFA, step-up, assurance, recuperação e risco

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md) (segunda captura, 2026-12-22). Nada aqui foi compilado
> ou executado; as citações valem para os commits capturados.

Fontes principais: `_ref/authkestra`, `_ref/garrison`, `_ref/sui-id`, `_ref/keyring`, `_ref/kirino`,
`_ref/totp-rs`, `_ref/passkey-rs`, `_ref/webauthn-rs`, `_ref/kanidm`, `_ref/authelia`, `_ref/hanko`,
`_ref/authentik`, `_ref/supertokens-core`, `_ref/zitadel`, `_ref/django-otp`.
Complementa [`07-autorizacao-e-risco.md`](07-autorizacao-e-risco.md), que cobre autorização, risco
e camadas de liberação.

## 1. Consenso arquitetural

As referências convergentes não tratam 2FA como um “modo de login”. Elas separam cinco coisas:

1. **Método/fator** — como uma prova é gerada e verificada (`AuthMethod` no `authkestra`,
   `RequiredActionProvider` no `garrison`, funções de TOTP/WebAuthn no `sui-id`, `Signal`/`Factor`
   no `keyring`, `Policy`/`Journey` no `kirino`).
2. **Orquestração** — quem pergunta se há fator inscrito, qual a força atual da conta e se o pedido
   precisa de step-up. No `authkestra`, o motor faz isso em `Engine::authenticate`
   (`_ref/authkestra/crates/authkestra-engine/src/engine.rs:449-540`); no `garrison`, `MfaLogic`
   decide `check_safe`/`check_mfa_chain` (`_ref/garrison/src/stp/mfa.rs:27-100`).
3. **Livro-razão de provas** — o que esta sessão já provou, com método, assurance e momento. O
   `garrison` tem `AmrEntry { method, aal, completed_at }` (`_ref/garrison/src/stp/mfa.rs:352-410`);
   o `sui-id` guarda `AuthMethod` e `authenticated_at` por sessão (`_ref/sui-id/crates/sui-id-store/src/models.rs:554-600`);
   o `keyring` registra `Verification { factor, categories, user_verified, phishing_resistant, at, ... }`
   (`_ref/keyring/docs/rust/step-up.md` §“Verification Properties”).
4. **Política de frescor** — não basta “fez 2FA alguma vez”; pergunta-se “provou há menos de X?”.
   `authkestra` tem `ReproofRequirement { max_age_secs, require_step_up }`
   (`_ref/authkestra/crates/authkestra-engine/src/auth/reproof.rs:113-240`); `sui-id` usa
   `STEP_UP_FRESHNESS_SECS = 300` e reavalia a regra dentro da transação do comando
   (`_ref/sui-id/crates/sui-id-store/src/commands.rs:44-50,147-232`); `keyring` expõe
   `RequireFreshVerification` com janela e lê `auth_time`/`proved_at` (`_ref/keyring/docs/rust/step-up.md`).
5. **Execução/estado** — desafios, TTL, uso único, rate-limit e transações ficam no adaptador ou no
   servidor. `webauthn-rs` devolve estado opaco de cerimônia que o servidor precisa guardar e
   consumir (`_ref/webauthn-rs/webauthn-rs/src/interface.rs:12-42`); `garrison` consome challenge
   de WebAuthn com `set_if_absent`/`get_and_delete` (`_ref/garrison/src/protocol/webauthn/challenge.rs:76-114`);
   `kanidm` guarda o estado de autenticação em sessão server-side (`_ref/kanidm/server/lib/src/idm/authsession/mod.rs:125-175`).

O eixo comum é: **prova é dado; política é função pura; execução é do adaptador**.

## 2. Decisões que o contrato deve possuir

| Decisão | Como aparece nas referências | Implicação para `auth-auy` |
|---|---|---|
| Fator é trait/porta, não `if` no handler | `AuthMethod` no `authkestra` (`src/auth/mod.rs:197-228`); `RequiredActionProvider` no `garrison` (`src/stp/mfa.rs:299-345`) | `SecondFactor`/`AuthMethod` como porta pequena, com metadados de método e política; o motor só orquestra |
| O fator não escreve a sessão | `ProcessOutcome` do `garrison` só devolve `Verified { method, aal }`; `complete_required_action` anexa ao ledger (`src/stp/mfa.rs:299-345`) | Caso de uso registra a prova após verificação; evita estado global e efeitos colaterais escondidos |
| Livro-razão tipado | `AmrEntry` no `garrison` (`src/stp/mfa.rs:352-410`); `AuthMethod` fechado no `sui-id` (`crates/sui-id-shared/src/auth_method.rs:19-36`) | `AmrEntry { method, assurance, completed_at, purpose }` e `AmrLedger` puro; sem `attributes: HashMap<String,String>` como fonte de verdade |
| Assurance é declarada, não inferida | `authkestra` emite `acr` autoemissor binário e recusa fingir AAL NIST (`docs/rfc-006-acr-amr-claims.md` §4.3); `sui-id` deriva `acr` de presença de método (`auth_method.rs:76-135`) — este é o anti-padrão | `Assurance` com `level` + `source` (`Provider`, `Policy`, `EvidenceRef`); `amr` é evidência de método, nunca escada de assurance |
| Frescor é política explícita | `ReproofRequirement` no `authkestra` (`src/auth/reproof.rs:113-240`); `MaxAuthAge` no `zitadel` (`internal/auth/repository/eventsourcing/eventstore/auth_request.go:1628-1637`); `last_auth_threshold` no `authentik` | `StepUpPolicy { min_assurance, max_age, allowed_methods }`; ausência de `auth_time` falha fechada |
| `auth_time` é o momento da prova mais recente | `authkestra` carimba no `Identity` e não renova em token de refresh (`src/auth/state.rs:112-139`); `keyring` distingue `at` de `authenticated_at` (`docs/rust/step-up.md`) | O ledger guarda tempo por prova; step-up não reescreve a hora do login primário |
| Regra de força atual da conta | `sui-id`: `step_up_rule` só aceita `password`/`federated` enquanto a conta não tem segundo fator; ao ganhar um, o crédito antigo deixa de valer (`src/commands.rs:104-184`) | Reavaliar elegibilidade contra o estado atual; “adicionar fator depois do login” não pode transformar prova fraca em forte por downgrade |
| Desafio é single-use e ligado ao sujeito | `authkestra` prende `PasskeyEnrolment { subject, state }` (`docs/rfc-009-reproof-gate.md` §4.7); `garrison` consome challenge atômico; `sui-id` usa linhas pendentes com TTL e transação | `ChallengeHandle` opaco + `ChallengeStore` no adaptador; consumo atômico; o sujeito e o propósito fazem parte do binding |
| Recovery code é look-up secret separado | `authkestra`: `RecoveryCodeAuthMethod`, 80 bits, SHA-256, grava novo antes de apagar antigo, `is_mfa_equivalent = false` (`src/auth/recovery.rs`, RFC-012); `kanidm`: backup codes em claro e remoção enfileirada (anti-padrão) | Fator próprio, lote revogável, hash e consumo atômico; nunca um “TOTP de segunda classe” |
| Política de recuperação é fluxo separado | `kratos`/`keycloak` revogam sessões em reset; `sui-id` revoga sessões ao redefinir; `keyring` tem `RequireOwner` para encerrar sessões/métodos | Recuperação não eleva assurance; estado `recovery-available`; revogar sessões existentes |
| Risco só eleva exigência | `keyring`: sinais pontuam e `Action::{allow, step_up, reauthenticate, deny, lock}` (`docs/rust/risk.md`); `kirino`: risco ausente/falho só aumenta penalidade e o veredito não é execução (`src/rbac/dynamic/mod.rs:1-17`) | `RiskEngine` devolve requisito/assurance, nunca `Allow`; adaptador coleta sinais; política pura decide |
| Erro é taxonomia fechada | `AuthError` do `authkestra` (`src/auth/error.rs:6-60`); `StepUpRequired`/`RecoveryRefused` no `sui-id` (`crates/sui-id-store/src/errors.rs:74-100`) | Erros públicos `#[non_exhaustive]` com `code`, `claim`/`reason`, sem PII/segredo; `step_up_required` ≠ `forbidden` |

## 3. Divergências reais entre as referências (precisam de ADR)

1. **Limite de frescor inclusivo ou exclusivo.** `authkestra` usa `now - auth_time >= max_age` e
   documenta que `max_age=0` é significativo (`_ref/authkestra/crates/authkestra-engine/src/auth/reproof.rs:200-240`);
   `garrison` usa `>` (`_ref/garrison/src/stp/mfa.rs:228-239`). **Recomendação:** adotar `>=`
   (inclusivo), porque `auth_time` é em segundos inteiros e `>` deixaria passar prova na mesma
   janela de `0`.
2. **Recovery code pode fazer step-up?** `authkestra` diz que recovery code usado como step-up
   satisfaz o tier (`docs/rfc-012-recovery-codes.md` §4.8); `sui-id` proíbe recovery code em step-up
   e só o aceita no login/recuperação (`rfcs/done/089-step-up-contract.md`; `authn/step_up.rs:78-100`).
   **Recomendação:** recovery code é fallback de login/recuperação, **não** elegível a step-up por
   padrão; se uma política quiser aceitá-lo, deve ser opt-in explícito e/ou tratado como prova de
   menor frescor. O rascunho do usuário hoje diz que a política aceita; isso deve virar decisão
   registrada, não default silencioso.
3. **Assurance derivada do método vs declarada.** `sui-id` mapeia `Webauthn` para `acr="3"` e `Fed`
   para segundo fator (`auth_method.rs:53-110`), inferindo nível; `authkestra` evita fingir AAL e
   emite um `acr` binário honesto (`rfc-006` §4.3). O `auth-auy` já fixa
   `auth.assurance.declared` (`MODULE.md`), então a segunda é a compatível: `amr`/método é
   evidência, `Assurance` declara o nível com fonte; nunca subir AAL só porque existe passkey.
4. **Continuação MFA sem estado vs estado server-side.** `authkestra` usa JWT HS256 de 15 min para
   a continuação (`engine.rs:500-535`); `garrison` e `sui-id` usam linha/estado pendente com TTL e
   consumo. **Recomendação:** `ChallengeHandle` opaco com estado server-side e consumo atômico; não
   transformar o token de continuação em prova reutilizável. Se houver token assinado, ele precisa
   de `jti`/revogação e binding ao sujeito.
5. **Entropia e armazenamento de recovery codes.** `garrison` usa 10 hex de UUID (~40 bits,
   `_ref/garrison/src/stp/mfa.rs:709-725`); `authkestra` usa 80 bits e SHA-256 (`rfc-012` §4.2-4.3);
   `kanidm` guarda código em claro (`_ref/kanidm/server/lib/src/credential/mod.rs:36-67`) e agenda
   remoção assíncrona (`_ref/kanidm/server/lib/src/idm/authsession/mod.rs:695-730`).
   **Recomendação (emenda do desenho, 2026-12-22):** 256 bits de CSPRNG, Argon2id (RFC 9106) com
   salt + pepper/chave no root, parâmetros versionados, nunca texto puro em repouso e consumo
   atômico; ML-KEM/ML-DSA/SLH-DSA não são hash de recovery code. Ver `docs/design/04`.
6. **Flag de feature altera segurança?** `garrison` tem defaults de trait fail-open (`is_safe` default
   `Ok(true)`) e feature `safe-auth` que troca comportamento (`src/stp/mfa.rs:37-70`, `src/stp/safe.rs:1-8`);
   `authkestra` usa features só para capabilities opcionais (`webauthn`, `totp`, `otp`,
   `recovery-codes`) sem mudar o default de segurança (`crates/authkestra-engine/Cargo.toml`).
   **Recomendação:** feature flag só liga/desliga método opcional; nunca torna um gate `allow` por
   omissão. `default` sem MFA deve negar step-up que exija fator não configurado (`MfaNotConfigured`).
7. **Rate limit inclui 2FA?** `authelia` só aplica ban de `regulation` a falhas de 1FA
   (`_ref/authelia/internal/regulation/regulator.go:59`); `zitadel`/`authentik` e
   `django-otp` aplicam throttle a TOTP/OTP (`zitadel/.../user_human_otp.go:181-243`;
   `authentik/.../authenticator/models.py:293-408`; `django-otp/.../models.py:469-593`).
   **Recomendação:** contadores separados por fator e por conta; falha de segundo fator também é
   limitada; não transformar falha em lockout que ajude phishing/DoS.

## 4. O que fica no contrato vs adaptador vs root

| Camada | Possui | Não possui |
|---|---|---|
| **Contrato `auth-auy`** (puro) | `Assurance` (nível + fonte), `AmrMethod`/`AmrEntry`/`AmrLedger`, `StepUpPolicy` e avaliação pura, `ChallengeHandle`/`ChallengePurpose` opacos, `FactorProof` sem segredo, `RecoveryPolicy`, `RiskEngine`/`RiskAssessment` puro, `SessionRecord` como dado, `Decision` fechado | HMAC/TOTP/WebAuthn/JWT/JWKS/cookies, persistência, `now()`/`rand()`, estado global, UI, envio de e-mail/SMS, validação de atestação |
| **Adaptador/fator** (`totp-rs`, `webauthn-rs`, etc.) | Gerar/verificar TOTP, cerimônia WebAuthn, challenge/estado, contadores, hashes, cifra, store, TTL, consumo atômico, rate limit e auditoria de execução | Regra de política de step-up (ela é do contrato), autorização final, mudança de assurance sem declaração |
| **Composition root** | Escolher `SecondFactor`/`RiskEngine`/`AuthzPolicy`, `Clock`, `IdGen`, `ChallengeStore`, chave do cofre, políticas de frescor/tenant, atributos de cookie, redação antes de projetar | Fabricar assurance a partir de header/claim cru, aceitar `id_token` como API, delegar autorização a middleware global |
| **Destino da requisição** | Autorizar a ação concreta por requisição, com menor privilégio, consumir `StepUpPolicy`/`Decision` | Confiar em presença de `AuthSession` ou em `amr` enviado pelo cliente |

Notas das referências:

- `totp-rs` explicitamente não impede replay de passo: `check` retorna o `counter` para o chamador
  persistir (`_ref/totp-rs/src/lib.rs:296-311`); o adaptador precisa gravar o último passo aceito
  atomicamente.
- `webauthn-rs` fornece `start/finish` e alerta que o estado de cerimônia precisa ser guardado no
  servidor (`_ref/webauthn-rs/webauthn-rs/src/interface.rs:12-42`); a política de contador é opcional
  e contextual (`_ref/webauthn-rs/webauthn-rs-core/src/core.rs:1199-1206`).
- `passkey-rs` é **autenticador/cliente CTAP2**, não RP server; não confundir com `webauthn-rs`
  (`_ref/passkey-rs/passkey-authenticator/src/authenticator.rs:95-145`; `passkey-types/src/passkey.rs:31-111`).
- `kanidm` é um servidor/IDP completo, não lib embutível; usar como referência de modelo e como
  provedor OIDC externo quando fizer sentido (`_ref/kanidm/server/lib/src/lib.rs:1-2`; `book/src/developers/designs/architecture.md:17-28`).

## 5. Padrões transversais nas linguagens (Go/Java/Python/TS)

| Padrão | Onde apareceu | Lição |
|---|---|---|
| Fases de autenticação + `amr` RFC 8176 | `authelia` (`internal/authorization/const.go:8-26,100-203`); `hanko` (`flow_api/flow/shared/hook_issue_session.go:39-51`); `zitadel` (`api/grpc/oidc/amr.go:48`) | `amr` é saída derivada do que foi provado; não é entrada de política não verificada |
| Step-up como nível/expiração de sessão | `authelia` (`handlers/handler_session_elevation.go:32-143`); `authentik` (`stages/authenticator_validate/stage.py:370-420`); `zitadel` (`auth_request.go:1628-1637`) | Elevação é curta, ligada à sessão/contexto, e não redefine a sessão inteira como “forte para sempre” |
| Recovery/backup codes como lote descartável | `authelia` (`handlers/handler_register_recovery_codes.go:1-40,180-207`); `authentik` (`stages/authenticator_static/models.py:1-100`); `zitadel` (`api/grpc/user/v2/recovery_codes.go:12-28`) | Gerar um lote, mostrar uma vez, consumir um por uso, revogar o restante |
| Throttle/backoff por fator | `django-otp` (`src/django_otp/models.py:14-18,469-593`); `authentik` (`stages/authenticator/models.py:293-408`); `supertokens-core` (`totp/Totp.java:176-223`) | Contador por dispositivo/fator; janela consistente; não deixar 2FA sem limite |
| Sessão server-side com revogação | `hanko` (`handler/session.go:29-151`), `authelia` (`internal/session/strategy.go:20-120`), `zitadel` (`internal/command/session.go:350-390`) | Cookie/ID opaco é bearer; autorização precisa revalidar estado no servidor |
| Device trust/remember-me | `hanko` (`config/config_mfa.go:37-48`), `garrison` remember cookie (`stp/mfa.rs:805-900`) | Se existir, é política explícita, com TTL curto, revogável e sujeita a step-up; não é bypass implícito |
| `AuthzPolicy` declarativa + primeiro match/roles | `authelia` (`internal/authorization/authorizer.go:12-40`); `zitadel` (`internal/domain/permission.go:1-140`) | A decisão é declarativa e por requisição; a engine concreta fica no adaptador |

## 6. Anti-padrões a rejeitar

- **Fail-open por default de trait/feature:** `is_safe` default `Ok(true)` e `safe-auth` opcional
  (`garrison`); desligar feature não pode liberar ação protegida.
- **Estado global mutável:** `static RWLock` de WebAuthn e `task_local` como token implícito no
  `garrison` (`stp/mfa.rs:1018+`, `stp/context.rs:90-130`) — injeção explícita é mais testável.
- **Prova semântica em string solta:** `Identity::attributes` com `amr` separado por espaço e
  `step_up_satisfied="true"` (`authkestra`), ainda que prático, dificulta prova de quem carimbou;
  no `auth-auy` usar tipo e origem.
- **Inferir assurance de presença de método/sessão:** `sui-id` (`acr_from_methods`) e
  `django-otp` (`request.user.is_verified()`) são exemplos do que não reproduzir.
- **Recovery code acoplado a um fator:** `sui-id` só gera recovery codes ao habilitar TOTP
  (`authn/mfa.rs:162-195`); uma conta só-passkey fica sem fallback. Recovery codes devem ser um
  fato do sujeito, não apêndice do TOTP.
- **Recovery code em claro / remoção assíncrona:** `kanidm` (`credential/mod.rs:36-47`);
  `garrison` guarda só hash, mas usa 40 bits.
- **TOTP sem registro do passo:** `totp-rs` deixa para o chamador (`lib.rs:296-303`), e `kanidm`
  verifica só atual/anterior sem registrar (`credential/totp.rs:246-255`); adaptador deve persistir
  o passo aceito.
- **Rate limit só no 1FA:** `authelia` (`regulator.go:59`); 2FA também precisa de limite e auditoria.
- **Device trust longo/opaco:** `hanko` default 720 h (`config.yaml:38-40`); se adotado, curto e
  explícito.
- **Senha/KBA como única prova de elevação:** contraria `auth.no_password_hostile_rules` e o
  modelo de assurance; elevação deve usar fator forte disponível (ou prova de primeiro fator quando
  a conta ainda não tem segundo fator, como em `sui-id` RFC 154).

## 7. Propostas de testes (ainda não implementados)

| Nome proposto | O que deve provar |
|---|---|
| `step_up.freshness_inclusive` | `now - auth_time == max_age` é stale; `max_age=0` exige prova nova |
| `step_up.auth_time_missing_fails_closed` | Sessão sem `auth_time` não passa step-up |
| `step_up.no_downgrade_after_factor_added` | Prova de primeiro fator deixa de contar quando a conta ganha segundo fator |
| `step_up.recovery_code_not_accepted_by_default` | Recovery code não satisfaz step-up por padrão |
| `recovery.single_use_atomic` | Duas verificações concorrentes do mesmo código: só uma ganha |
| `totp.replay_rejected` | Mesmo passo TOTP rejeitado após uso |
| `webauthn.ceremony_single_use` | Segunda submissão da mesma cerimônia falha |
| `risk.only_raises_requirement` | Sinal ausente/erro não reduz assurance nem libera |
| `assurance.never_inferred_from_session` | Presença de sessão/`amr` não eleva assurance sem declaração |
| `errors.no_secret_in_hint` | Nenhuma dica/log/golden repete código, token, segredo ou PII |

Esses nomes são proposta de desenho; nenhum teste existe ainda no repositório.

## 8. Limites honestos

- O levantamento é leitura estática; não houve build, teste, fuzz, revisão criptográfica nem
  homologação com provedor/navegador real.
- `totp-rs`, `webauthn-rs`, `passkey-rs` e `kanidm` são projetos ativos; detalhes podem mudar após
  os commits capturados. Versões usadas em produção precisam ser fixadas por hash/versão.
- Comparar “assurance” entre sistemas é aproximado: NIST SP 800-63-4, ISO/IEC 29115, eIDAS LoA e
  `acr` OIDC não são a mesma escala. O crate deve declarar escala e fonte, não afirmar equivalência
  sem decisão humana.
- LGPD/privacidade e ICP-Brasil exigem validação jurídica e de segurança humanas; nada aqui é
  parecer legal nem certificação.
