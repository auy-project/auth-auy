[← Anterior: Login e identidade](02-login-e-identidade.md) · [Índice](README.md) · [Próximo →](04-hardening-kdf-telemetria.md)

# 03 — MFA, assurance e step-up

**Status: operacional local.** Frescor, ledger, perfis e engines são provados por
`tests/core_contract.rs`, `tests/engine.rs` e `tests/amr_hardening.rs`; TOTP/WebAuthn/recovery
pelos testes dos respectivos crates. Aparelho autenticador real, passkey em navegador/plataforma e
calibração de Argon2id permanecem `manual pendente`.

## O modelo: 2FA é elevação, não login paralelo

- `AssuranceLevel`: `Aal1` (um fator), `Aal2` (fator forte/MFA), `Aal3` (hardware/atestado e
  política mais forte). `Assurance` exige uma fonte explícita (`Provider`, `Policy`,
  `Evidence`); não é inferida de sessão nem de claim desconhecido.
- `AmrLedger` guarda `authenticated_at` (login primário) e uma sequência ordenada de `AmrEntry`
  (`method`, nível, `completed_at`, `purpose`). `amr_claim()` deduplica métodos preservando a
  ordem.
- `ProofPurpose::{Login, StepUp, Enrollment}`; uma entrada de `Enrollment` nunca conta como prova
  para step-up. `StepUpPolicy::evaluate` exige `auth_time` presente, prova dentro do frescor
  estrito (`elapsed < max_age`), método no `MethodSet`, perfil registrado elegível e nível mínimo.
- `max_age = 0` nunca satisfaz; idade igual a `max_age` é stale; prova no futuro além de
  `future_skew` (default do engine: 30 s) é `Denied { FutureProof }`.

## Perfis declarados

| `FactorProfile` | Método | Nível | Step-up? | MFA-equivalente | Resistente a phishing? |
|---|---|---|---|---|---|
| `totp()` | TOTP | `Aal2` | sim | sim | não |
| `webauthn()` | WebAuthn/passkey | `Aal2` | sim | sim | sim |
| `recovery_code_default()` | recovery | `Aal1` | não | não | não |
| `recovery_code_explicit_step_up()` | recovery | `Aal2` | sim | sim | não |
| `password()` | senha | `Aal1` | não | não | não |
| `federated()` | OIDC/OAuth | `Aal1` | não | não | desconhecido |

`FactorProfile::custom(method, level, eligibility, resistance)` cobre casos explícitos. O perfil
é declarado pelo adaptador; `SecondFactor::profile()` deve refletir a verdade do fator.

## Passo a passo com `AuthEngine`

```rust
use auth_auy::{
    AssuranceLevel, AuthEngine, AuthenticationMethod, Duration, MethodSet, StepUpPolicy,
    Timestamp,
};

let policy = StepUpPolicy::new(
    AssuranceLevel::Aal2,
    Duration::from_secs(300),
    MethodSet::try_new(vec![
        AuthenticationMethod::WebAuthn,
        AuthenticationMethod::Totp,
    ])?,
);
let now = Timestamp::from_unix_seconds(1_700_000_000);

match engine.require_step_up(&session_id, &policy, now).await? {
    auth_auy::StepUpAction::Satisfied => { /* já há prova fresca */ }
    auth_auy::StepUpAction::Challenge { offer } => {
        // Envie `offer.handle()`/método e, se houver, `offer.presentation()` (ex.: JSON WebAuthn)
        // ao cliente; valide a prova no adaptador.
        let proof = auth_auy::StepUpProof::from_offer(
            &offer,
            auth_auy::FactorProof::transient_bytes(codigo_recebido.into_bytes()),
        );
        let updated = engine.complete_step_up(&session_id, proof, now).await?;
        // `updated.session().assurance().level()` sobe, nunca desce.
    }
    auth_auy::StepUpAction::EnrollmentRequired { eligible } => { /* orientar inscrição */ }
    auth_auy::StepUpAction::NotConfigured => { /* registrar fator no builder */ }
    auth_auy::StepUpAction::FactorUnavailable { .. } => { /* throttle/indisponível */ }
    auth_auy::StepUpAction::Denied { reason } => { /* 401/403 sem efeito */ }
}
```

- `require_step_up` seleciona o primeiro fator elegível na ordem do builder, tenta
  `SecondFactor::begin` e devolve `Challenge { offer }`; `NotEnrolled` passa ao próximo elegível;
  outro erro vira `FactorUnavailable { method, error }`. `offer.presentation()` (quando presente)
  carrega os dados públicos do desafio, como o JSON de opções WebAuthn; o engine não interpreta
  nem valida esse conteúdo.
- `complete_step_up` rejeita sessão ausente/expirada/revogada (`Rejected`/`Unavailable`), exige
  fator registrado para o método, chama `verify` com o handle e confere que o resultado tem o
  mesmo método e `ProofPurpose::StepUp`. Só então registra `AmrEntry` e eleva a assurance com
  `max(atual, resultado)`. Erros de fator não alteram a sessão.
- Sem fator registrado no engine, `StepUpPolicy::evaluate` devolve `NotConfigured`; não há
  `Permit` implícito. O `Decision::StepUp { policy }` da `AuthzPolicy` é só uma exigência: o
  handler ainda precisa do fluxo acima e de nova decisão `Permit`.
- Em rotas HTML, o `ChallengeOffer` deve virar formulário de OTP; a view/rota de step-up precisa
  ser alcançável com a assurance atual (não exija o nível-alvo para acessar a tela de elevação).
  Detalhes de UI/HTTP em [`07`](07-integracao-web-router-template.md).

## Fator TOTP (`auth-auy-totp`)

```rust
use std::sync::Arc;
use auth_auy_totp::{TotpClock, TotpConfig, TotpFactor, TotpStore};

let config = TotpConfig::new(30, 6, 1, 120)?; // passo, dígitos, skew, TTL do desafio
let factor = TotpFactor::new(
    config,
    Arc::new(meu_totp_store), // implementa TotpStore
    Arc::new(meu_hardening_gate),
    Arc::new(meu_clock),      // implementa TotpClock
);
let engine = AuthEngine::builder(store)
    .policy(policy)
    .factor(Arc::new(factor))
    .build();
```

`TotpConfig::new(step_secs, digits, skew_steps, challenge_ttl_secs)` aceita passo 15..=120 s,
dígitos 6..=8, skew 0..=2 e TTL 1..=600 s; `Default` é 30/6/1/300. O `TotpStore` precisa:

- `load_secret`/`save_secret`/`delete_secret`: ler, instalar/substituir e remover o segredo
  inscrito do sujeito (16..=64 bytes); `save_secret` é chamado por
  `TotpFactor::set_secret` depois de `confirm_enrollment_code`; `delete_secret` por
  `remove_secret` e pelo `CredentialReset`;
- `consume_step`: marcar atomicamente `(sujeito, passo)` e devolver `true` só na primeira vez
  (replay do mesmo código/step falha);
- `store_challenge`/`consume_challenge`: persistir e consumir o desafio de uso único vinculado a
  sujeito, propósito e expiração; nunca consumir em falha de `HardeningGate`/código inválido.

Enrollment/rotação: `TotpFactor::generate_secret`, `confirm_enrollment_code(&secret, code)`,
`set_secret(&verified_identity, secret)` e `remove_secret(&verified_identity)`; para rotação,
depois de `set_secret` chame `AuthEngine::revoke_subject`. Mais detalhes em
[`09`](09-recuperacao-e-ciclo-de-vida.md).

O adaptador usa SHA-1 e TOTP RFC 6238 via `totp-rs`, verifica skew limitado, consome o desafio e o
passo, e faz verificação dummy para sujeito sem segredo (evita enumeração grosseira). Um passo já
consumido devolve `FactorError::Replay`; desafio vencido devolve `Expired`/`InvalidProof`; o erro
não contém segredo, código ou sujeito. O código OTP é transportado em `FactorProof` (material
transitório, `Debug` redigido) e nunca deve ser logado.

## QR Code TOTP opcional (`qr`)

Com `features = ["qr"]` em `auth-auy-totp` (ou `mfa-totp-qr` na fachada), o adaptador emite a URI
`otpauth://totp/...` e renderiza SVG autocontido via `qr-code-styling` (sem `resvg`/PDF/raster).
O caminho comum carrega o segredo já inscrito no `TotpStore`:

```rust
use auth_auy_totp::{
    QrColor, QrFinderCenterShape, QrFinderShape, QrLogo, QrModuleShape, TotpQrOptions,
};

let provisioning = factor
    .provisioning(&identity, "Auy", "alice@example.invalid")
    .await?;

let logo = QrLogo::new(std::fs::read("logo.png")?)?
    .with_size_ratio(0.25)?
    .with_padding(8)?
    .with_border(3, QrColor::rgb(255, 255, 255))?
    .with_border_radius(6.0)?;

let options = TotpQrOptions::new(320, 32)?
    .with_module_shape(QrModuleShape::Rounded)
    .with_finder_shape(QrFinderShape::ExtraRounded)
    .with_finder_center_shape(QrFinderCenterShape::Dot)
    .with_colors(QrColor::rgb(20, 40, 80), QrColor::WHITE)
    .with_logo(logo);

let svg: String = provisioning.qr_svg(&options)?;
```

- `TotpFactor::provisioning(&identity, issuer, account)` devolve `NotEnrolled` se não houver
  segredo. `TotpProvisioning::new(issuer, account, secret, config)` atende o root que acabou de
  gerar o segredo; `uri()` devolve `ProvisioningUri` e `qr_svg(&options)` renderiza direto.
- `TotpQrOptions::default()` usa 256 px, margem 24 px, módulos/finder quadrados e preto/branco.
  `TotpQrOptions::new(size, margin)` exige 128..=2048 px e `2 * margin < size`; a margem é
  quiet-zone e não pode ser zero a ponto de colar os módulos. `with_size`/`with_margin` revalidam.
- `QrModuleShape`: `Square`, `Dots`, `Rounded`, `Classy`, `ClassyRounded`, `ExtraRounded`.
  `QrFinderShape` controla o quadrado externo (`Square`, `Dot`, `ExtraRounded`, `FromDots`);
  `QrFinderCenterShape` controla o centro (`Square`, `Dot`, `FromDots`).
- `QrLogo::new(bytes)` aceita somente PNG, JPEG ou WebP (até 1 MiB); `with_size_ratio` aceita
  0.10..=0.35; `with_padding` 0..=64; `with_border(width, color)` largura até 32; border radius
  0..=32. O logo é embutido em data URI, com módulos ocultos atrás; a correção sobe para `H` com
  logo (sem logo é `Q`). A borda é um `<rect>` anterior ao `<image>`; o SVG carrega `<?xml ...?>`
  e `viewBox` explícito.
- Cores iguais, dimensões inválidas, logo fora dos formatos/limites e parâmetros não finitos
  falham com `FactorError::InvalidInput`.
- **Material sensível:** a URI contém o segredo e o QR codifica a mesma URI. Trate URI/SVG como
  segredo: não grave em log, telemetria, histórico ou cache público. `ProvisioningUri`/
  `TotpProvisioning` redigem `Debug`/`Display` e a URI é limpa no drop; o SVG não é redigido pelo
  root. Entregue com `Content-Type: image/svg+xml; charset=utf-8` (ou embuta em `<img>`) e cache
  privado curto/no-store; `issuer`/`account` não devem aparecer em erro. Leitura em aparelho real
  segue `manual pendente`.

## Códigos de recuperação (`auth-auy-recovery`)

```rust
use std::sync::Arc;
use auth_auy_recovery::{
    RecoveryCode, RecoveryFactor, RecoveryHasher, RecoveryParams, RecoveryKdf,
};

let code = RecoveryCode::generate()?; // 256 bits, grupos hex; mostre uma vez ao usuário
let hasher = Arc::new(RecoveryHasher::new(
    RecoveryParams::recommended(), // Argon2id: 19 MiB, 2 iterações, 1 lane
    pepper_do_root,                  // mínimo 16 bytes, fora do banco
)?);
let verifier = hasher.hash_code(&code)?; // persistir versão/params/salt/hash; nunca o código
let factor = RecoveryFactor::new(
    Arc::new(meu_recovery_store),
    kdf, // Arc<dyn RecoveryKdf>; em async use executor bloqueante (ver 04)
    Arc::new(meu_hardening_gate),
    Arc::new(meu_clock),
    120, // TTL do desafio: 1..=600 s
)?;
```

- `RecoveryParams::new(version, m_cost, t_cost, p_cost)` aceita `version = 1`, memória 8..=65 536
  KiB, iterações 1..=4 e paralelismo 1..=4; `recommended()` é o baseline. Calibre em produção e
  mantenha o orçamento de CPU/memória ([`04`](04-hardening-kdf-telemetria.md)).
- `RecoveryHasher::hash_code` gera salt CSPRNG e deriva com Argon2id; `hash_code_with_salt` serve
  persistência/testes determinísticos; `verify_code` normaliza o código (hífens/espaços ignorados),
  compara em tempo constante e executa a mesma derivação dummy para sujeito inexistente/entrada
  malformada. `RecoveryVerifier::from_parts` valida salt 16/hash 32 bytes ao carregar do store.
- `RecoveryStore` guarda o verifier ativo (`load_verifier`/`save_verifier`/`delete_verifier`),
  desafio e consumo atômico: `consume_verifier` devolve `true` só uma vez; `consume_challenge`
  devolve `None` para inexistente/vencido/outro sujeito. Use `RecoveryHasher::issue_code()` para
  gerar `(code, verifier)` e `RecoveryFactor::install_verifier(&identity, verifier)` para
  instalar/rotacionar (substitui o verifier ativo); o código é mostrado uma vez e consumo é de
  uso único. `begin_for_subject`/`verify_for_subject` cobrem login sem fator primário; ver
  [`09`](09-recuperacao-e-ciclo-de-vida.md).
- `RecoveryFactor` devolve `FactorProofResult` com o nível do perfil: `Aal1` no default e
  `Aal2` após `with_explicit_step_up()`. O perfil default
  (`FactorProfile::recovery_code_default()`) **não** é elegível a step-up.
  `with_explicit_step_up()` é opt-in explícito do root que declara perfil elegível/MFA-equivalente
  e eleva a prova para `Aal2`; só chame com decisão de política registrada. Recovery não é
  resistente a phishing nem eleva `Aal3`; não use como atalho para assurance.
- `InlineRecoveryKdf` existe para testes/sync; em runtime async, injete um `RecoveryKdf` que rode
  Argon2id fora do executor (o harness oferece `BlockingRecoveryKdf` com `spawn_blocking`).
- `RecoveryFactor` chama `HardeningGate::admit()` antes de consumir desafio/KDF; negação preserva
  desafio e não gasta KDF.

## WebAuthn / passkeys (`auth-auy-webauthn`)

```rust
use std::sync::Arc;
use auth_auy_webauthn::{LocalhostPolicy, WebauthnConfig, WebauthnFactor};

let config = WebauthnConfig::new(
    "login.example.invalid",         // RP ID fixo no servidor
    "Auy",                           // nome exibido
    "https://login.example.invalid", // origem primária exata
    LocalhostPolicy::Forbid,
)?
.with_origin("https://app.example.invalid")?; // origem adicional exata, opcional

let factor = WebauthnFactor::new(
    config,
    Arc::new(meu_webauthn_store),
    Arc::new(meu_hardening_gate),
    Arc::new(meu_clock),
    300, // TTL da cerimônia: 1..=600 s
)?;
```

- `WebauthnConfig::new(rp_id, rp_name, origin, LocalhostPolicy)` exige HTTPS, host/`rp_id` ASCII
  sem `/`/`:`, origens sem userinfo/query/fragmento/path não raiz e sem wildcard. `localhost`,
  `127.0.0.1` e `[::1]` em HTTP só com `LocalhostPolicy::Allow` explícito (desenvolvimento).
  RP ID, origens e nome nunca vêm do request. `with_origin` acrescenta origens exatas à allowlist.
- Inscrição: `begin_registration(&identity, purpose)` devolve `WebauthnChallenge` com
  `offer()` e `options_json()` para `navigator.credentials.create`; depois
  `finish_registration(&identity, handle, response_json)` consome a cerimônia e persiste a
  passkey via `WebauthnStore::save_passkey`. A resposta é JSON de `RegisterPublicKeyCredential`.
- Autenticação: `begin_authentication(&identity, purpose)` devolve `WebauthnChallenge` com
  `options_json()` para `navigator.credentials.get`; `SecondFactor::verify(&identity, handle,
  FactorProof::transient_bytes(response_json.into_bytes()))` valida a cerimônia, exige
  `user_verified()`, atualiza contador/credencial e devolve a prova. A resposta é JSON de
  `PublicKeyCredential`. Para login direto, chame `factor.verify` e registre a prova; para
  step-up, veja a nota abaixo.
- `WebauthnStore` carrega/salva `Passkey` (`load_passkeys`/`save_passkey`/
  `remove_passkey`/`delete_passkeys`) e guarda/consome `WebauthnCeremony` de forma atômica,
  vinculada a sujeito/propósito/TTL. Cerimônia consumida não é reutilizada; replay/expiração/
  sujeito divergente negam. `begin_*` e `verify` chamam o `HardeningGate`. O root pode remover
  uma passkey com `WebauthnFactor::remove_passkey(&identity, &passkey)` ou todas com
  `delete_passkeys(&identity)`; após remoção/rotação, use `AuthEngine::revoke_subject`.
- **Step-up no `AuthEngine`:** `StepUpAction::Challenge { offer }` carrega o handle e a
  apresentação pública em `offer.presentation()`. Para WebAuthn, o fator coloca nessa
  apresentação o mesmo JSON de `WebauthnChallenge::options_json()` serializado em
  `begin_authentication`/`begin_registration`; o root lê `offer.presentation()`, entrega ao
  cliente e, após a credencial, chama `engine.complete_step_up` com
  `StepUpProof::from_offer(&offer, FactorProof::transient_bytes(response_json.into_bytes()))`.
  Não chame `begin_authentication` de novo depois de `require_step_up`: isso criaria uma segunda
  cerimônia e deixaria a primeira órfã. O adaptador direto continua podendo usar
  `begin_authentication` + `WebauthnChallenge::options_json()` para login/enrollment.
- `ChallengeOffer::presentation()` é opcional (fatores como TOTP não precisam); o núcleo não
  interpreta o conteúdo, apenas o preserva até a borda. O `Debug` de `ChallengePresentation` é
  redigido; não grave opções ou handle em log/telemetria.
- Conditional UI (`conditional-ui`) é progressiva: use `autocomplete="username webauthn"`, chame
  `mediation: "conditional"` somente se a API/capability existir e mantenha o botão explícito e o
  login por identificador como fallback. AAGUID, backup/sincronização e atestação são sinais/UX,
  não assurance por si. O servidor decide challenge, RP ID e allowlist de credenciais
  (`allowCredentials` do usuário ativo no step-up). Detalhes de UI em
  [`07`](07-integracao-web-router-template.md); dispositivo real/AT/plataforma `manual pendente`.

## Prova local

```bash
cargo test -p auth-auy --locked
cargo test -p auth-auy-totp --locked
cargo test -p auth-auy-totp --all-features --locked    # inclui QR
cargo test -p auth-auy-webauthn --all-features --locked
cargo test -p auth-auy-recovery --locked
cargo test -p auth-auy-harness --test hardening --locked
```

[← Anterior: Login e identidade](02-login-e-identidade.md) · [Índice](README.md) · [Próximo →](04-hardening-kdf-telemetria.md)
