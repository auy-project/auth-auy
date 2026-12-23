# 19 — Sequência operacional e DoD por fase

> **Estado:** plano executado no workspace `0.1.0`; A-1…A8 implementadas e A9 local verde; a
> publicação `0.1.0` segue [`ADR-auth-029`](../adr/0029-publicacao-0.1.0-risco-residual.md) e a
> evidência manual permanece pendente. Este documento preserva a **ordem
> prática de execução**: cada passo tem entrada, ação, saída, prova e critério de pronto. O
> detalhe técnico de cada fase está nos documentos `10`–`23`; em dúvida, prevalecem `MODULE.md`,
> o desenho e a norma (`MAIA-manifest/manifesto/`, `project-guidelines/docs/`). A evidência do
> estado atual está em [`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

## 1. Regras de execução

1. Execute **strictly sequentially**: A-1 → A0 → A1 → A2 → A3 → A4 → A5 → A6 → A7 → A8 → A9.
   Não antecipe código de fase futura para “testar” uma fase atual.
2. Uma fase só termina com `./tools/verify.sh --strict` verde **duas vezes seguidas** e, quando o
   CLI MAIA existir, `cargo run -p auy -- verify module=auth --strict` verde duas vezes. Sem
   CLI, registre `not_run` com dono; nunca chame de verde.
3. Em cada fase: leia contrato/desenho/ADR → escreva o teste/fixture vermelho → faça a menor
   edição → teste do módulo verde → `verify --strict` 2× → teste de remoção → ADR/docs no mesmo
   diff. Nenhum `#[allow]` novo sem `reason`; nenhuma regra duplicada.
4. Mudança de contrato público, porta, costura, feature, schema, assinatura, default, gate ou
   artefato derivado: ADR na série `auth` no mesmo diff. Não edite golden/sidecar/índice à mão.
5. Registre cada evidência com comando, commit/árvore, resultado, `not_run` e limitações. Uma
   afirmação de segurança/desempenho/conformidade sem tarefa medida é proibida.
6. Rollback de cada fase está no documento da fase e deve ser ensaiado antes de avançar; se não
   for possível reverter sem quebrar a anterior, a fase não terminou.

## 2. Preparação do ambiente de execução

Antes de A-1 (sem alterar contrato):

```bash
cd auth-auy
git status --short
# confirmar que _ref/ não será commitado e que docs/ref, target, harness ficam fora do pacote
rustc --version && cargo --version
```

Garantir disponíveis (ou registrar ausência como `not_run` com dono): Rust pinado `1.100.1`
(`rust-toolchain.toml` ainda será criado em A-1), `rustfmt`, `clippy`, `cargo-deny`,
`cargo-machete`, `cargo-hack`, `cargo-nextest` (opcional), `typos`, `python3`, `trybuild`
via dev-dependency. Ferramenta ausente não vira `pass`: o script deve listá-la.

## 3. Fase A-1 — Fundação, rigor, workspace vazio e gates

**Entrada:** desenho aprovado; sem `Cargo.toml`. **Especificação:**
[`10-rigor-e-gates.md`](10-rigor-e-gates.md).

1. Abrir ADRs `ADR-auth-015` (no_std/futures/MSRV/toolchain; decisão commons-nosemântica) e
   `ADR-auth-016` (workspace, crates, features, publish order).
2. Criar workspace virtual, `crates/auth-auy` vazio (`no_std` + `alloc`; `default = []`; `std`
   opcional), `Cargo.lock`, pin `1.100.1`, `rustfmt.toml`, `clippy.toml`, `deny.toml`.
3. Configurar lints do workspace e `[lints] workspace = true` no crate; `unsafe_code = forbid`;
   sem `unwrap/expect/panic/unsafe/as/index/HashMap/tempo/env` em `src`.
4. Criar `tools/verify.sh`, `check_links.py`, `check_manifest.py`, `check_lints.py` e
   `.github/workflows/ci.yml`; ligar `sonar-project.properties` (token só em secret).
5. Atualizar `docs/README.md`; validar `read_first` ou registrar a lista real por ADR (≤ 5).
6. Injetar cada erro de base (§4 de `10`) e provar que o gate acusa; se não acusar, corrigir.

```bash
./tools/verify.sh --strict
./tools/verify.sh --strict
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo deny check && cargo machete
```

**DoD A-1:** workspace/crate vazio criado; dois ADR anexados; todos os gates de base verdes 2×;
teste de remoção de A-1 registrado; nenhum domínio escrito; `verify` reporta honestamente
`not_run` para alvos ainda inexistentes.

## 4. Fase A0 — Contrato puro, tipos opacos, erros e semântica

**Entrada:** A-1 verde 2×. **Especificação:** [`11-contrato-e-tipos.md`](11-contrato-e-tipos.md).

1. Resolver `read_first` real (recomendado: `MODULE.md`, `crates/auth-auy/auth.contract`,
   `crates/auth-auy/src/login.rs`, `src/login.test.rs`, `src/assurance.rs`; ≤ 5) e registrar a
   decisão de `commons-auy`/`no_std` em `ADR-auth-015`.
2. Escrever primeiro `tests/ui.rs`, fixtures `tests/ui/*.rs` + `.stderr` e `tests/ui-pass/*.rs`
   para tipos opacos/ausência de `Default`/`From<String>`; observar falha vermelha.
3. Implementar `contract.rs`, `error.rs`, `semantic.rs`, `login.rs` e `assurance.rs` (tipos
   base, newtypes, enums fechados, construtores explícitos, erros redigidos).
4. Criar `tests/boundary_imports.rs` e `tests/semantic_exhaustive.rs`; provar única fonte de
   `SemanticNode`, estados `lock/expiring/expired/recovery-available/logged-out`, `Lang` e todas
   as projeções; sem `security.*`/`a11y` paralelo.
5. Registrar em `auth.contract` e `MODULE.md` (se público) os tipos, donos, testes e limites.

```bash
./tools/verify.sh --strict
./tools/verify.sh --strict
cargo test -p auth-auy --test ui --locked
cargo test -p auth-auy --test boundary_imports --locked
cargo test -p auth-auy --test semantic_exhaustive --locked
```

**DoD A0:** todas as opacidades e enums/erros cobertos por `tests/ui` + `ui-pass`; `.stderr`
revisado; `boundary.imports` sem dependência proibida; `semantic.auth_states_exhaustive` verde;
erros redigidos sem PII/segredo; `std` opcional não altera domínio; teste de remoção de A0
registrado; `verify --strict` 2×.

## 5. Fase A1 — Provedores como política, login e identidade verificada

**Entrada:** A0 verde 2×. **Especificação:** [`12-provedores-e-login.md`](12-provedores-e-login.md).

1. Escrever testes vermelhos de `ProviderKind`/política, `AuthFlow` single-use, `VerifiedEmail`,
   `Assurance` declarada e golden de subject pseudônimo (fixture sentinela).
2. Implementar `ProviderKind` fechado (sem `Gmail`), política por provedor, `VerifiedIdentity`/
   `VerifiedEmail` opacos, `SubjectId` pseudônimo e `AuthFlow` com `state`/nonce/PKCE consumidos
   uma única vez; sem I/O/crypto/tempo global.
3. Cobrir replay, mismatch, expiração, cancelamento, `email_verified=false/ausente`, assurance
   inferida, subject/e-mail/CPF em `Debug`/golden/erro; provar `provider.config_only` via
   `cargo tree`/manifesto.
4. Documentar que validação OIDC/OAuth real é de A8; nenhuma linha de protocolo entra no núcleo.
5. Atualizar `auth.contract`, ADR de contrato e docs; executar remoção de A1 (ver `12` §5).

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test provider --locked
cargo test -p auth-auy --test golden_no_raw_subject --locked
```

**DoD A1:** provedores como política; Gmail não é provedor; `VerifiedIdentity`/`VerifiedEmail`
opacos; `AuthFlow` single-use; `provider.config_only`,
`identity.email_requires_verified_claim`, `login.replay_is_rejected`,
`assurance.explicit_per_provider`, `golden.no_raw_subject` verdes; testes de protocolo real
explicitamente adiados a A8; `verify` 2×.

## 6. Fase A2 — Assurance, MFA, step-up, recuperação (contrato) e hardening

**Entrada:** A1 verde 2×. **Especificação:** [`13-mfa-assurance-hardening.md`](13-mfa-assurance-hardening.md).

1. Escrever testes vermelhos de `AmrLedger` (freshness inclusivo, `max_age=0`, `auth_time`
   ausente/futuro, sem downgrade, recovery não step-up), `StepUpPolicy`/`StepUpOutcome`,
   `HardeningPolicy` e fixtures de compilação.
2. Implementar tipos enums fechados/portas `SecondFactor` (`BoxFuture`, object-safe,
   `Send`), `ChallengeHandle`/`FactorProof` opacos, erros fechados sem segredo; sem
   `async-trait`/crypto/KDF/tempo/RNG no núcleo.
3. Registrar contrato de recovery (256 bits CSPRNG injetado, Argon2id+sal+pepper versionado,
   tempo constante/atômico, não step-up default, revoga sessões) e hardening (admissão/limites
   antes do KDF, dummy, backpressure/timeout) — implementação real fica em A7.
4. Cobrir bordas, falhas de porta e ausência de `Satisfied`/`Permit` por omissão; teste de
   object-safety/`no_std`; registrar provas de adaptador pendentes em A7.

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test step_up --locked
cargo test -p auth-auy --test assurance --locked
```

**DoD A2:** assurance com fonte obrigatória; `AmrLedger` puro/frescor inclusivo
fail-closed; `StepUpPolicy`/`HardeningPolicy` sem `Default` e sem atalho; recovery não step-up
default; `SecondFactor` object-safe; fixtures ui/ui-pass verdes; pendências de adaptador (A7)
bloqueando o aceite e registradas; `verify` 2×.

## 7. Fase A3 — Risco, consistência, autorização e `Decision`

**Entrada:** A2 verde 2×. **Especificação:** [`14-risco-e-autorizacao.md`](14-risco-e-autorizacao.md).

1. Escrever testes vermelhos de risco monotônico (só eleva), PII/CPF/e-mail/IP/documento em
   projeções, `SessionView` sem `authorized`, `AccessRequest` com escopo/tenant explícito,
   `AuthzPolicy`/`Decision` e fixtures de compilação.
2. Implementar `RiskSignal`/`RiskPolicy`/`RiskAssessment` (ação fechada, nunca `Permit`),
   `ConsistencyChecker`/`IdentityResolution` com referências opacas, `SessionView`,
   `AccessContext`/`Authority`/`AccessRequest` e `Decision` fechada (com tipos de delegação
   opacos reservados a A4).
3. Provar default deny, `StepUp`/`RequireEnrollment`/`Review`/`Confirm` não são permissão,
   tenant/escopo ausente nega, erro de store/política nega; nenhum motor/HTTP/cripto no núcleo.
4. Fixar ADR de `AccessContext`/`AccessRequest`/`Decision`/`TenantScope`/`EffectClass` e a
   fronteira com A4/A8; sem campo `authorized`/token/cookie na sessão.

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test risk --locked
cargo test -p auth-auy --test authz --locked
```

**DoD A3:** risco/consistência só elevam; PII/segredo ausentes de projeção/erro; sessão sem
`authorized`; `AccessContext`/`AccessRequest`/`Decision` fechados e privados; `AuthzPolicy`
obrigatória/default deny; provas `risk.only_raises_requirement`, `authz.deny_by_default`,
`authz.step_up_not_permit`, `assurance.never_inferred_from_session`,
`risk.no_pii_in_projection`, `consistency.no_raw_pii`, `errors.no_secret_in_hint` verdes; teste
de remoção; `verify` 2×.

## 8. Fase A4 — Agente, delegação, mandate e confirmação humana

**Entrada:** A3 verde 2×. **Especificação:** [`15-agente-mandato-e-confirmacao.md`](15-agente-mandato-e-confirmacao.md).

1. Escrever testes/fixtures vermelhos de `DelegationGrant`/`Scopes` sem wildcard/vazio, `Money`
   inteiro+moeda, mandato expirado/audiência errada/valor divergente, prompt hostil, agente
   tentando confirmar o próprio efeito, `AgentAuthzPolicy` ausente e opacidade.
2. Implementar `DelegationGrant`, `VerifiedDelegation`/`VerifiedMandate` opacos, validação pura
   de delegação/mandato com tempo injetado, confirmação humana que exige `Authority::Human` +
   assurance/frescor; mesma `AuthzPolicy`/`Decision` para humano e agente.
3. Provar três identidades separadas, token de agente com audiência, revogação no próximo
   passo, ausência de token/sessão humana como credencial de agente, referências sem prompt/PII.
4. Registrar pendências dependentes do root (ledger/HITL/revogação real/outbox) para A8; não
   declarar verdes com dublê frouxo.

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test delegation --locked
cargo test -p auth-auy --test mandate --locked
```

**DoD A4:** tipos/políticas válidos; agente nunca confirma o próprio efeito; mandate/delegação
negam fora de escopo/audiência/prazo/valor; escopo vazio/wildcard e `AgentAuthzPolicy` falham
em compilação; todas as provas `auth.agent.delegated`, `auth.mandate.verified`,
`auth.effect.step_up`, `auth.token.audience`, `auth.confirm.human`, `auth.consent.revocable`,
`auth.context.single_policy`, `auth.delegation.no_wildcard`, `auth.trace.references` verdes ou
pendência de root explicitamente registrada; teste de remoção; `verify` 2×.

## 9. Fase A5 — Recibos de ação: núcleo puro

**Entrada:** A4 verde 2×. **Especificação:** [`16-recibos-de-acao.md`](16-recibos-de-acao.md) A5.

1. Escrever primeiro fixtures/testes estruturais de `ActionClaim`/`ReceiptBody`/`ReceiptId`/
   `SignedReceipt`/`VerifiedReceipt`/portas; opacidade, sem payload cru/`Value`/actor string,
   `Debug` redigido.
2. Implementar `HashAlgorithm`, `Digest`, `ReceiptId`, `ActionClaim`, `ActorSnapshot`,
   `ReceiptBody`, `SignedReceipt`, `VerifiedReceipt`, `ReceiptIssuer` (BoxFuture) e
   `ReceiptVerifier` (sync com key ring local), erros; sem hash/canonicalização/assinatura no
   núcleo.
3. Anexar ADR de schema `auth-auy/receipt/v1`, domínio, canonicalização, suíte Ed25519 baseline,
   BLAKE3 opt-in, PQC futura, key ring/rotação e limites; sem código do adaptador antes.
4. Rodar remoção de A5 e registrar que provas comportamentais (`receipt.deterministic_id`,
   tamper, vetores) são de A6.

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test receipt_contract --locked
```

**DoD A5:** contrato puro opaco/sem `Default`/payload cru/PII; portas objeto-seguras com futures
boxed; `no_std` compila; fixtures `ui.*`/`ui-pass` verdes; ADR de recibo anexada; `verify` 2×;
rollback mantém A4.

## 10. Fase A6 — Recibos: adaptador `auth-auy-receipts`

**Entrada:** A5 verde 2×. **Especificação:** [`16-recibos-de-acao.md`](16-recibos-de-acao.md) A6.

1. Criar crate `auth-auy-receipts` separado, deps pinadas/auditadas (`sha2`,
   `ed25519-dalek`, codec CBOR/COSE escolhido, `blake3` opcional), `default = []`, sem `unsafe`.
2. Congelar vetores SHA-256/BLAKE3 e CBOR; escrever antes testes negativos do decoder hostil
   (chaves duplicadas, indefinidos, não canônico, tags, profundidade/tamanho, schema/obrigatório
   ausente, float) e de assinatura/chave/rotação/revogação.
3. Implementar canonicalizador/decoder com limites antes de alocar, `Sha256` default,
   `Blake3` atrás de feature, Ed25519 sobre bytes canônicos, key ring público/rotação; campos
   `HashAlgorithm`/`SignatureSuiteId`/`key_id` protegidos; erro fechado sem fallback de hash.
4. Provar todos os `receipt.*` de A6, feature matrix ui-pass/ui-fail, fuzz smoke do decoder
   (workspace excluído) e `cargo package --list` limpo; `receipt.outbox_idempotent` e
   `receipt.confirm_human` ficam para o harness A8 (falha injetada).
5. Teste de remoção de A6 (desautorizar assinatura, aceitar `none`/suíte/chave revogada,
   permitir encoding não canônico, cair para SHA-256 sem feature, remover limites).

```bash
./tools/verify.sh --strict
cargo test -p auth-auy-receipts --locked
cargo test -p auth-auy-receipts --no-default-features --locked
cargo test -p auth-auy-receipts --all-features --locked
cargo hack check --workspace --each-feature --no-dev-deps
cargo package -p auth-auy-receipts --list --locked
```

**DoD A6:** vetores SHA-256/BLAKE3/decoder hostil/tamper/allowlist/key rotation/chain verdes;
BLAKE3 sem backend falha fechado e não substitui SHA-256; Ed25519 baseline; PQC apenas seam; sem
segredo/PII em golden/erro; feature matrix e pacote limpos; `verify` 2×; pendências de outbox/
confirmação atribuídas a A8.

## 11. Fase A7 — Adaptadores de fator, hardening, features e pacotes

**Entrada:** A6 verde 2×. **Especificação:** [`17-adaptadores-e-features.md`](17-adaptadores-e-features.md).

1. Anexar ADR de adaptadores/features/pins/parâmetros; criar crates `auth-auy-totp`,
   `auth-auy-webauthn`, `auth-auy-recovery` e, se aprovada, `auth-auy-adapters` (fachada sem
   ciclo; features `mfa-*`, `action-receipts*`).
2. Escrever testes vermelhos/dublês de contagem de KDF, replay/consumo atômico, RP/origem/UV/
   userHandle, entropia 256 bits/Argon2id/salt/pepper/constante-time, erro uniforme, limite/
   admissão antes do KDF.
3. Implementar cada adaptador com dependências fixadas, cofres/stores injetados, relógio
   injetado, zeroização/redação, futures boxed; segredo/código/chave nunca em golden/log/erro.
4. Executar provas `totp.*`, `webauthn.*`, `recovery.*`, `hardening.*`, stress determinístico
   de concorrência e crash-injection de store; feature matrix e package list/dry-run por crate;
   Signal API/condicional UI ficam no root A8.
5. Teste de remoção por adaptador; registrar as pendências manuais (dispositivos/navegadores/
   provedores) e ordem de publicação.

```bash
./tools/verify.sh --strict
cargo test -p auth-auy-totp --locked
cargo test -p auth-auy-webauthn --locked
cargo test -p auth-auy-recovery --locked
cargo hack check --workspace --each-feature --no-dev-deps
cargo package --workspace --list --locked
```

**DoD A7:** três adaptadores e fachada opcional verdes; replay/concorrência/KDF/hardening/RP/UV/
recovery provados; features não puxam deps para núcleo; `HashAlgorithm::Blake3` sem backend
falha; package limpo; `verify` 2×; manual pendente documentado; rollback por adaptador.

## 12. Fase A8 — Integração web, router, template e provedores de referência

**Entrada:** A7 verde 2×. **Especificação:**
[`18-integracao-web-router-e-template.md`](18-integracao-web-router-e-template.md).

1. Criar harness não publicado com `router-auy 0.5.0`, `template-auy 0.5.0`, `html-auy 0.4.0`,
   `openidconnect`/`oauth2` pinados.
2. Escrever vermelhos de `Authorizer::decide`, `ConfirmationLedger`, `Grant` selado, erros
   estáveis, mapeamento de `Decision`, contexto/tenant/operação, cookies/CSRF/Origin/redirect/
   headers/cache/UI e protocolo (issuer/aud/nonce/PKCE/redirect/discovery/SSRF/form_post).
3. Implementar bridge/root, sessão/cookie/CSRF/Origin/returnTo/headers/CSP/cache/303/session
   rotation/logout, view tipada com `template/html` 0.4.0, adaptadores de provedor de referência,
   UI progressiva passkey/OTP e Signal API só após 404; outbox/idempotência de recibo no root.
4. Executar testes de borda/segurança/UI automatizável e outbox/crash-injection; rodar remoção
   de A8 (middleware/global auth, StepUp→Allow, bearer sem verificação, sem CSRF/Origin,
   returnTo/redirect aberto, headers/CSP ausentes, no-store em página navegável, GET mutável,
   token/PII em log, Signal API fora de 404, view sem foco/live region).
5. Separar e registrar `manual` tudo que exige navegador/AT/dispositivo/provedor real; não
   converter evidência manual em pass.

```bash
./tools/verify.sh --strict
cargo test --manifest-path harness/auth-web/Cargo.toml --locked
```

**DoD A8:** harness fora do `.crate`; `Authorizer::decide`/ledger/mapeamento/erros/headers/CSRF/
sessão/redirect/UI verdes; adaptadores de provedor validam protocolo; `login.*`, `api.*`,
`web.*`, `ui.*` automatizáveis, `webauthn.signal_only_explicit_404`, `otp.*` e
`receipt.outbox_idempotent`/`receipt.confirm_human` verdes; manual pendente listado; `verify` 2×;
teste de remoção; rollback do harness.

## 13. Fase A9 — Fechamento, provas profundas, aceite e publicação

**Entrada:** A8 verde 2×. **Especificação:**
[`20-provas-adversariais-e-remocao.md`](20-provas-adversariais-e-remocao.md) e
[`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

1. Executar revisão final de todos os invariantes/`tests/ui`/`ui-pass`/golden; nenhum gate
   ativo sem teste de remoção; nenhum `not_run` exigido escondido.
2. Rodar provas profundas: `cargo nextest` (se usado) e `cargo test`, property tests,
   decoder fuzz smoke, mutation scoped em `AmrLedger`/`StepUpPolicy`/`AuthzPolicy`/recibo,
   stress/crash-injection de stores/outbox, auditoria de dependências e segredos; registrar
   evidência/limites (fuzz não prova ausência; mutante sem sobrevivente injustificado).
3. Rodar matriz final (comandos do [aceite](../ops/aceite-release-e-manual.md) §2): fmt/clippy/test all+no-default/doc/links/typos/
   deny/audit/machete/features/package list+dry-run/semver/Sonar/`verify` 2×.
4. Confirmar pacote limpo (`_ref/`, `docs/ref/`, harness, target fora), `Cargo.lock`,
   `include`/`exclude`, versão SemVer inicial, `README`/`MODULE`/`USAGE`/`CHANGELOG`/`SKILL`/
   `llms*`/exemplos coerentes com o implementado; derivados regenerados por comando.
5. Anexar decisões humanas: escopo de assurance, LGPD/base legal, KMS/HSM/key ring,
   certificado ICP-Brasil (lacunas e disponibilidade em
   [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md)),
   evidência manual browser/AT/dispositivos/provedores. Sem evidência,
   registrar `pending/manual` e limitar release.
6. Publicar somente na ordem `auth-auy` → adaptadores → fachada (se houver), com tag no commit
   publicado, `cargo publish --dry-run --locked` e release notes; rollback de release registrado.
7. Registrar estado final em `docs/design` e `CHANGELOG` (com data/versão reais); atualizar
   `docs/README`/links.

```bash
./tools/verify.sh --strict
./tools/verify.sh --strict
cargo run -p auy -- ctx module=auth --brief        # quando CLI existir; ≤ 12.288 bytes e < 1 s
cargo run -p auy -- verify module=auth --strict    # quando CLI existir
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
cargo package --workspace --list --locked
```

**DoD A9:** todos os critérios de aceite do [aceite](../ops/aceite-release-e-manual.md) verdes ou explicitamente `manual/pending` com
dono; `verify` 2×; pacote/dry-run/SemVer/Sonar verdes; remoção de todos os gates ativos
registrada; nenhuma afirmação além da evidência; tag/release só após o aceite; rollback de
release documentado.

## 14. Como registrar a evidência de cada fase

Para cada fase, anexar em `docs/design/` (ou no ADR/commit quando for evidência
pontual) um registro curto com:

- data, commit, toolchain/versões de ferramentas (`rustc`, `cargo`, `cargo-deny`, etc.);
- comando executado, saída/artefato e tempo quando houver orçamento;
- testes verdes/vermelhos, fixtures `ui`/`ui-pass`, golden, `not_run` com dono e `required_at`;
- resultado do teste de remoção (gate, mutação injetada, efeito observado);
- riscos residuais e link para ADR quando houver waiver/decisão humana.

Nunca registrar saída truncada como prova de sucesso; se a evidência for manual, usar
`manual`/`pending` com dispositivo/navegador/versão e quem executou. O próximo comando de
fechamento é sempre `./tools/verify.sh --strict` (2×) e, quando disponível,
`cargo run -p auy -- verify module=auth --strict` (2×).
