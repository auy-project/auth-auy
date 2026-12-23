# Aceite, empacotamento, publicação e evidência manual

> **Estado:** release `0.1.0` (primeira publicação, escopo biblioteca/laboratório conforme
> [`ADR-auth-029`](../adr/0029-publicacao-0.1.0-risco-residual.md)); evidência humana/externa
> continua `pending`/`not_run`. Critérios locais 1–11 e 13–14 (parte local) verdes; Norma:
> [`../../MODULE.md`](../../MODULE.md), [`../../../MAIA-manifest/manifesto/`](../../../MAIA-manifest/manifesto/) e
> `project-guidelines/docs/02-verificacao.md`, `03-testes.md`, `11-publicacao-semver.md`,
> `12-verificacao-formal-e-qualidade.md`. **Documentos operacionais:**
> [`19-sequencia-e-dod.md`](../design/19-sequencia-e-dod.md) e
> [`20-provas-adversariais-e-remocao.md`](../design/20-provas-adversariais-e-remocao.md).

## 1. Critérios de aceite final (A9)

Cada linha só é `pass` com evidência observada; `manual`/`pending` não viram `pass` por resumo.
`not_run` nunca é veredito de sucesso. Evidência local principal: `./tools/verify.sh --strict`
executado 2× sem editar entre as rodadas.

| # | Critério | Comando/evidência exigida | Estado hoje |
|---|---|---|---|
| 1 | A-1…A8 completos com gate local | `docs/design/`; `./tools/verify.sh --strict` 2× | `pass` local |
| 2 | Rigor Rust: fmt, clippy (all + no-default), testes (all + no-default), doc, links, typos, deny, machete, instrumentação, bench-compile, `--locked` | saída do gate local; MSRV `1.92` / toolchain `1.100.1`; `cargo audit`/`cargo hack` externos | `pass` local (verify); `cargo audit`/`hack`: `external_not_run` |
| 3 | Núcleo `no_std + alloc`, sem dependência proibida no default; `telemetry` é feature opt-in | `cargo tree -p auth-auy --no-default-features`; `tests/boundary_imports.rs`; `tests/core_contract.rs`; ADR-015/016/021; `check_instrumentation.py` | `pass` local |
| 4 | Contrato/opacidade: `tests/ui` + `tests/ui-pass` verdes | `cargo test -p auth-auy --test ui --locked`; `tests/core_contract.rs` | `pass` local |
| 5 | Provedores/login: Gmail não é provedor; single-use; e-mail verificado; subject pseudônimo | `login.test.rs`; `tests/providers.rs`/`providers_claims.rs`; `core_contract.rs` | `pass` local (harness de referência); provedores reais `pending` |
| 6 | MFA/assurance/step-up: frescor estrito, `auth_time` ausente nega, sem downgrade, recovery não step-up default, hardening/gate antes de KDF, KDF uniforme | `core_contract.rs`; `auth-auy-totp`/`auth-auy-webauthn`/`auth-auy-recovery` tests; `harness/auth-web/tests/{hardening,telemetry}.rs` | `pass` local |
| 7 | Risco/privacidade/autorização: risco só eleva; PII fora; `SessionView` sem `authorized`; `AuthzPolicy` default deny; `StepUp/Review/Confirm` não são `Permit` | `core_contract.rs`; `harness/auth-web/tests/integration.rs`; `web.rs` | `pass` local |
| 8 | Agente/mandate/confirmação: escopo sem wildcard/vazio, audiência/prazo/valor, revogação, agente não confirma a si mesmo, mesma política | `core_contract.rs`; `harness/auth-web/tests/integration.rs`/`web.rs` | `pass` local (ledger em memória); produção `pending` |
| 9 | Recibos A5–A6: core opaco/puro; CBOR canônico; SHA-256 default; BLAKE3 opt-in fail-closed; Ed25519; `ReceiptId` determinístico; key ring/rotação; sem PII | `cargo test -p auth-auy-receipts --all-features --locked`; `--no-default-features`; `harness/auth-web/tests/outbox.rs` | `pass` local |
| 10 | Adaptadores A7: TOTP/WebAuthn/recovery com replay/uso único/KDF/gate/redação; features/telemetria sem vazamento | testes por adaptador; `cargo test --workspace --all-features` + `--no-default-features`; `check_instrumentation.py`; `package-list` | `pass` local; dispositivo real `pending` |
| 11 | Integração web A8: `AuthBridge`/`BridgeLedger`/`Grant`; cookies/CSRF/Origin/headers/CSP/cache/CORS/returnTo; view tipada; OIDC/OAuth de referência; OTP único; outbox idempotente | `harness/auth-web` em `verify`; testes `integration`/`web`/`providers*`/`oauth_only`/`outbox` | `pass` local (referência); provedor real `pending` |
| 12 | Provas profundas: property ampla, fuzz decoder/callback, mutação, stress/crash-injection, benchmark e alocação | [`20`](../design/20-provas-adversariais-e-remocao.md) §4; [`../evidence/2026-12-22-perf.md`](../evidence/2026-12-22-perf.md); `tests/allocations.rs`; `cargo bench -p auth-auy-harness --all-features --bench auth` | benchmarks e alocação `pass` (host/árvore registrados); fuzz/mutação/stress amplo `not_run` |
| 13 | Documentação/derivados: README, MODULE, `auth.contract`, docs de `design`, `ops`, `usage` e `ref`, USAGE, CHANGELOG, SKILL, llms*, ADRs, links coerentes | `check_links`, `check_manifest`, `doc.build`, `cargo package --list`, revisão de diff | `pass` local (após este diff) |
| 14 | Empacotamento/SemVer/publicação: pacote limpo, `--dry-run --locked`, ordem folha→raiz, versão, tag, CI/Sonar | `cargo package --list`; `cargo publish --dry-run --locked`; `cargo semver-checks` (após baseline); CI/Sonar | package-list `pass`; dry-run/publicação/tag/Sonar/semver `external_not_run` |
| 15 | Qualidade contínua: SonarQube com quality gate bloqueante; Verus opcional só com ADR | CI Sonar + `sonar-project.properties`; ADR Verus se adotado | `not_run` |
| 16 | Evidência humana/externa (manual): navegadores/AT/dispositivos/provedores/LGPD/PQC/KMS/DDoS | dossiê manual com dispositivo/versão/data/executor | `pending` |

## 2. Matriz final de comandos de aceite

Executar com árvore limpa, commit fixado e `--locked`; repetir o gate estrito duas vezes sem
editar entre as rodadas:

```bash
cd auth-auy
./tools/verify.sh --strict
./tools/verify.sh --strict

cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
cargo bench --workspace --no-run --locked
cargo bench -p auth-auy-harness --all-features --bench auth
python3 tools/gen_llms.py --check
cargo deny check
cargo audit
cargo machete
cargo hack check --workspace --each-feature --no-dev-deps
cargo hack check --workspace --feature-powerset --no-dev-deps # quando a matriz justificar
cargo package --workspace --list --locked
cargo publish -p <crate> --dry-run --locked # cada crate publicável, em ordem, após aceite
cargo semver-checks                         # contra baseline publicado (após 0.1.0)
python3 tools/check_links.py
python3 tools/check_manifest.py
python3 tools/check_lints.py
python3 tools/check_instrumentation.py
typos
```

Os derivados de contexto para agentes são locais e verificáveis sem CLI externo:

```bash
cat llms-full.txt                              # contexto completo em inglês
python3 tools/gen_llms.py --check              # confere bytes de llms.txt/llms-full.txt
git status --porcelain                         # árvore limpa para a tag de release
```

Enquanto o CLI MAIA (`cargo run -p auy -- ...`) não existir no workspace consumidor, os comandos
do CLI continuam `not_run` e não substituem o `./tools/verify.sh --strict`.

Ferramenta obrigatória local ausente vira `not_run` com dono/`required_at` e `--strict` falha;
gates externos (cargo-hack, cargo-audit, fuzz, mutação, Sonar, semver) são impressos como
`external_not_run` com dono/`required_at` e bloqueiam publicação até evidência.

## 3. Checklist de empacotamento e publicação

- [x] `MODULE.md` válido (`id: auth`, `token: identity`, `owner: auy-auth`, `adoption: critical`,
      contratos/eventos/comandos/`read_first`/invariantes coerentes com o implementado).
- [x] `auth.contract`/`docs/README`/`USAGE`/`README`/`CHANGELOG`/`SKILL.md`/`llms.txt`/
      `llms-full.txt` refletem o que existe, sem caminho absoluto/PII/segredo.
- [ ] Golden/sidecar/índice gerados por comando (quando existirem); links internos verificados
      (`links: ok` no gate local).
- [x] `Cargo.toml` com `include`/`exclude` explícitos; `cargo package --list` sem `_ref/`,
      `docs/ref/`, `harness/`, `target/`, `mutants.out*`, arquivos pessoais.
- [x] `Cargo.lock` commitado; CI com `--locked`; dependências auditadas/licenças; sem token no
      repositório. Exceções de advisory do harness em `ADR-auth-017`, expirando 2027-06-30.
- [x] Ordem de publicação folha→raiz; `cargo publish --dry-run --locked` por crate; publicado o
      commit tagueado, nunca mover tag existente.
- [x] Versão `0.1.0` publicada; changelog com a data efetiva de publicação.
- [ ] `cargo semver-checks` contra o baseline `0.1.0` agora publicado (ferramenta ausente nesta
      sessão; executar no próximo ciclo).
- [x] Tag anotada `v0.1.0` e push após critérios locais verdes e ADR humana explícita de risco
      residual (`ADR-auth-029`); release notes apontam limitações e itens manuais pendentes.
- [ ] Assinatura GPG do commit/tag `v0.1.0` (pinentry indisponível na sessão; não mover a tag
      existente para corrigir).
- [ ] Rollback de release: reverter tag/artefato/yank conforme política do registro e registrar
      decisão; nunca editar/republicar versão existente.

### Registro de publicação `0.1.0` — 2026-12-23

- Tag anotada `v0.1.0` apontando para o commit
  `dd5b4aec56b83a223763601c68dd355937aea5de`; `main` e a tag enviados para `origin`
  (`github.com:auy-project/auth-auy.git`).
- Publicados no crates.io como `0.1.0`: `auth-auy`, `auth-auy-receipts`, `auth-auy-totp`,
  `auth-auy-webauthn`, `auth-auy-recovery`, `auth-auy-password`, `auth-auy-rbac`,
  `auth-auy-router` e `auth-auy-adapters`, confirmados pela API do registry.
- Quarentena de dependências: `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` foi usado
  explicitamente durante empacotamento/dry-run/publicação; `.cargo/config.toml` continua com
  `min-publish-age = "7 days"`.
- O rate limit de novos crates do crates.io exigiu esperar as janelas de liberação entre lotes;
  nenhuma versão ficou parcialmente publicada.
- `cargo semver-checks` pós-baseline e as evidências humanas/externas continuam `not_run`/`pending`.

## 4. Evidência manual e externa (obrigatória antes de declarar pronto)

Nenhum teste unitário, dublê ou E2E local substitui os itens abaixo. Cada item deve ter
protocolo, versão, dispositivo/ambiente, data, executor, artefato e resultado; enquanto não
executado, fica `pending`/`manual`, nunca `pass`.

| Área | Evidência mínima | Dono sugerido | Estado |
|---|---|---|---|
| Navegadores | login/callback/step-up/logout em Chrome, Firefox e Safari atuais; cookies `__Host-`/SameSite, ITP/third-party cookies bloqueados, `form_post`, histórico/Referer, cache/bFCache | auy-auth + produto | `pending` |
| Acessibilidade | teclado completo (Tab/Shift+Tab/Enter/Space/Escape/diálogo), foco visível/retorno, labels/erros, live region `status`, contraste ≥4.5/3:1, zoom/texto, reduced-motion/forced-colors; NVDA+Chrome, VoiceOver+Safari, TalkBack | especialista a11y/root | `pending` |
| Passkeys/WebAuthn | Conditional UI/fallback sem API, botão explícito, RP ID/origem, UV, discoverable/login, step-up com `allowCredentials` do usuário ativo, `userHandle`, backup/sincronização, AAGUID como sinal; dispositivos/hardware/plataformas homologados | segurança/root + dispositivos | `pending` |
| TOTP/recovery | app autenticador real, skew/relógio, replay/concorrência, limite/backpressure, calibração Argon2id, código 256 bits, consumo único e revogação de sessões | segurança/root | `pending` |
| Provedores OIDC/OAuth | fluxo real em sandbox/produção de Google (Gmail como configuração), Apple (relay/`form_post`/`client_secret` curto), GitHub OAuth-only e Discord; validação de `iss`/RFC 9207/`aud`/PKCE/redirect; nenhum `id_token` em API | root + conta de teste | `pending` |
| Cripto/chaves | revisão independente de Ed25519/CBOR/canonicalização/key ring/rotação/revogação; KMS/HSM em produção se emitir recibo; plano/ADR para PQC (ML-DSA/SLH-DSA/híbrido) e limites; BLAKE3 vs SHA-256 medido no caso real | cripto/segurança | `pending` |
| LGPD/privacidade | base legal/finalidade/retenção de sinais/`IdentityEvidence` e logs; validação de que CPF/PII não entram no contrato; revisão DPO quando aplicável | jurídico/DPO + produto | `pending` |
| Certificado digital | não integrado; só reabrir com consumidor real + ADR própria; lacunas, requisitos de certificado, revogação e disponibilidade em [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md); homologar A1/A3, browsers/OS/token, CRL/OCSP e runbook | produto/PKI | `deferred` |
| Desempenho/campo | baseline p75 mobile LCP ≤2,5 s / INP ≤200 ms / CLS ≤0,1 em página real de login/callback, sem terceiros bloqueando; Argon2id calibrado/CPU/memória/fila/backpressure; DDoS volumétrico na borda (Caddy/CDN) | performance/ops | `pending` |
| Disponibilidade/DDoS | revisão de admissão/rate-limit/backpressure no root/borda; DDoS volumétrico na borda; para certificado, CRL/OCSP, NTP, bundle, alertas e falha fechada conforme [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md); incidentes/limites registrados | ops/segurança | `pending` |

## 5. Decisão de release e limites

| Situação observada | Ação |
|---|---|
| Critérios 1–15 verdes, 16 com evidência humana completa para o escopo | Publicar `0.1.0` na ordem folha→raiz, tag no commit publicado; registrar limitações residuais honestas |
| Critérios locais verdes, itens manuais críticos (AT/navegador/provedor/LGPD/assurance/KMS) pendentes | **Não declarar pronto nem “production-ready”**; release só com ADR humana explícita de risco residual, dono, validade e escopo restrito (protótipo/laboratório); nunca publicar como `1.0`/conformidade |
| Gate ativo falha, waiver sem dono/validade, role crítica `not_run` ou `not_verified` não resolvido | Bloquear publicação; corrigir causa/base ou registrar ADR de exceção com prazo; `waived` continua no relatório e não conta como `pass` em `--strict` |
| Dúvida sobre correção criptográfica, canonicalização, assurance ou LGPD | Bloquear release de recibo/assurance/MFA afetado; revisar com especialista/DPO antes de publicar; não improvisar “fallback” |
| Publicação parcial/rollback | Publicar somente adapters cujo pacote/contrato estejam verdes e documentar; versão quebrada não é corrigida movendo tag; novo patch/minor com nota de migração |

**Estado desta árvore:** implementação e documentação da release `0.1.0` concluídas; gate
local `./tools/verify.sh --strict` verde 2×; decisão humana de publicação com risco residual em
[`ADR-auth-029`](../adr/0029-publicacao-0.1.0-risco-residual.md); itens humanos/externos e
`cargo semver-checks` pós-baseline continuam `pending`/`not_run`. A publicação segue a ordem
folha→raiz e a tag `v0.1.0` identifica o commit publicado; não reescreva versão ou tag existente.
