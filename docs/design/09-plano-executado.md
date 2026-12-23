# auth-auy — plano de implementação

> **Estado: plano executado no workspace candidato `0.1.0`.** As fases A-1…A8 e as melhorias A10
> (engine ergonômico/sessão) e A11 (QR TOTP opcional) foram implementadas; o gate local
> `./tools/verify.sh --strict` está verde e a documentação de uso/contrato foi alinhada. A
> release `0.1.0` segue [`ADR-auth-029`](../adr/0029-publicacao-0.1.0-risco-residual.md); as evidências
> humanas/externas e os itens de prova profunda/release de [`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md)
> seguem `pending`/`not_run`. A autoridade continua sendo [`../../MODULE.md`](../../MODULE.md) e,
> acima dele, `MAIA-manifest/manifesto/`; o desenho de origem está em [`../design/`](../design/).
> Em divergência, `MODULE.md`, rustdoc e testes verdes prevalecem sobre este plano.
>
> Este diretório preserva a **ordem de execução sequencial** que transformou o desenho em
> contrato, código, adaptadores, harness, testes e gate local. Ele não cria uma segunda
> especificação: mudanças futuras seguem o mesmo ciclo (`teste vermelho → edição mínima →
> teste do módulo → verify --strict 2× → ADR no diff quando aplicável`).

## 1. Regras de execução (válidas em toda fase)

1. **Uma fase por vez.** A fase N+1 só começa com a fase N verde **duas vezes seguidas** no
   `verify` local (`./tools/verify.sh --strict`) e, quando o CLI MAIA existir, em
   `cargo run -p auy -- verify module=auth --strict`.
2. **Base vermelha primeiro.** O teste nomeado ou fixture `tests/ui` existe, falha pelo motivo
   declarado e só então a implementação mínima é escrita. Teste verde fora do `verify` é
   informação, não pronto.
3. **Teste de compilação é contrato de primeira classe.** Toda omissão ou inferência perigosa
   precisa de um caso `tests/ui/<invariante>.rs` + `.stderr` revisado e de um par
   `tests/ui-pass/`; `From<String>`, `Default`, literal de campo público e construtor sem evidência
   não podem existir onde o desenho proíbe.
4. **Falha fechada por padrão.** Ausência de política, fator, escopo, store, chave, assinatura,
   `auth_time`, `iss`/`aud`/`nonce`, ou erro de adaptador nega/desafia/revisa; nunca concede,
   fallback silencioso ou troca de algoritmo.
5. **Sem PII e sem segredo em projeções.** `subject`, e-mail, CPF, token, código, cookie,
   `id_token`, payload, prompt e chave privada nunca entram em golden, `ctx`, log, erro, `hint`,
   `Debug` ou telemetria. `subject` é pseudônimo; CPF fica no adaptador/root.
6. **Determinismo por injeção.** Relógio, RNG, ids, challenge store, cofre e persistência entram
   por porta; o núcleo não chama `now`, `rand`, `env` ou `Instant`. Ordem de coleções é estável
   (`Vec`/ordem canônica; sem `HashMap`/`HashSet` na decisão).
7. **Núcleo puro.** O crate de contrato não depende de HTTP, framework, JWT/JWKS, criptografia,
   KDF, TOTP, WebAuthn, X.509, cookies ou banco. Isso fica em crates/adaptadores opcionais e no
   composition root.
8. **ADR no mesmo diff.** Mudança de contrato público, porta, costura, feature, schema,
   canonicalização, suíte de assinatura, default de segurança, gate ou artefato derivado exige ADR
   na série `auth` anexada ao mesmo diff. Ids já referenciados pelo desenho: `ADR-auth-002`
   (subject pseudônimo), `003` (CPF fora do contrato), `004` (`TokenVault`/chave no root), `006`
   (`state`/`nonce`/PKCE), `012` (certificado nativo adiado), `014` (integração web no root),
   `015` (`no_std`/futures boxed/MSRV/toolchain) e `016` (workspace, crates e features). Schema,
   canonicalização e suíte de recibo têm ADR própria **antes** de qualquer adaptador de recibo.
9. **Gate novo só com medição e remoção.** Gate candidato entra apenas com sinal observável, linha
   de base, erro acionável, população, ADR e teste de remoção. Se desligá-lo não muda diff, erro ou
   custo, ele sai; nenhum gate é mantido por cerimônia.
10. **Rollback explícito.** Toda fase registra como reverter o diff sem perder a fase anterior e
    prova que a reversão deixa o `verify` da fase anterior verde.
11. **Sem publicação antes do aceite.** Tag/publicação só depois do critério de
    [`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md); `not_run`, `not_verified` e
    `waived` são relatados como tais, nunca promovidos a verde por texto.
12. **Derivados nunca são editados à mão.** Golden, sidecar, índice e superfície são regenerados
    por comando e revisados em diff; `_ref/`, `docs/ref/` e harness não entram no `.crate`.

## 2. Mapa dos documentos

| Ordem | Documento | O que fixa |
|---|---|---|
| 0 | Este `README.md` | regras, fases, DoD global, status e limites |
| 1 | [`10-rigor-e-gates.md`](10-rigor-e-gates.md) | fase A-1: workspace/crate vazio, lints, MSRV, CI, supply chain, `tools/verify.sh`, ligação e gates |
| 2 | [`11-contrato-e-tipos.md`](11-contrato-e-tipos.md) | fase A0: contrato puro, tipos opacos, erros, `SemanticNode`, fronteira e fixtures de compilação |
| 3 | [`12-provedores-e-login.md`](12-provedores-e-login.md) | fase A1: provedores como política, login OIDC/OAuth-only, identidade verificada e pseudônimo |
| 4 | [`13-mfa-assurance-hardening.md`](13-mfa-assurance-hardening.md) | fase A2: assurance, `AmrLedger`, step-up por frescor, 2FA, recovery e hardening no núcleo |
| 5 | [`14-risco-e-autorizacao.md`](14-risco-e-autorizacao.md) | fase A3: risco que só eleva, consistência, `AccessContext`/`AccessRequest`, `AuthzPolicy`/`Decision` |
| 6 | [`15-agente-mandato-e-confirmacao.md`](15-agente-mandato-e-confirmacao.md) | fase A4: autoridade de agente, delegação, mandate e confirmação humana |
| 7 | [`16-recibos-de-acao.md`](16-recibos-de-acao.md) | fases A5–A6: recibo de ação no núcleo e adaptador de canonicalização/hash/assinatura |
| 8 | [`17-adaptadores-e-features.md`](17-adaptadores-e-features.md) | fase A7: TOTP, WebAuthn, recovery, receitas, features, crates opcionais e empacotamento |
| 9 | [`18-integracao-web-router-e-template.md`](18-integracao-web-router-e-template.md) | fase A8: root/adaptador, `router-auy 0.5.0`, `template-auy 0.5.0`, `html-auy 0.4.0` e provedores |
| 10 | [`19-sequencia-e-dod.md`](19-sequencia-e-dod.md) | sequência operacional completa, passo a passo, comando e DoD por fase |
| 11 | [`20-provas-adversariais-e-remocao.md`](20-provas-adversariais-e-remocao.md) | matriz de ameaças, provas negativas, propriedade, fuzz, mutação, stress, desempenho e remoção de gate |
| 12 | [`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md) | fase A9: critérios de aceite, empacotamento, SemVer, publicação, evidência manual e limites |
| 13 | [`21-camada-ergonomica-engine.md`](21-camada-ergonomica-engine.md) | melhoria A10: `AuthEngine`/`SessionStore`, `std` em memória, builder com política obrigatória, atalhos de login/recibo e fachada |
| 14 | [`22-qr-totp-estilizado.md`](22-qr-totp-estilizado.md) | melhoria A11: feature `qr` no `auth-auy-totp` (SVG estilizado, logo/borda/padding) e `mfa-totp-qr` na fachada |
| 15 | [`23-rbac-e-adaptador-router.md`](23-rbac-e-adaptador-router.md) | lote 1: `auth-auy-rbac` e `auth-auy-router` sobre `router-auy 0.5.0` ([ADR-028](../adr/0028-rbac-e-adaptador-router.md)) |

## 3. Sequência resumida

| Fase | Entrada | Produto | Gate de saída | Especificação detalhada |
|---|---|---|---|---|
| A-1 | desenho revisado | workspace e crate vazio com rigor, CI e script de verificação | `fmt`/`clippy`/`test`/`doc`/`deny`/`package` 2×; `verify.sh` existe e reporta `not_run` com dono | [`10`](10-rigor-e-gates.md) |
| A0 | A-1 verde | contrato puro, tipos opacos, erros, estados semânticos e fronteira | `tests/ui`/`ui-pass` verdes; `boundary.imports`; `semantic.auth_states_exhaustive` | [`11`](11-contrato-e-tipos.md) |
| A1 | A0 verde | provedores como política, login single-use e `VerifiedIdentity` | `login.replay_is_rejected`/saída de fluxo concluído no núcleo; `provider.config_only`, `golden.no_raw_subject`, `auth.email.verified`; validação de protocolo `login.*` (incluindo `login.verified_identity_requires_valid_token`) em A8 | [`12`](12-provedores-e-login.md) |
| A2 | A1 verde | assurance, `AmrLedger`, `StepUpPolicy`, `SecondFactor`/`HardeningPolicy` e fixtures | `step_up.*`, `recovery.*` núcleo, `assurance.*`, `hardening.*` de política | [`13`](13-mfa-assurance-hardening.md) |
| A3 | A2 verde | risco, consistência, autorização por requisição e `Decision` fechada | `risk.only_raises_requirement`, `authz.deny_by_default`, `authz.step_up_not_permit` | [`14`](14-risco-e-autorizacao.md) |
| A4 | A3 verde | autoridade de agente, delegação, mandate e confirmação humana | `auth.agent.delegated`, `auth.mandate.verified`, `auth.confirm.human`, `ui.*agent*` | [`15`](15-agente-mandato-e-confirmacao.md) |
| A5 | A4 verde | recibo de ação no núcleo e portas `ReceiptIssuer`/`ReceiptVerifier` | `receipt.deterministic_id`, `receipt.no_raw_payload`, fixtures de opacidade | [`16`](16-recibos-de-acao.md) |
| A6 | A5 verde | adaptador de recibos: CBOR canônico, SHA-256, BLAKE3 opcional, Ed25519 e key ring | vetores conhecidos, adulteração, allowlist, key rotation, decoder hostil; BLAKE3 só com feature | [`16`](16-recibos-de-acao.md) |
| A7 | A6 verde | adaptadores TOTP/WebAuthn/recovery, features e pacotes | `totp.replay_rejected`, `webauthn.*`, `recovery.*`, matriz de features e `package` limpo | [`17`](17-adaptadores-e-features.md) |
| A8 | A7 verde | bridge/root de referência para router/template/html e provedores OIDC/OAuth | `web.*`, `ui.*`, `login.*` de borda, `webauthn.signal_only_explicit_404`, headers/cookies/CSRF | [`18`](18-integracao-web-router-e-template.md) |
| A9 | A8 verde | provas profundas finais, docs, aceite, empacotamento e release | `verify --strict` 2×, `cargo package`/`dry-run`, Sonar, semver, remoção de gates; manual separado | [`19`](19-sequencia-e-dod.md), [`20`](20-provas-adversariais-e-remocao.md), [`aceite`](../ops/aceite-release-e-manual.md) |

## 4. Definição de pronto global (formato de toda fase)

Uma fase só está pronta quando **todos** os itens abaixo são verdadeiros e observáveis:

- [ ] A fase anterior está verde 2× seguidas; nenhuma regressão em testes, golden ou gate.
- [ ] O desenho da fase foi lido e cada tipo/porta/erro tem nome, dono e prova; nomes e caminhos
      de `read_first` resolvem para arquivos reais.
- [ ] Os testes de sucesso e de falha existem antes da implementação; toda garantia de compilação
      tem fixture `tests/ui` e par `tests/ui-pass`, com falha pelo motivo declarado.
- [ ] O código mínimo da fase está no papel declarado (contrato puro, caso de uso puro ou
      adaptador); nenhuma regra duplicada entre camadas; loot de lint `#[allow]` ausente (exceção
      `#[expect(..., reason = "...")]` local e justificada).
- [ ] O núcleo compila em `no_std + alloc` com `--no-default-features` e `--all-features`; a
      fronteira `boundary.imports`/`cargo tree` não mostra dependência proibida.
- [ ] Todos os invariantes da fase em `MODULE.md` ou nas tabelas do desenho têm teste/prova
      nomeada e um caso negativo ou contraexemplo executável.
- [ ] Nenhum golden, `ctx`, erro, `Debug`, log ou dica contém PII, segredo, caminho absoluto,
      timestamp gerado ou id aleatório; redação foi verificada por teste/inspeção.
- [ ] ADR(s) exigida(s) pelo diff estão anexadas; o diff não afrouxa default sem decisão explícita.
- [ ] `./tools/verify.sh --strict` verde 2×; quando disponível,
      `cargo run -p auy -- verify module=auth --strict` verde 2×; sem flake, sem waiver não
      aprovado e sem `not_run` escondido.
- [ ] Gate novo passou pelo teste de remoção (injetar falha e desligar/alterar gate muda diff,
      erro ou custo); se não mudou, o gate foi removido e a remoção registrada.
- [ ] Documentação da fase (`MODULE.md` quando contrato muda, ADR, `docs/design`, este
      `docs/design`, `USAGE` quando houver API de uso) está alinhada ao estado observado.
- [ ] Rollback foi descrito e executado em branch descartável (ou prova equivalente) sem quebrar
      a fase anterior.
- [ ] Nenhuma alegação de segurança, conformidade, acessibilidade ou desempenho excede a evidência
      executada; evidência manual fica marcada como `manual`/`pending`.

## 5. Comandos de referência e estado atual

O crate existe no workspace e o gate local é executável:

```bash
cd auth-auy
./tools/verify.sh --strict
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo deny check
cargo machete
cargo run -p auy -- ctx module=auth --brief   # CLI MAIA, quando disponível
cargo run -p auy -- verify module=auth --strict  # CLI MAIA, quando disponível
```

`cargo run -p auy -- ...` continua `not_run` enquanto o CLI MAIA não existir no workspace
consumidor; `./tools/verify.sh --strict` é o gate local obrigatório e reporta `not_run` com dono
quando uma ferramenta obrigatória ausente. O critério de aceite final exige os dois quando o CLI
existir. Evidência local: `./tools/verify.sh --strict` verde 2× após o último diff; matriz
detalhada em [`aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

Orçamentos que o plano respeita sem exceção:

- `ctx --brief` ≤ 12.288 bytes e `ctx` < 1 s;
- `verify --strict` < 60 s (a execução de benchmarks/fuzz/mutação fica fora desse orçamento e é
  registrada com instrumento próprio; `bench-compile` permanece no gate);
- `read_first` ≤ 5 arquivos;
- documentos de design ≤ 500 linhas cada;
- duas execuções seguidas idênticas, sem flake.

## 6. Estado observado e limites

- Workspace criado com `crates/auth-auy`, `auth-auy-receipts`, `auth-auy-totp`,
  `auth-auy-webauthn`, `auth-auy-recovery`, `auth-auy-adapters` e o harness não publicado
  `harness/auth-web`; `MODULE.md`, `auth.contract`, ADRs, USAGE/CHANGELOG/SKILL/llms e `tools/`
  estão presentes.
- Testes de contrato, UI compile-fail/pass, adaptadores, protocolo OIDC/OAuth de referência,
  integração web/bridge/outbox e semântica existem e passam no gate local; `proptest`/`trybuild`
  são usados onde declarados. Benchmarks Criterion e teste de alocação foram executados com
  evidência em [`../evidence/`](../evidence/); fuzz/mutação/carga de
  [`20`](20-provas-adversariais-e-remocao.md) seguem `not_run`.
- O harness usa `openidconnect`/`oauth2` e tem duas exceções de advisory documentadas em
  [`../adr/0017-excecoes-advisories-no-harness.md`](../adr/0017-excecoes-advisories-no-harness.md)
  (expiração 2027-06-30); os crates publicados não dependem desses crates.
- Nenhum número de segurança, desempenho ou conformidade externa foi medido; equivalência de
  assurance com selos declarados/NIST/eIDAS, base legal LGPD, certificado ICP-Brasil, KMS/HSM,
  navegadores, dispositivos WebAuthn/passkeys e provedores reais dependem de validação
  humana/externa (`pending`).
- Certificado digital nativo permanece **adiado** até o gatilho de
  [`../design/03-provedores-e-meios.md`](../design/03-provedores-e-meios.md) §4; nenhum tipo
  X.509/CMS/mTLS existe neste plano.
- `_ref/`, `docs/ref/` e harness de integração são material de estudo/prova, não entram no pacote
  publicado nem em `read_first`.
- Nada foi publicado/tagueado; `cargo publish --dry-run`, Sonar/CI remoto, `cargo audit`/`cargo
  hack` quando ausentes e a revisão manual final seguem `not_run`/`pending`.
