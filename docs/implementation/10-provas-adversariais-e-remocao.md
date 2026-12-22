# 10 — Matriz de provas adversariais, profundas e remoção de gates

> **Estado:** matriz de referência; os testes unitários/de contrato/UI/adaptação do workspace
> e os benchmarks Criterion do harness foram implementados; alocação é medida com `dhat` e os
> resultados ficam em [`../evidence/`](../evidence/). Fuzz, mutação e stress/propriedade ampla
> seguem `not_run` até execução com instrumento próprio. Este documento
> evita que segurança, privacidade, determinismo e desempenho fiquem como afirmação: cada risco
> tem prova nomeada, negativo executável, fase dona e critério de remoção. **Norma:** [`../../MODULE.md`](../../MODULE.md),
> [`../design/01-defesa-e-desempenho.md`](../design/01-defesa-e-desempenho.md) e
> `project-guidelines/docs/03-testes.md`.

## 1. Princípios de prova

1. **Todo invariante tem par positivo/negativo.** Sucesso sem caso de falha é meia prova;
   `tests/ui` sem `tests/ui-pass` também.
2. **Teste de compilação é o primeiro nível.** Opacidade, ausência de `Default`, enums fechados,
   escopo obrigatório, ausência de `AgentAuthzPolicy` e feature ausente são provados em
   `trybuild` e revisados em `.stderr`.
3. **Determinismo total.** Sem `SystemTime::now`, `Instant::now`, `sleep`, `env`, rede externa,
   ordem de execução ou estado global; clock/RNG/ID/store são injetados; seeds de proptest são
   commitadas; fixtures não têm PII/caminho absoluto/timestamps gerados.
4. **Prova certa no dono.** Regra pura no núcleo (`auth-auy`); protocolo/cripto/KDF/HTTP no
   adaptador/harness; nada de teste de adaptador fingindo ser prova de contrato puro ou vice-versa.
5. **Evidência não vira selo.** Fuzz/benchmark/mutação/AT/manual têm cobertura e limites
   declarados; verde local não substitui homologação nem teste de campo.
6. **Teste de remoção é obrigatório para cada gate.** Injetar o erro que o gate promete pegar,
   desligar o gate isoladamente e comparar diff/erro/custo. Sem efeito observável, o gate sai.

## 2. Catálogo de `tests/ui` (compile-fail) + `tests/ui-pass`

Cada fixture falha pelo motivo declarado no seu `.stderr`, sem cascata; o nome descreve o
invariante e o par positivo vive em `tests/ui-pass/` ou na prova de contrato indicada. O `.stderr`
é golden revisado em diff, toolchain pinada; nunca `TRYBUILD=overwrite` sem revisão.

**Estado implementado (15 fixtures negativas + 4 positivas):** o catálogo abaixo é o que existe
hoje em `crates/auth-auy/tests/ui` e `tests/ui-pass`; nomes de fixtures citados apenas em
rascunhos/planos (ou na matriz da §3 sem linha aqui) não são prova executada e não devem ser
usados como evidência. A tabela anterior de 30 itens era aspiracional do plano A0.

| Fixture negativa (`tests/ui/`) | O que falha | Cobertura positiva / observação |
|---|---|---|
| `ui.assurance_source_required.rs` | `Assurance` sem fonte explícita/literal | `ui-pass/contract_construct.rs` (construtor com `AssuranceSource`) · A0 |
| `ui.deny_all_policy_required.rs` | `DenyAllPolicy` sem construção explícita | `ui-pass/engine_builder.rs` · A0/A3 |
| `ui.digest_length_required.rs` | `Digest` construído sem tamanho/algoritmo válidos | `tests/core_contract.rs` (digest) · A0/A6 |
| `ui.engine_policy_required.rs` | `AuthEngineBuilder::build` sem `.policy(...)` | `ui-pass/engine_builder.rs` · A10 |
| `ui.factor_proof_redacted.rs` | `FactorProof` não pode ser montado como `Vec` público | `tests/core_contract.rs` / `amr_hardening.rs` (prova via tipo opaco) · A2 |
| `ui.hardening_policy_required.rs` | `HardeningPolicy::default()` inexistente | `ui-pass/hardening_policy_required.rs` · A7 |
| `ui.provider_config_only.rs` | provedor inexistente (`Gmail` não é `ProviderKind`) | `tests/core_contract.rs` (provedores fechados) · A1 |
| `ui.receipt_body_no_payload.rs` | `ReceiptBody` sem payload cru/`from_payload` | `tests/core_contract.rs` (corpo canônico) · A5 |
| `ui.recovery_default_not_stepup.rs` | perfil default de recovery elegível a step-up | `tests/core_contract.rs` (default não elegível) · A2 |
| `ui.session_no_authorized_bool.rs` | `SessionView::authorized()`/flag booleana | `ui-pass/engine_builder.rs` + `usage/01` · A3 |
| `ui.stepup_policy_fields_private.rs` | campos públicos em `StepUpPolicy` | `tests/core_contract.rs` (construtor explícito) · A2 |
| `ui.token_vault_secret_private.rs` | `SecretBytes` construído por tupla pública | `tests/core_contract.rs` (vault/segredo via porta) · A0/A6 |
| `ui.verified_email_private_tuple.rs` | `VerifiedEmail` construído por tupla pública | `ui-pass/trusted_constructors.rs` · A1 |
| `ui.verified_identity_private_fields.rs` | `VerifiedIdentity` construído por literal público | `ui-pass/trusted_constructors.rs` · A1 |
| `ui.verified_receipt_no_default.rs` | `VerifiedReceipt::default()` inexistente | `tests/core_contract.rs` (verificação pelo verifier) · A5 |

Os nomes históricos `ui.identity_not_forgeable.rs`, `ui.verified_identity_unforgeable.rs`,
`ui.verified_receipt_not_forgeable.rs` e `ui.verified_email_unforgeable.rs` foram substituídos
pelos nomes precisos acima; o quarto `ui-pass/trusted_constructors.rs` cobre a construção
confiável de e-mail/identidade e `ChallengePresentation`. Fixtures futuras de
feature/adapter (`action-receipts`, `mfa-*`) rodam com e sem a feature correspondente quando a
superfície depender de `cfg`; se uma fixture passar a compilar, o gate falha e volta o snapshot
revisado ou ADR de mudança de API.

## 3. Matriz ameaça → prova → fase

| Ameaça/risco | Prova nomeada | Tipo/fase |
|---|---|---|
| Forja de `VerifiedIdentity`/assurance | `ui.verified_identity_private_fields`, `ui.assurance_source_required`, `assurance.explicit_per_provider`, `assurance.never_inferred_from_session` | UI/unit · A0/A1/A2 |
| Token/claim inválido ou mix-up | `login.verified_identity_requires_valid_token`, `login.issue_validation`, `login.alg_allowlist`, `login.response_iss_bound`, `login.discovery_pinned`, `login.ssrf_rejected` | harness · A8 |
| Replay de fluxo/código/state/nonce/PKCE | `login.replay_is_rejected`, `login.state_binding`, `login.pkce_required`, `login.form_post_state_binding` | unit + harness · A1/A8 |
| Redirect/returnTo aberto | `login.redirect_uri_exact`, `login.return_to_allowlist`, `web.redirect_return_to_allowlist` | harness/root · A8 |
| Vazamento de código/token/PII | `login.no_code_in_log_or_referrer`, `golden.no_raw_subject`, `api.id_token_never_forwarded`, `risk.no_pii_in_projection`, `errors.no_secret_in_hint`, `receipt.no_pii`, `secrets.absent` | testes/golden · A1/A3/A6/A8 |
| Assurance/step-up permissivo | `step_up.freshness_inclusive`, `step_up.auth_time_missing_fails_closed`, `step_up.no_downgrade_after_factor_added`, `auth.assurance.declared` | unit/UI · A2 |
| Recovery/replay/TOTP | `step_up.recovery_code_not_accepted_by_default`, `recovery.single_use_atomic`, `recovery.code_256_bits`, `recovery.verifier_uses_argon2id`, `totp.replay_rejected` | adaptador(A7)+unit(A2) |
| WebAuthn RP/origem/UV/allowCredentials | `webauthn.rp_id_server_fixed`, `webauthn.uv_server_persisted`, `webauthn.ceremony_single_use`, `webauthn.challenge_binding`, `webauthn.step_up_allowlist_active_user`, `webauthn.discoverable_login_policy`, `webauthn.user_handle_matches_subject`, `webauthn.aaguid_not_security`, `webauthn.signal_only_explicit_404` | adaptador(A7)+harness(A8) |
| Enumeração de conta/DoS/KDF | `hardening.unknown_subject_uniform_failure`, `hardening.same_kdf_call_count`, `hardening.rejects_before_kdf`, `hardening.global_budget`, `perf.argon2_backpressure`, `perf.no_kdf_on_session_validation` | adaptador A7/harness A8; `tests/hardening.rs` e benchmark `kdf/*` executados |
| PII em golden/`ctx`/log | `golden.no_raw_subject`, `risk.no_pii_in_projection`, `consistency.no_raw_pii`, `receipt.no_pii`, `secrets.absent` | A1/A3/A6/A8 |
| Autorização implícita/middleware | `authz.deny_by_default`, `authz.step_up_not_permit`, `auth.context.single_policy`, `ui.session_no_authorized_bool`, `ui.stepup_policy_fields_private` | A3/A4/A8 |
| Agente/Mandate/confirmação | `auth.agent.delegated`, `auth.mandate.verified`, `auth.effect.step_up`, `auth.token.audience`, `auth.confirm.human`, `auth.consent.revocable`, `auth.trace.references`, `ui.agent_confirm_not_agent` | A4/A8 |
| Recibo adulterado/chave errada/canonical | `receipt.deterministic_id`, `receipt.tamper_detected`, `receipt.unknown_algorithm_rejected`, `receipt.hash_mismatch_rejected`, `receipt.schema_unknown_rejected`, `receipt.canonical_decoder_limits`, `receipt.key_rotation`, `receipt.sha256_vectors`, `receipt.blake3_vectors`, `receipt.parent_chain` | A6 |
| Outbox/recibo não atômico | `receipt.outbox_idempotent`, `receipt.confirm_human` + crash-injection | harness A8 |
| Cookies/CSRF/headers/cache | `web.cookie_attributes_and_prefix`, `web.oauth_state_cookie_lax`, `web.session_rotation`, `web.logout_clear_site_data`, `web.csrf_fetch_metadata`, `web.headers_baseline`, `web.auth_no_store_cache`, `web.cors_exact_origin` | harness A8 |
| UI/acessibilidade inconsistente | `ui.login_accessibility`, `ui.autocomplete_tokens`, `ui.live_region_status`, `ui.dialog_focus`, `ui.passkey_conditional_mediation`, `ui.otp_single_input`, `ui.assistive_tech_spot_check`, `auth.usable_credentials` | automático A8; AT/credenciais manual/política A8/A9 |
| OTP sem origem/um input | `otp.single_input_and_origin_bound_sms` | harness A8 |
| Feature/portabilidade do núcleo | `rust.opaque_types`, `rust.no_std_feature_matrix`, `rust.async_port_object_safety`, `cargo.feature_powerset`, `cargo.package_clean`, `cargo.ci_locked`, `boundary.imports` | A0–A9 |
| Forja de recibo/identidade por API | catálogo `ui.*` da §2 | A0–A6 |

Onde a linha reúne fases, o teste só fecha quando a fase dona real estiver verde; uma prova
marcada A7/A8 não pode ser antecipada por dublê de fase anterior.

## 4. Propriedades, fuzz, mutação, stress e crash-injection

### 4.1 Propriedade (`proptest`, dev-dependency; fora do runtime)

- **`AmrLedger`/step-up:** frescor monotônico em relação ao tempo; prova expirada nunca vira
  fresca; `auth_time` ausente/futuro nunca é `Satisfied`; `max_level` não baixa; dedup de `amr`
  preserva ordem; recovery não elegível por default.
- **Risco/authz:** `RiskPolicy` nunca reduz exigência; `Decision` fechada e motivo obrigatório;
  `AccessRequest` sem escopo nunca `Permit`; política default nega.
- **Delegação/mandato:** escopo fora do grant/valor/moeda/audiência/prazos negam; `Money`
  inteiro preserva valor; prompt/texto hostil não altera scope; confirmar como agente sempre nega.
- **Recibo:** mesmo corpo/entradas ⇒ mesmos bytes e `ReceiptId`; alterar qualquer campo coberto
  falha verificação; `parent` misto verifica pelo algoritmo do id; decoder canônico aceita
  round-trip válido e rejeita encodings não canônicos; `IdempotencyKey` repetida não duplica
  recibo no harness.
- **Erros/semântica:** `Debug`/`Display` nunca contêm sentinela de segredo/PII; estados
  semânticos exaustivos preservam `lang`.

Cada regressão encontrada vira seed commitada + teste determinístico mínimo; `PROPTEST_CASES`
pequeno por padrão e registrado se mudar o orçamento.

### 4.2 Fuzz (workspace excluído, nightly, fora do `verify`)

- Decoder CBOR/recibo (`auth-auy-receipts`) e parsers de callback/allowlist/URL do harness;
  smoke 30 s no CI contínuo, corpus semente pequeno; crash vira fixture determinística no teste
  normal antes de fechar o achado. Fuzz não prova ausência de bug; cobre o alvo e o tempo
  executados.
- Fixture/fuzz não acessa rede/provedor real; entradas hostis limitadas e sem pânico/abort.

### 4.3 Mutação, miri, stress e crash-injection

- `cargo mutants` (fora do `verify`; condicional a arquivos de política/recibo) em
  `step_up.rs`, `amr.rs`, `authz.rs`, `risk.rs`, `delegation.rs`, `receipt_id/canonicalização`;
  mutante sobrevivente é achado de teste, não exceção silenciosa; exceção vai para ADR/relatório.
- `miri` só é obrigatório em crate com `unsafe`; `auth-auy` proíbe `unsafe`. Se um adaptador/FFI
  futuro adotar `unsafe`/HSM, exige ADR + `// SAFETY:` + miri smoke; nunca no núcleo.
- Stress determinístico de stores: N escritores × M operações em challenge/TOTP/recovery/
  outbox com sincronização injetada; sem lost update, duplo consumo ou deadlock; sem `sleep` para
  sincronizar (use barreira/sinal).
- Crash-injection no root/harness: falha de escrita/rename/commit de recibo/outbox entre ação e
  resposta deve deixar estado antigo ou novo consistente, resposta fechada e retry
  idempotente; nunca ação “concluída” com recibo pendente apresentado como sucesso.
- KDF/admissão: contagem de chamadas/ordem em dublê determina que limite/rate-limit/backpressure
  acontecem antes do KDF; não comparar tempo de parede.

## 5. Teste de remoção de gates (obrigatório por fase)

Para cada gate ativo/candidato, em branch descartável:

1. Desligar/neutralizar o gate isoladamente (sem alterar o código do domínio).
2. Injetar o defeito que ele deveria pegar.
3. Executar o comando do gate e registrar diff/erro/custo observável.
4. Se nada mudar, remover o gate da matriz e registrar a remoção no ADR/commit.
5. Restaurar o gate (ou manter removido) e repetir `verify --strict` 2×.

| Grupo/gate | Defeito injetado para provar que o gate vive |
|---|---|
| `fmt`/`lint`/`file_length` | introduzir formatação fora do estilo, `unwrap!`, `unsafe`, arquivo >500 linhas |
| `msrv`/`toolchain` | usar API acima da MSRV/alterar pin sem atualizar gate |
| `doc`/`links`/`manifest`/`typos` | link morto, doc sem item, `MODULE.md` inválido, typo |
| `deny`/`machete`/`lock`/`package` | criar dep/licença/wildcard/arquivo `_ref/` dentro do tarball |
| `boundary.imports`/`features` | adicionar protocolo/crypto/HTTP/framework ou feature que puxa dependência para núcleo |
| `ui`/`ui-pass` | tornar campo público/`Default`/`From<String>`, ou compilar fixture que deveria falhar |
| `AmrLedger`/`StepUpPolicy`/`HardeningPolicy` | trocar `>=` por `>`, permitir ausência de `auth_time`, recovery como step-up, remover `HardeningPolicy` |
| `RiskPolicy`/`AuthzPolicy`/`Decision` | reduzir exigência por sinal, default `Permit`, permitir `StepUp` como `Permit`, retirar escopo/tenant |
| `Delegation`/`Mandate`/`Confirm` | wildcard/vazio, expiração ignorada, audiência errada, agente confirma |
| `Receipt`/decoder/assinatura | aceitar payload/`Value`, assinatura inválida, `none`/suíte desconhecida, chave revogada, encoding não canônico, BLAKE3 cair para SHA-256 |
| `TOTP`/`WebAuthn`/recovery/hardening | aceitar replay/cerimônia expirada, RP/origem errados, `uv=false`, `userHandle`/credencial de outro sujeito, entropia baixa, KDF sem admissão |
| `web.*`/`ui.*`/protocolo | desligar CSRF/Origin/returnTo allowlist, abrir redirect URI, sem `no-store`/CSP/nosniff, GET mutável, token/ código em log, Signal API fora de 404, foco/live region ausentes |
| `tests/testes de propriedade/fuzz` | deixar invariante falhar ou remover semente; mutante sobrevive sem justificativa |

O resultado de cada linha (observado, artefato, data, commit) fica no registro de fase; gate sem
efeito é removido sem cerimônia.

## 6. Revisão de segurança, privacidade e desempenho (checklist antes de A6/A8/A9)

- **Segredos/PII:** grep/fixture sentinela em `Debug`/`Display`/golden/`ctx`/erro/log; nenhum
  token/cookie/CPF/e-mail/IP/prompt/payload em artefato; `secrets.absent` com CLI/golden; chave
  privada nunca no crate; redação antes da primeira projeção.
- **Superfície:** sem `unwrap/expect/panic`/índice/cast/`unsafe` em biblioteca; `#[allow]` sem
  `reason` falha; dependências pinadas/`deny`/audit/machete; sem `eval`/`new Function`/
  `innerHTML` em JS de UI; CSP/Trusted Types/headers/CSRF/Origin/redirect revisados.
- **Determinismo:** nenhuma coleção não ordenada, relógio/RNG/env/`HashMap` em decisão; clock e
  id injetados; golden/sidecar determinísticos; testes isolados sem rede/sleep/estado global.
- **Desempenho:** medir baseline/commit/runner/população antes de afirmar ganho; Argon2id
  calibrado com orçamento CPU/memória/fila/backpressure e dummy no mesmo orçamento; KDF nunca em
  validação de sessão; BLAKE3 só com medição no caso real (custo dominante costuma ser KMS/ledger,
  não hash); login/callback sem terceiros bloqueando e com cadeia de redirect mínima; p75 mobile
  LCP/INP/CLS são metas de produto do consumidor, não promessa do crate.
- **Limites honestos:** DDoS volumétrico na borda; tempo constante no servidor não mede rede/
  canal lateral físico; WebAuthn/TOTP/passkey dependem de dispositivos/navegadores homologados;
  PQC é seam/ADR futura; certificado digital nativo adiado; recibo do serviço não é assinatura
  qualificada do usuário; LGPD/assurance/gov.br exigem validação humana/jurídica.

## 7. Estado atual

A implementação existe; testes de contrato/UI/adaptadores e integração rodam no gate local
(`./tools/verify.sh --strict`), os benchmarks Criterion rodam no harness e as evidências ficam em
[`../evidence/`](../evidence/). Permanecem `not_run` com dono `auy-auth`: fuzz, mutação, stress
amplo e carga; `manual pending`: dispositivos/navegadores/provedores reais/LGPD/KMS. Nenhum gate
`not_run` é promovido a `pass` por documentação.
