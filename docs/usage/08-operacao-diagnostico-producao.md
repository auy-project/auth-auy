[← Anterior: Integração web](07-integracao-web-router-template.md) · [Índice](README.md)

# 08 — Operação, diagnóstico e produção

**Status: operacional local; produção `manual pendente`.** O workspace candidato `0.1.0` tem gate
local verde e ainda **não foi publicado**; itens humanos/externos estão em
[`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).
Este guia não autoriza release nem declara “pronto para produção”.

## Checklist de produção

- [ ] `SessionStore` durável, atômico e com TTL/limpeza; nenhum uso de `MemorySessionStore` em
      tráfego real.
- [ ] Um `AuthzPolicy` por requisição; `DenyAllPolicy` só como default inicial; mapa confiável de
      `OperationId` → `AccessRequest` (ação/recurso/tenant/audiência/propósito/efeito).
- [ ] `AuthFlow` com estado transitório de uso único (cookie/store), expiração curta e CSPRNG para
      `state`/`nonce`/PKCE; OIDC usa `start` + nonce e OAuth-only usa `start_oauth_only` sem
      nonce; endpoints/JWKS/redirect fixados; provedores homologados em sandbox.
- [ ] `SecondFactor` registrados no `AuthEngine`; `StepUpPolicy` explícita; step-up acessível com
      assurance baixa; `WebAuthn` com opções JSON lidas de `offer.presentation()` no step-up (ou
      `WebauthnChallenge::options_json` no fluxo direto) e RP ID fixo.
- [ ] `HardeningGate` compartilhado na borda/processo, com `HardeningPolicy` e `Retry-After`;
      Argon2id fora do executor async (`BlockingRecoveryKdf` ou pool própria), calibrado por host,
      pepper ≥16 bytes fora do banco, fila/limite e admissão antes do KDF.
- [ ] `BlockingRecoveryKdf`/pool com timeout e backpressure; nenhum KDF em validação de sessão já
      autenticada; dummy path com o mesmo custo.
- [ ] `SecretBytes`/`TokenVault` para tokens/segredos; `id_token` nunca em header de API;
      `SubjectId` pseudônimo com pepper do root; nenhum PII/segredo em log/erro/telemetria.
- [ ] Recibos: chave privada em KMS/HSM/cofre; key ring público com rotação; outbox/transação
      idempotente; retenção/âncora externa definidas; `SignedReceipt` serializado em formato
      versionado do root (o adaptador não fornece decoder de envelope).
- [ ] Web: `Authorizer::decide` por requisição, `Grant` selado, `BridgeContext` mínimo;
      `ConfirmationLedger` durável ligado a sujeito/operação/uso único; `CsrfConfig`/cookies
      declarados; `__Host-` cookies, rotação de sessão, `returnTo` allowlist, headers/CSP nonce,
      cache `no-store` em auth, CORS allowlist e logout `POST` + `Clear-Site-Data`.
- [ ] UI: formulários semânticos, `autocomplete` correto, senha nunca re-renderizada, OTP único,
      erros `aria-invalid`/`aria-describedby`, região viva declarada, `<dialog>` nativo, contraste/
      foco/alvos, `prefers-reduced-motion`/`forced-colors`; acessibilidade manual executada.
- [ ] Borda: rate limit/DDoS volumétrico, limites de corpo/timeout, logs de auditoria sem PII,
      alertas de falha de store/KDF/outbox; plano de rotação de chaves e tratamento de falhas graves.
- [ ] Evidência manual de navegadores, AT, WebAuthn/TOTP/recovery reais, Google/Apple/
      GitHub/Discord, LGPD/DPO, KMS/PQC e desempenho em campo; Sonar/CI/SBOM conforme política.
- [ ] Gate local 2× verde no commit fixado; `cargo package --list` sem `_ref/`/`target/`; decisão
      humana de publicação registrada antes de tag/publicação.

## Erros e redação

| Tipo | Campos | Regra |
|---|---|---|
| `AuthError` | `code`, `message`, `reproduce`, `hint?`, `retryable?` (via métodos) | nunca repete token, código, e-mail, CPF ou subject; `reproduce` aponta comando existente; `Display` só `code: message` |
| `ReceiptError` | mesmos campos | `unsupported`, `verification_failed`, `malformed`, `key_rejected` sem segredo/corpo bruto |
| `FactorError` | variante fechada (`NotEnrolled`, `InvalidProof`, `Expired`, `Replay`, `Throttled`, `Locked`, `Unavailable`, `LimitExceeded`, `Rejected`, `InvalidInput`, `Internal`) | não carrega prova/segredo; `Debug` de `FactorProof` é `<redacted>`; `code()`/`is_retryable()` fechados para a borda |

- Mapeie na borda sem inventar código paralelo: `AuthError` de store/indisponibilidade não vira
  `Permit`; `401`/`403`/`409`/`429` seguem [`07`](07-integracao-web-router-template.md); valide
  `WWW-Authenticate` em 401.
- Não coloque `code`/token de OAuth, `id_token`, `access_token`, cookie, OTP, seed ou e-mail em
  `tracing`/logs/erros. Campos de telemetria ficam na allowlist (`op`, `variant`, `phase`,
  `elapsed_ns`, `outcome`, `error_type`, `message`); veja [`04`](04-hardening-kdf-telemetria.md).
- Em respostas HTML, use texto uniforme (“Credenciais inválidas”) e `aria-invalid`/
  `aria-describedby`; não revele se o sujeito existe, está bloqueado ou não inscrito no fator.
- Respeite `retryable`/`Retry-After` apenas em `Throttled`/`Unavailable`/`LimitExceeded`; erros de
  contrato (`InvalidInput`, `InvalidProof`, `Replay`, `Locked`) não devem ser repetidos cegamente.

## Diagnóstico rápido

| Sintoma | Causa provável | O que conferir |
|---|---|---|
| `build()` não compila no `AuthEngine` | faltou `.policy(...)` | `MissingPolicy` vs `PolicyConfigured`; `tests/ui/ui.engine_policy_required.rs` |
| `Decision::Deny { Unauthenticated }` em rota válida | sessão inexistente, expirada ou revogada | `engine.session` vs `active_session`; relógio injetado `now`; `Validity`/status |
| `StepUpAction::NotConfigured` | nenhum fator registrado no engine | registre `factor(...)` no builder; `StepUpPolicy::evaluate` com `registered=[]` |
| `StepUpAction::EnrollmentRequired` | fator registrado, mas sujeito não inscrito/elegível | `SecondFactor::has_enrolled`/`begin`; inscrição; perfil `step_up_eligible` |
| `StepUpAction::Denied { AuthTimeMissing }` | `AmrLedger` sem `authenticated_at` | use `AuthEngine::sign_in` ou `AmrLedger::new(Some(now), ...)`; não omita `auth_time` |
| `StepUpAction::Denied { FutureProof }` | relógio/`now` adiantado além de `future_skew` | sincronize relógio; ajuste `future_skew` só com decisão explícita |
| Step-up challenge sempre, mesmo após TOTP/WebAuthn | prova expirada/stale, método não permitido ou perfil não elegível | `StepUpPolicy::evaluate` com `now`/`registered`; `max_age > 0`; `MethodSet`; `FactorProfile` |
| Recovery não eleva / não satisfaz Aal2 | `with_explicit_step_up` não foi chamado (default `Aal1`/não step-up) ou a política registrada não aceita recovery | chame `with_explicit_step_up()` só com decisão explícita do root; depois o perfil e a prova são `Aal2`; recovery não é phishing-resistant |
| `FactorError::Replay` | desafio ou passo/código já consumido | novo `begin`; store atômico (`consume_step`/`consume_challenge`); concorrência |
| `FactorError::Locked`/`Throttled`/`LimitExceeded` | `HardeningGate` negou | contadores/janela/budget; `Retry-After`; admissão antes do desafio/KDF |
| `FactorError::NotEnrolled` | sem segredo TOTP/passkey/verifier | `TotpStore::load_secret`, `WebauthnStore::load_passkeys`, `RecoveryStore::load_verifier` |
| WebAuthn step-up sem `options_json` | root não leu `offer.presentation()` do `Challenge` do engine | use `offer.presentation()` (ou `WebauthnChallenge::options_json` no fluxo direto); não chame `begin_authentication` depois de `require_step_up` (ver 03) |
| `WebAuthn` `InvalidProof` com resposta legítima | cerimônia expirada/replay, origem/RP divergente ou `user_verification` ausente | `WebauthnConfig`/origens fixas, TTL, `consume_ceremony`, `user_verified()`, payload JSON |
| `AuthFlow` `single_use` | replay/fora de ordem/expiração/state, nonce (OIDC) ou PKCE divergente | `stage()`, consume uma vez, relógio, `expires_at`, provedor igual; `verify_nonce_and_pkce` só em OIDC e `verify_pkce` só em OAuth-only |
| Provedor devolve `IssuerMismatch`/`InvalidIdToken` | endpoint/issuer/JWKS/alg/clock skew divergentes | configuração fixada, discovery pinado, allowlist de alg, `iss` RFC 9207; nunca `alg: none` |
| `ReceiptError::unsupported("blake3 sem feature")` | recibo pede BLAKE3 sem feature | habilite `blake3`/`action-receipts-blake3` ou emita com SHA-256; não há fallback silencioso |
| `ReceiptError::verification_failed`/`key_rejected` | corpo/assinatura adulterados, suíte/kid desconhecido ou chave errada | key ring público, `kid` correto, `receipt_id` recomputado, algoritmo suportado |
| Recibo não reverifica após persistir | adaptador não define decoder do envelope | persista campos versionados e reconstrua `SignedReceipt`/`ReceiptBody` antes de `verify` |
| `Set-Cookie` recusado pelo router | cookie fora do manifesto da rota | declare `COOKIE`/`COOKIES` (sessão, CSRF, estado OAuth); alinhe `CsrfConfig` |
| Cookie de sessão não chega no callback `form_post` | `SameSite=Lax` não acompanha POST cross-site | use modo `FormPost` (`SameSite=None; Secure`) + binding server-side verificado |
| CORS sem `Access-Control-Allow-Origin` | origem fora da allowlist/ausente | esperado; `Vary: Origin`; nunca use `*` com credenciais |

## Verificação e desempenho

```bash
cd auth-auy
./tools/verify.sh --strict
./tools/verify.sh --strict
cargo bench -p auth-auy-harness --all-features --bench auth
cargo test -p auth-auy-harness --test allocations --all-features --locked
```

- `./tools/verify.sh --strict` roda fmt, clippy all/no-default, testes all/no-default, doc com
  `-D warnings`, links, manifesto, lints, instrumentação, compilação de benches, tamanho de
  arquivo, deny (com exceção do harness em `ADR-auth-017`), machete, typos e package-list. O gate
  deve ficar verde **duas vezes seguidas sem editar** no commit avaliado; `--strict` transforma
  ferramenta ausente em falha.
- Gates externos (cargo-hack, cargo-audit, fuzz, mutação, Sonar, semver-checks, dry-run/publicação)
  são impressos como `not_run` com dono/`required_at`; não são verde até evidência. Evidência manual
  de navegador/AT/dispositivo/provedor/LGPD/KMS/DDoS é `pending` até protocolo registrado.
- Benchmarks Criterion cobrem recibos, `StepUpPolicy::evaluate`, hardening/telemetria e KDF
  (incluindo executor bloqueante); resultados/ambiente em [`../evidence/`](../evidence/). O teste
  de alocação mede um fixture CBOR de 512 bytes; não generalize para todo caminho.
- Sem prova local, não use “production-ready”/“seguro”/“rápido” como fato; descreva o medido e o
  `manual pendente` (ver [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md)).

## Limites conhecidos e próximos passos

- Certificado digital ICP-Brasil não está integrado (`ADR-auth-012`); o provedor público anterior
  foi removido e os requisitos de certificado/disponibilidade estão em
  [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md).
- BLAKE3 não é FIPS/RFC finalizada; use SHA-256 quando compliance exigir. PQC/ML-DSA/SLH-DSA não
  existe nesta versão; `SignatureSuiteId` só tem Ed25519.
- O adaptador de recibos não entrega codec de leitura do envelope assinado; o root define o
  formato/versão e reconstrói o corpo para verificação offline.
- WebAuthn via `AuthEngine::require_step_up` carrega `options_json` em `offer.presentation()`
  (ADR-auth-024); o root lê esse valor do `Challenge` e não deve chamar `begin_authentication`
  de novo. `WebauthnChallenge::options_json()` permanece para o fluxo direto.
- `RecoveryFactor::with_explicit_step_up` declara `Aal2` e a prova resultante é `Aal2`
  (ADR-auth-025); o default continua `Aal1`/não elegível e o opt-in exige decisão explícita do
  root. Recovery não é resistente a phishing nem eleva `Aal3`.
- `MemorySessionStore`, `MemoryHardeningGate`, `BridgeLedger`, `ReceiptOutbox` e
  `BlockingRecoveryKdf` são referências em processo (`harness`, `publish = false`); produção exige
  durabilidade, concorrência e limites compartilhados.

[← Anterior: Integração web](07-integracao-web-router-template.md) · [Índice](README.md)
