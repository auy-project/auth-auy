# ADR-auth-021: telemetria opt-in, hardening por porta e benchmarks

- **Status:** aceita (revisão 0.1.0)
- **Contexto:** a revisão de desempenho/segurança apontou ausência de instrumentação
  compartilhada, porta de admissão para operações caras, executor dedicado para Argon2id,
  benchmarks/evidência e desvios de frescor em `AmrLedger`. Também foram observadas melhorias
  mecânicas em OIDC e recibos. A mudança não pode trazer `commons-auy`/`std` para o default
  `no_std` nem permitir telemetria com segredo/PII.
- **Emenda:** complementa `ADR-auth-015` (dependência opcional só sob feature) e `ADR-auth-016`
  (features por crate e harness não publicado).

## Decisão

1. **Telemetria opt-in.** Cada crate publicável de lógica (`auth-auy`, `auth-auy-recovery`,
   `auth-auy-totp`, `auth-auy-webauthn`, `auth-auy-receipts`) expõe `telemetry = ["dep:commons-auy"]`,
   com `default = []` e `commons-auy` em `dependencies` como `optional = true`. A fachada
   `auth-auy-adapters` encaminha `telemetry` com `dep?/telemetry`. O harness usa `commons-auy`
   diretamente por ser composition root de referência. Nenhum crate publicável instala subscriber
   global; o consumidor decide o subscriber. As chamadas usam `auy_trace!`/`auy_trace_result!`
   com allowlist de campos (sem código, token, subject ou e-mail); sem subscriber habilitado o
   relógio de `commons-auy` não é lido e o caminho de domínio é identidade.
2. **Hardening como porta.** O núcleo expõe `HardeningGate`/`HardeningPermit` e
   `HardeningDecision::check` (`Locked`, `LimitExceeded`, `Busy`/`Throttled` → `Throttled`). TOTP,
   WebAuthn e recovery recebem `Arc<dyn HardeningGate>` no construtor e admitem antes de consumir
   desafio ou rodar KDF/criptografia; negação não gasta KDF nem consome desafio. O root fornece
   contadores compartilhados (`MemoryHardeningGate` no harness é referência em processo) e decide
   `Retry-After`/borda contra DDoS. Backpressure de KDF usa `RecoveryKdfEngine` (síncrono/CPU)
   separado de `RecoveryKdf` (porta assíncrona); `InlineRecoveryKdf` é explícito para testes/sem
   runtime e `BlockingRecoveryKdf` do harness usa `spawn_blocking`.
3. **Uniformidade e frescor.** `AmrLedger::freshness_for` passa a reportar a idade da prova mais
   recente (`.min()` sobre idades que satisfazem o método), não a mais antiga. Recovery mantém o
   mesmo custo de KDF para sujeito inexistente e código inválido, coberto por teste de contagem.
4. **Otimizações medidas.** OIDC de referência reutiliza `CoreClient` pré-construído para
   `authorization_url`, desserializa payload de token direto em `Map`, empresta strings de token
   e valida `nbf` no mesmo passe estrutural do JWS (sem decodificação redundante). Recibos
   pré-alocam o buffer canônico (512 bytes, sem realloc no fixture) e serializam tenant por
   referência (`tenant_ref`). TOTP recebeu a porta de hardening e a telemetria, sem cachear
   segredo entre tentativas; o cálculo permanece no `totp-rs` e não tem benchmark dedicado nesta
   rodada. `verify` de recibo ainda clona o `SignedReceipt` no `VerifiedReceipt` por contrato de
   API; o custo é medido no benchmark de verificação.
5. **Evidência de desempenho.** Benchmarks Criterion vivem em `harness/auth-web/benches/auth.rs`
   (recibos, step-up, hardening, KDF incluindo executor bloqueante e telemetria ligada/desligada)
   e teste de alocação com `dhat` prova uma alocação para `canonical_bytes` no fixture. A
   evidência é registrada em `docs/evidence/` com ambiente/comando; `verify.sh --strict` compila
   benches em `bench-compile` e roda o gate `instrumentation` (`tools/check_instrumentation.py`),
   sem prometer fuzz/mutação/Sonar/semver como verdes.
6. **Compatibilidade do workspace.** O harness não publicado acompanha os bumps vigentes dos
   crates irmãos (`router-auy`/`template-auy` 0.5.0) sem alterar o contrato público do núcleo.

## Consequências

- `boundary_imports` passa a aceitar exatamente `commons-auy` opcional no `auth-auy`; qualquer
  outra dependência normal continua falhando. `cargo tree -p auth-auy --no-default-features`
  não lista dependências normais (só `dev-dependencies` de teste); com `--all-features` adiciona
  apenas `commons-auy` e seus transitivos.
- Consumidores que querem spans/eventos habilitam `features = ["telemetry"]` e instalam um
  subscriber; quem não habilita não paga dependência nem leitura de relógio.
- Adicionar fator no root exige `HardeningPolicy`/gate explícitos; testes `ui` não mudam porque
  esses tipos são de adaptador/harness.
