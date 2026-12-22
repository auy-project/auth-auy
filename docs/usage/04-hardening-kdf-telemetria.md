[← Anterior: MFA e step-up](03-mfa-assurance-step-up.md) · [Índice](README.md) · [Próximo →](05-risco-autorizacao-delegacao.md)

# 04 — Hardening, KDF e telemetria

**Status: operacional local; dimensionamento de produção `manual pendente`.** As provas estão em
`crates/auth-auy/src/hardening.rs`, `harness/auth-web/tests/hardening.rs`,
`harness/auth-web/tests/telemetry.rs` e [`../evidence/2026-12-22-perf.md`](../evidence/2026-12-22-perf.md).
Benchmarks e alocação não substituem calibração no host real nem defesa de borda.

## Hardening antes do trabalho caro

A regra é admitir antes de consumir desafio e antes de KDF/criptografia. A política pura vive no
núcleo; contadores atômicos, janela e borda vivem no root.

```rust
use auth_auy::{HardeningDecision, HardeningPolicy, HardeningState};

let policy = HardeningPolicy::recommended()?;
// max_attempts=10, janela=900 s, max_in_flight=8, queue_limit=32, budget=1000
let state = HardeningState::new(3, 1, 0, 5);
let decision = policy.admit(state);
if let Err(error) = decision.check() {
    // FactorError::{Locked, LimitExceeded, Throttled}; negar sem consumir desafio/KDF
}
```

- `HardeningPolicy::try_new(max_attempts, window, max_in_flight, queue_limit, budget_units)` exige
  todos os limites positivos; não há `Default` permissivo. `HardeningDecision` é `Allowed`,
  `Locked`, `Busy`, `Throttled` ou `LimitExceeded`; `check()` converte em `FactorError` fechado
  (`Busy`/`Throttled` viram `Throttled`).
- `HardeningGate::admit()` devolve `Box<dyn HardeningPermit + '_>`; o `HardeningPermit` libera a
  vaga no `Drop`. Implemente o gate com contadores compartilhados/atômicos; o adaptador TOTP,
  recovery e WebAuthn chamam `admit()` antes de consumir desafio e/ou rodar KDF. A negação não
  apaga o desafio nem gasta orçamento de KDF.
- `MemoryHardeningGate` (harness) é referência de processo único; em produção use borda/armazenamento
  compartilhado (rate-limit, WAF/CDN/proxy, contadores) e devolva `Retry-After` apenas em
  `Throttled`/`LimitExceeded` conforme [`07`](07-integracao-web-router-template.md).
- Ataques volumétricos (DDoS) não são resolvidos pelo crate: a borda precisa limitar antes de
  chegar ao processo. O gate protege CPU/memória e o KDF; não substitui CAPTCHA/desafio de borda
  nem orçamento de conexão.

## KDF de recuperação fora do executor async

Argon2id é CPU/memória-intensivo e não deve bloquear o executor de requisições. O crate separa:

- `RecoveryKdfEngine`: porta síncrona (`verify_code`, `dummy_derive`) implementada por
  `RecoveryHasher`; serve para testes/chamadas já fora do executor.
- `RecoveryKdf`: porta assíncrona usada por `RecoveryFactor`; o root decide o executor.
- `InlineRecoveryKdf<E>`: embrulha o motor síncrono para provas determinísticas; **não** use para
  atender tráfego concorrente no executor async.
- `BlockingRecoveryKdf<E>` (harness, `publish = false`): usa `spawn_blocking` do runtime e é a
  referência para mover Argon2id para uma pool bloqueante.

```rust
use std::sync::Arc;
use auth_auy::HardeningPolicy;
use auth_auy_harness::{BlockingRecoveryKdf, MemoryHardeningGate};
use auth_auy_recovery::{RecoveryFactor, RecoveryHasher, RecoveryParams};

let hasher = Arc::new(RecoveryHasher::new(RecoveryParams::recommended(), pepper)?);
let kdf = Arc::new(BlockingRecoveryKdf::new(hasher));
let gate = Arc::new(MemoryHardeningGate::new(HardeningPolicy::recommended()?));
let factor = RecoveryFactor::new(store, kdf, gate, clock, 120)?;
```

- `RecoveryParams` padrão/recomendado: Argon2id v1, 19 456 KiB, 2 iterações, 1 lane, saída 32
  bytes; `new` limita memória 8..=65 536 KiB, iterações/paralelismo 1..=4. Calibre para o p99 e a
  RAM do host; memória baixa demais enfraquece, alta demais abre DoS se não houver fila/limite.
- Pepper mínimo de 16 bytes vem do root (KMS/ambiente separado do banco) e não vai para logs.
- `RecoveryFactor::verify` executa `dummy_derive` quando o sujeito não tem verifier e o
  `RecoveryHasher::verify_code` executa a mesma derivação para entrada malformada: o caminho
  inexistente e o inválido gastam a mesma contagem de KDF. Não adicione atalhos que respondam
  “usuário não existe” antes do KDF.
- Admissão vem antes do desafio/KDF; depois do KDF, compare em tempo constante (`subtle`) e
  descarte/limpe buffers (`zeroize`). O adaptador já faz isso; não copie o código do adaptador
  para um handler com comparação de string comum.
- `RecoveryHasher::hash_code` usa salt CSPRNG; `RecoveryVerifier::from_parts` valida versão/salt/hash
  ao carregar do store. Nunca persista o código em claro; entregue-o uma vez ao usuário.

## Telemetria opt-in

Cada crate publicável instrumenta com `auy_trace!`/`auy_trace_result!` atrás de
`#[cfg(feature = "telemetry")]` (`default = []`). A fachada `auth-auy-adapters` encaminha a feature;
não existe subscriber global instalado por biblioteca.

- **Desligada:** o caminho não lê relógio nem aloca span. Não há custo de observabilidade no
  default; `harness/auth-web/tests/telemetry.rs` e `check_instrumentation.py` proveem a allowlist
  e o custo zero de relógio com subscriber desligado.
- **Ligada:** o root escolhe subscriber/filtro (via sua stack que ouça `commons-auy`/`tracing`) e
  nível DEBUG. Os campos emitidos ficam na allowlist (`op`, `variant`, `phase`, `elapsed_ns`,
  `outcome`, `error_type`, `message`) e nunca incluem código OTP, token, senha, e-mail, subject,
  segredo TOTP/recovery, URI/QR nem chave privada.
- Instrumentação é por operação pública/interna autorizada (ex.: `auth.login.callback`,
  `auth.step_up.evaluate`, `auth.totp.provisioning_uri`, `auth.recovery.kdf.verify`,
  `auth.hardening.admit`, `auth.oidc.verify_id_token`); não invente campos novos no handler.
- `check_instrumentation.py` roda no gate; alterar uma chamada pública de adaptador sem macro
  correspondente é falha. Não adicione `println!`/`dbg!`; o lint proíbe stdout/stderr em biblioteca.

## Provas, benchmarks e limites

```bash
cargo test -p auth-auy-harness --test hardening --locked
cargo test -p auth-auy-harness --test telemetry --locked
cargo bench -p auth-auy-harness --all-features --bench auth
cargo test -p auth-auy-harness --test allocations --all-features --locked
```

- Os benchmarks Criterion cobrem recibos (canonical/issue/verify), `StepUpPolicy::evaluate`,
  admissão/hardening com telemetria ligada/desligada e KDF Argon2id, incluindo
  `BlockingRecoveryKdf`; registros e ambiente estão em [`../evidence/`](../evidence/).
- `tests/allocations.rs` mede a alocação do CBOR canônico do fixture (uma alocação de 512 bytes);
  é evidência daquele fixture, não promessa universal de zero/single allocation.
- O que continua `manual pendente`: calibração Argon2id por host de produção, p99 de latência sob
  concorrência real, limite/backpressure na borda, DDoS volumétrico, e cabeçalhos/cookies/LCP/INP/
  CLS em página real de login (ver [`08`](08-operacao-diagnostico-producao.md) e
  [`../implementation/11-aceite-release-e-manual.md`](../implementation/11-aceite-release-e-manual.md)).

[← Anterior: MFA e step-up](03-mfa-assurance-step-up.md) · [Índice](README.md) · [Próximo →](05-risco-autorizacao-delegacao.md)
