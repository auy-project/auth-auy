# Evidências de desempenho do `auth-auy`

Evidência medida, não contrato. Cada relatório registra ambiente, comando, fixture e limitações;
números variam com CPU, carga e perfil de custódia. Regras:

- Benchmarks vivem em `harness/auth-web/benches/auth.rs` (Criterion, `publish = false`); o crate
  publicado não carrega `criterion`/`dhat`.
- `cargo bench -p auth-auy-harness --all-features --bench auth` mede recibos, step-up,
  hardening/telemetria e KDF (perfil baixo, recomendado e executor bloqueante).
- `tests/allocations.rs` usa `dhat` e prova uma alocação de 512 bytes para o CBOR canônico do
  fixture.
- Resultados não prometem p75/LCP de navegador, DDoS de borda, Argon2id calibrado por host de
  produção nem conformidade; esses limites permanecem em
  [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

## Relatórios

- [`2026-12-22-perf.md`](2026-12-22-perf.md) — baseline inicial de recibos, step-up, hardening e
  KDF (inclui `BlockingRecoveryKdf` e telemetria ligada/desligada).
- [`2026-12-22-lote14-rbac-router.md`](2026-12-22-lote14-rbac-router.md) — validação estática,
  testes, gate estrito e revisão independente do lote RBAC/`auth-auy-router` (sem benchmark
  comparativo).
