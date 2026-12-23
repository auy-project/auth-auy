# A2 — Assurance, MFA, step-up, recuperação e hardening no núcleo

> **Fase:** A2. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A1 verde 2×. **Produto:** tipos e
> políticas puras de assurance/MFA; `AmrLedger`; `StepUpPolicy` e `StepUpOutcome`; portas
> `SecondFactor`/`ChallengeHandle`/`FactorProof`; regras de recuperação (contrato) e
> `HardeningPolicy`; fixtures de compilação. **Saída:** testes de política pura e compile-fail
> verdes; adaptadores concretos de TOTP/WebAuthn/recovery ficam para A7. **Norma:**
> [`../../MODULE.md`](../../MODULE.md) e [`../design/04-mfa-assurance-e-liberacao.md`](../design/04-mfa-assurance-e-liberacao.md).

## 1. Fronteira da fase

- **Núcleo (A2):** tipos puros, construções validadas, políticas determinísticas, portas
  object-safe com futures boxed (`BoxFuture`), erros fechados e testes de decisão/negativos.
- **Adaptadores (A7):** `totp-rs`, `webauthn-rs`, geração/verificação Argon2id de recovery code,
  stores de desafio/uso único, contadores, rate-limit, admissão/backpressure, entropia/CSPRNG,
  chaves/pepper e criptografia. Nenhum desses entra no núcleo.
- **Root (A8):** liga `SecondFactor`/`ChallengeStore`/cookies/sessão, escolhe política e aplica
  headers/cache/UI; o núcleo não conhece HTTP nem banco.

Provas de hardening que exigem adaptador (`totp.replay_rejected`, `webauthn.*`,
`recovery.single_use_atomic`, `hardening.same_kdf_call_count`,
`hardening.rejects_before_kdf`, `hardening.global_budget`) foram implementadas em A7 com a porta
`HardeningGate`/`HardeningPermit` (o adaptador recebe o gate e chama `admit()` antes de consumir
desafio/KDF; `HardeningDecision::check()` fecha o erro) e não podem ser
marcadas verdes por um dublê de A2 sem a evidência do adaptador correspondente.

## 2. Modelo puro de A2

### 2.1 Assurance e métodos

- `AssuranceLevel { Aal1, Aal2, Aal3 }` (nomes/escala sujeitos à ADR aberta; a ordem é fechada e
  explícita). `AssuranceSource { Provider, Policy, Evidence(EvidenceRef) }`.
- `Assurance { level, source }`: construtor exige `AssuranceSource`; não há `Default`,
  `From<u8>` ou inferência de nível por presença de sessão/claim/`amr`.
- `AuthenticationMethod` fechado: `Password`, `Totp`, `WebAuthn`, `RecoveryCode`,
  `Otp { channel: OtpChannel }`, `MagicLink`, `Federated`, `Unknown`; `Unknown` não carrega string
  arbitrária, não eleva assurance e não conta como fator forte.
- `FactorProfile { method, mfa_equivalent, step_up_eligible, phishing_resistant }` declarado por
  política/adaptador; `RecoveryCode` tem `step_up_eligible = false` por default.
- `EvidenceRef`/`AssuranceSource` são referências opacas, nunca PII/documento/CPF bruto.

### 2.2 `AmrLedger`

- `AmrEntry { method, level, completed_at: Timestamp, purpose: ProofPurpose }`,
  `ProofPurpose { Login, StepUp, Enrollment }`.
- `AmrLedger { authenticated_at: Timestamp, entries: Vec<AmrEntry> }`:
  - `authenticated_at` é o login primário e **não** muda em step-up;
  - entrada/as operações são ordenadas e determinísticas; `amr_claim()` deduplica por método
    preservando ordem canônica; sem `HashMap`;
  - operações puras: `latest_proof()`, `max_level()`, `has_method()`, `freshness_for(method, now)`;
  - entrada futura além do skew configurado é rejeitada/tratada como inválida;
  - prova de primeiro fator não satisfaz step-up quando a conta exige fator forte; provas antigas
    de fator fraco não passam a valer após a conta ganhar fator forte (sem downgrade);
  - ausência de `auth_time`/prova ou timestamp não interpretável **falha fechado**
    (`ChallengeRequired`/`Deny`), nunca vira `Satisfied`;
  - frescor é inclusivo: `now - completed_at >= max_age` é stale; `max_age = ZERO` é explícito e
    significante (exige prova nova a cada avaliação).

### 2.3 `StepUpPolicy` e `StepUpOutcome`

- `StepUpPolicy { min_level, max_age: Duration, allowed_methods: MethodSet }` com campos privados;
  construtor exige os três; sem `Default`.
- `StepUpOutcome { Satisfied, ChallengeRequired { policy, eligible }, EnrollmentRequired
  { eligible }, NotConfigured, Denied { reason } }`; `Denied` exige `DenyReason`.
- Regras:
  1. política sem fator/porta registrado → `NotConfigured`/`Denied`, nunca `Satisfied`;
  2. prova mais recente elegível dentro do frescor e com nível/método permitido → `Satisfied`;
  3. recovery code não é step-up elegível por padrão; só `step_up_eligible` explícito muda;
  4. `ChallengeRequired`/`EnrollmentRequired` são sinal para o handler/root desafiar, nunca
     permissão para efeito;
  5. seleção de método/ordem de elegíveis é determinística (ordem declarada, não `HashMap`).
- Erros de política/porta (`Unavailable`, `Throttled`, `Locked`, `Rejected`) fecham em
  `Denied`/`ChallengeRequired`; não há braço `Allow`.

### 2.4 Portas de fator e challenges

```rust
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait SecondFactor: Send + Sync {
    fn profile(&self) -> FactorProfile;
    fn has_enrolled<'a>(&'a self, id: &'a VerifiedIdentity) -> BoxFuture<'a, Result<bool, FactorError>>;
    fn begin<'a>(&'a self, id: &'a VerifiedIdentity, purpose: ProofPurpose)
        -> BoxFuture<'a, Result<ChallengeOffer, FactorError>>;
    fn verify<'a>(
        &'a self,
        id: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>>;
}
```

- `ChallengeHandle` é opaco, ligado a sujeito + propósito + validade + TTL curto; estado concreto
  de cerimônia/TOTP/código vive no adaptador/store e é consumido atomicamente uma vez;
  cancelamento/timeout do chamador não pode deixar desafio consumido “pela metade” nem produzir
  sucesso posterior.
- `FactorProof`/`FactorProofResult` não contêm segredo, chave, código ou token; `FactorError` é
  fechado (`NotEnrolled`, `InvalidProof`, `Expired`, `Replay`, `Throttled`, `Locked`,
  `Unavailable`, `LimitExceeded`, `Rejected` etc.) e não vaza PII; erros internos não distinguem
  sujeito existente/inexistente na superfície pública.
- `SecondFactor` é object-safe; futures não seguram lock/borrow através de `.await`; o núcleo
  não usa `async-trait`; adicionar `async-trait` ao núcleo é violação de fronteira.
- Enrolamento e geração de segredo recebem `&VerifiedIdentity` + `StepUpPolicy`/reprovação
  explícita no adaptador (não `user_id` livre).
- `HardeningPolicy` (sem `Default`) declara admissão, tamanho limite, rate-limit,
  concorrência/fila, timeout, orçamento e política de backpressure; o núcleo usa-a em decisões
  puras e devolve erro tipado, o adaptador aplica antes do parse/KDF/crypto. Preset nomeado pode
  ser exposto, omissão não compila.
- Recovery (contrato): código de consulta de uso único com 256 bits de CSPRNG injetado, verifier
  Argon2id (RFC 9106) com salt por código + pepper/chave no root, parâmetros versionados,
  comparação em tempo constante no adaptador, consumo atômico; recovery não é step-up por default
  e a recuperação invalida sessões existentes conforme política/root. O núcleo não implementa
  Argon2id/hash/segredo.

## 3. Passos executáveis de A2

1. Confirmar A1 verde 2× e reler `04-mfa-assurance-e-liberacao.md`; registrar na ADR de contrato
   qualquer nome de nível/porta/erro novo e a decisão sobre skew/limite de `auth_time`.
2. Escrever primeiro os testes vermelhos de política pura em
   `crates/auth-auy/src/assurance.test.rs` e `step_up.test.rs`:
   `step_up.freshness_inclusive`, `step_up.auth_time_missing_fails_closed`,
   `step_up.no_downgrade_after_factor_added`, `step_up.recovery_code_not_accepted_by_default`,
   `assurance.explicit_per_provider`, `assurance.never_inferred_from_session`; criar dublês de
   `SecondFactor` apenas para exercitar decisões puras (não simulam criptografia real).
3. Criar fixtures de compilação negativas e positivas: `ui.assurance_requires_source.rs`,
   `ui.step_up_policy_requires_max_age.rs`, `ui.hardening_policy_required.rs`,
   `ui.factor_proof_not_secret.rs`, e os pares em `tests/ui-pass/`; rodar vermelho.
4. Implementar `Assurance`, `AuthenticationMethod`, `FactorProfile`, `AmrLedger`,
   `StepUpPolicy`, `StepUpOutcome`, `HardeningPolicy`, `SecondFactor` e erros fechados sem
   I/O/crypto/tempo global; futuro `BoxFuture` sem `async-trait`.
5. Cobrir os limites: `max_age=0`, exatamente na borda, `auth_time` no futuro além de skew,
   lista vazia de métodos, recovery não elegível, método desconhecido, erro de porta; verificar
   que nenhum caminho devolve `Satisfied`/`Permit` por omissão.
6. Escrever teste de object-safety/Send e teste de que não há `async-trait`/`std::time`/`rand`
   no núcleo; atualizar `auth.contract` e `MODULE.md` somente pelo diff/ADR.
7. Rodar `./tools/verify.sh --strict` 2×. Teste de remoção: trocar `>=` por `>`, remover falha
   fechada para `auth_time` ausente, permitir recovery como step-up, trocar `BoxFuture` por `async
   fn`/adicionar `async-trait`, remover `HardeningPolicy` obrigatória; cada mutação deve acusar.
8. Registrar no estado da fase que provas de adaptador (`totp.replay_rejected`, `webauthn.*`,
   `recovery.single_use_atomic`, `hardening.same_kdf_call_count`,
   `hardening.rejects_before_kdf`, `hardening.global_budget`, `recovery.code_256_bits`,
   `recovery.verifier_uses_argon2id`) permanecem **pendentes até A7** e bloqueiam o aceite final.

## 4. Provas e matriz de decisão de A2

| Prova | Tipo | Deve falhar quando |
|---|---|---|
| `step_up.freshness_inclusive` | unitária pura | prova exatamente em `max_age` passa como fresca; `max_age=0` vira permissão |
| `step_up.auth_time_missing_fails_closed` | unitária pura | ausência/futuro além do skew devolve `Satisfied` |
| `step_up.no_downgrade_after_factor_added` | unitária pura | prova antiga de fator fraco satisfaz nova exigência forte |
| `step_up.recovery_code_not_accepted_by_default` | unitária pura | `RecoveryCode` satisfaz step-up sem `step_up_eligible` explícito |
| `assurance.explicit_per_provider` | unitária pura | `Assurance` nasce sem fonte ou por nível nu |
| `assurance.never_inferred_from_session` | unitária pura | presença de sessão/`amr` eleva nível |
| `rust.async_port_object_safety` | compilação/integração | `Box<dyn SecondFactor>` deixa de compilar ou future não é `Send` |
| `rust.no_std_feature_matrix` | cargo/teste | `--no-default-features` deixa de compilar ou `std` altera domínio |
| fixtures `ui.*` de A2 | compilação | `Assurance`/`StepUpPolicy`/`HardeningPolicy` ganham `Default`, campos públicos ou construção insegura |
| `totp.replay_rejected`, `webauthn.*`, `recovery.*`, `hardening.*` | adaptadores A7 | cada um só fecha com store/cripto real; registro aqui como pendência vinculante |

Nenhum teste de política usa relógio real/`sleep`; `now` é parâmetro/relógio injetado. Nenhum
teste compara tempo de parede; hardenização de tempo é contagem de operações no adaptador (A7).

## 5. Definition of Done de A2

- [ ] Tipo de assurance com fonte obrigatória; enums fechados; `AuthenticationMethod::Unknown`
      não eleva; `FactorProfile`/recovery default não elegível.
- [ ] `AmrLedger` puro implementado com todos os métodos e limites; sem `HashMap`/relógio global;
      frescor inclusivo, `max_age=0` e skew documentados e testados.
- [ ] `StepUpPolicy`/`StepUpOutcome` e `HardeningPolicy` sem `Default`, campos privados e decisões
      fail-closed; `NotConfigured`/`Denied` cobertos; nenhum caminho para `Permit`.
- [ ] Portas `SecondFactor` object-safe com `BoxFuture`, sem `async-trait`; `ChallengeHandle`/
      `FactorProof` opacos e redigidos; erros fechados sem PII.
- [ ] Contrato de recovery (256 bits, Argon2id, salt/pepper/versionamento, uso atômico, não
      step-up default, revogação de sessões) registrado em `auth.contract` e ADR; implementação real
      atribuída à A7.
- [ ] Fixtures `tests/ui`/`ui-pass` verdes e revisadas; testes negativos e de borda verdes;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] `MODULE.md`/`auth.contract`/docs atualizados; itens de A7 registrados como pendências
      bloqueantes, não como verdes.
- [ ] Rollback: remover módulos/testes de A2 e manter A1 verde 2×.

## 6. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Step-up permissivo por borda de tempo ou `auth_time` ausente | comparação inclusiva, `max_age=0` explícito, falha fechada e testes de borda/futuro |
| Recovery virar bypass de MFA | `step_up_eligible=false` default; fixture e teste explícitos; A7 valida uso atômico/entropia |
| Trait assíncrona bloquear executor/lock | futures boxed, `Send`, sem `async-trait`, sem lock/borrow cruzando `await`; object-safety test |
| Regra de hardening ficar só no adaptador | `HardeningPolicy` sem `Default` e propagação obrigatória; provas de contagem/admissão em A7 |
| Cripto/KDF vazar para o núcleo | allowlist/boundary imports e revisão de Cargo; A7 é dona das crates de fator |

**Rollback:** reverter o diff de A2 (tipos, políticas, portas, testes, fixtures e documentação)
mantendo A1 verde 2×; nenhum adaptador A7 pode ser iniciado sem esse contrato verde e sem revisão
de que `StepUpOutcome`/`HardeningPolicy` não têm atalho permissivo.
