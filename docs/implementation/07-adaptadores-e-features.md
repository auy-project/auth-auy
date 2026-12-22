# A7 — Adaptadores de fator, hardening, features e pacotes

> **Fase:** A7. **Estado:** implementada no workspace (evidência manual de dispositivo/provedor
> permanece `pending`; benchmarks em `docs/evidence/`). **Entrada:** A6 verde 2× (núcleo A0–A2 e recibos).
> **Produto:** crates adaptadoras opcionais `auth-auy-totp`, `auth-auy-webauthn`,
> `auth-auy-recovery`; harness de hardening/DoS; feature matrix; pacote/facade opcional.
> **Saída:** provas de fator e hardening verdes, matriz de features verde, `cargo package --list`
> limpo; `verify --strict` 2×. **Norma:** [`../design/04-mfa-assurance-e-liberacao.md`](../design/04-mfa-assurance-e-liberacao.md)
> e [`../design/06-integracao-web-e-empacotamento.md`](../design/06-integracao-web-e-empacotamento.md).

## 1. Fronteira e topologia

- O núcleo `auth-auy` não ganha dependência de TOTP/WebAuthn/recovery/KDF/crypto. Cada adaptador
  é crate separado, `default = []`, `#![forbid(unsafe_code)]`, com dependências fixadas e
  auditadas; todos dependem de `auth-auy` (sem ciclo).
- `auth-auy-totp` usa `totp-rs`; `auth-auy-webauthn` usa `webauthn-rs`; `auth-auy-recovery` usa
  Argon2id (RFC 9106) + CSPRNG/constante-time (bibliotecas fixadas na ADR de implementação) e
  integra `subtle`/`zeroize`/primitivas equivalentes auditadas. `passkey-rs` não é biblioteca de
  RP/servidor; não substitui `webauthn-rs`.
  A feature opcional `qr` (A11, `ADR-auth-023`) adiciona provisionamento `otpauth://` e SVG
  estilizado via `qr-code-styling` sem raster/PDF, com logo PNG/JPEG/WebP e borda/padding;
  exige `std`, e a fachada expõe `mfa-totp-qr`.
Criada `crates/auth-auy-adapters` (`publish = true`, `default = []`) como fachada sem ciclo:
  features `mfa-totp`, `mfa-totp-qr`, `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts`,
  `action-receipts-blake3`, `telemetry`, `std`, `conditional-ui`; reexporta `auth-auy` e os adaptadores habilitados. Sem a fachada, o
  consumidor escolhe crate por dependência; em nenhuma hipótese o núcleo reexporta adaptador ou
  puxa `totp-rs`/`webauthn-rs`/`blake3` no seu `Cargo.toml`.
- Ordem de publicação: `auth-auy` → adaptadores → `auth-auy-adapters` (se existir). `Cargo.lock`
  e `--locked` em tudo. Nenhuma feature altera o default de segurança; ligar uma feature só
  habilita/reexporta capacidade, nunca `allow`/placeholder. `HashAlgorithm::Blake3` sem backend
  falha fechado, nunca cai para SHA-256.

## 2. `auth-auy-totp`

Requisitos:

- `factor.profile()` declara `AuthenticationMethod::Totp`, força/AAL conforme política, não
  phishing-resistant; aceita `VerifiedIdentity` e propósito (`Login`/`StepUp`/`Enrollment`).
- Segredo TOTP vivo no `TokenVault`/cofre do adaptador/root com entropia suficiente; nunca em
  log/erro/`Debug`/golden; `Debug` redigido/zeroized no drop; segredo não entra no núcleo.
- Janela de skew explícita e limitada (passos/segundos); relógio injetado (`Clock` no root ou
  `Timestamp` argumento), nunca `SystemTime::now` no contrato;
- Passo aceito é consumido **atomicamente** (chave por sujeito+passo/handle); reuso/race/replay
  é rejeitado mesmo sob concorrência; `Compute`/código nunca ecoado em erro;
- Admissão/rate-limit/limite de tentativas/quota antes de verificar; `HardeningPolicy` obrigatória
  e injetada como `Arc<dyn HardeningGate>` no construtor (`admit()` antes de consumir desafio/KDF);
  sujeito inexistente/sem fator executa verificação dummy com o mesmo algoritmo/custo lógico
  (contagem de chamadas, não tempo de parede); erro público uniforme;
- `SecondFactor` implementa `has_enrolled`, `begin`/`verify` com futures boxed; store/atomic
  consume injetados; challenge TTL curto; cancelamento não deixa estado meio-consumido.

Provas: `totp.replay_rejected`, `totp.skew_bounded`, `totp.secret_not_in_error`,
`hardening.same_kdf_call_count` (com fake de passo/KDF no harness), `hardening.rejects_before_kdf`,
`auth.usable_credentials` aplicável ao root (sem regra hostil de senha); fixtures ui/ui-pass de
`HardeningPolicy` obrigatória.

## 3. `auth-auy-webauthn`

Requisitos:

- `rp_id` e `origins` vêm da configuração do servidor, nunca do request/`window.location.hostname`;
  HTTPS obrigatório (localhost dev só por exceção explícita registrada). O adaptador verifica
  cerimônia/asserção, RP ID, origem, desafio e `type` do servidor; desafio CSPRNG single-use com
  TTL curto; estado de cerimônia no store do adaptador, consumo atômico (race/cancelamento/replay
  negam); `up`/`uv` verificados e persistidos; `userVerification` exigido conforme política;
- `allowCredentials` limitado ao usuário ativo no step-up/reautenticação; login discoverable só
  quando a política permite; `userHandle` precisa resolver exatamente ao subject e credencial
  ativa; credencial desconhecida não recebe `allowCredentials` diferente (resposta pública
  uniforme); `AAGUID`, flags de backup/sincronização e atestação são UX/sinal, nunca assurance
  isolada; contador zero/crescente não é prova isolada contra clone de passkey sincronizada;
- Signal API do navegador (`signalUnknownCredential`) não pertence ao adaptador; no root (A8) só
  é chamada após resposta `404` explícita para credencial desconhecida dentro do fluxo
  correspondente, com `rpId` do servidor, `credentialId` Base64URL de `encoded.id` (nunca
  `rawId`), rate-limit e fallback quando a API não existe; nunca chama para inferir existência de
  conta;
- Condicional UI/negociação no navegador é do root/view (A8); o adaptador só entrega opções/
  desafio e valida a resposta;
- Rate-limit/admissão/quota/timeout/backpressure antes de cerimônia/cripto caras; erro público
  uniforme; nenhum segredo/chave/credential em log/erro/golden.

Provas: `webauthn.rp_id_server_fixed`, `webauthn.uv_server_persisted`,
`webauthn.ceremony_single_use`, `webauthn.challenge_binding`,
`webauthn.step_up_allowlist_active_user`, `webauthn.discoverable_login_policy`,
`webauthn.user_handle_matches_subject`, `webauthn.aaguid_not_security`,
`webauthn.signal_only_explicit_404` (root A8), `hardening.*` aplicável; testes de origin/RP mismatch,
UV ausente, challenge expirado/replayed, userHandle divergente, credencial revogada.

## 4. `auth-auy-recovery`

Requisitos:

- Código aleatório de **256 bits** de CSPRNG injetado/adaptador (entropia medida; formato legível
  sem reduzir entropia), nunca gerado no núcleo; hash/verifier **Argon2id RFC 9106** com salt por
  código e pepper/chave no root, parâmetros versionados e calibrados por medição; comparação em
  tempo constante (`subtle` ou equivalente auditado); zeroização no adaptador;
- Persistência de verifier/metadata e consumo **atômico** (uso único; corrida/replay/tentativa
  paralela só permite um consumo); código expirado/consumido/errado gera erro uniforme sem eco;
- Recovery não é step-up por default (`FactorProfile.step_up_eligible=false`); aceitar em step-up
  exige opt-in explícito na política; recuperação revoga sessões existentes conforme
  `04`/root (epoch/versão) e exige política/assurance declaradas;
- Geração/enrolamento exige `VerifiedIdentity` + `ReproofRequirement`/`StepUpPolicy`; não existe
  `user_id` livre; admissão/limite antes de Argon2id; caminho dummy para sujeito inexistente com
  o mesmo número de operações caras; sem KDF em validação de sessão já autenticada;
- Nenhum valor de código/verifier/pepper em golden/log/erro/`Debug`; parâmetros/versão registrados
  e migração declarada; ML-KEM/ML-DSA/SLH-DSA não substituem verifier de segredo; margem
  pós-quântica é entropia simétrica (256 bits → ~128 bits de trabalho de Grover) e será
  reavaliada, não é prova criptográfica de segurança física.

Provas: `recovery.code_256_bits`, `recovery.verifier_uses_argon2id`, `recovery.single_use_atomic`,
`recovery.revokes_sessions`, `recovery.code_not_in_log`, `hardening.same_kdf_call_count`,
`hardening.rejects_before_kdf`, `hardening.unknown_subject_uniform_failure`,
`recovery.pq_entropy`; fixtures de política/recovery default.

## 5. Hardening comum, dependências e feature matrix

- Criar harness determinístico de hardening no workspace (ou `tests/hardening.rs` por adaptador)
  com dublê de KDF/cripto que conta chamadas; testes nunca comparam tempo de parede, usam
  contagem/ordem/estado. Provar: admissão/limite/rate-limit/concorrência recusa **antes** do KDF;
  sujeito inexistente e senha/código errado têm mesmo erro público e mesmo número de operações
  caras; fila/backpressure/timeout/`Retry-After`/erro `Throttled`/`Locked`/`Unavailable` fechados;
  DDoS volumétrico permanece na borda (Caddy/CDN/proxy), não é promessa do crate.
- Toda dependência de adaptador passa por `deny.toml`/`cargo audit`/`cargo machete`; versões
  fixadas no `Cargo.lock`; `unsafe` proibido; FFI/KMS/HSM futuro exige ADR, `// SAFETY:` e miri se
  houver `unsafe`.
- `cargo hack check --workspace --each-feature --no-dev-deps`, `--feature-powerset` nos pontos
  de interação (ex.: face + adaptador + blake3), `cargo test -p auth-auy --no-default-features`
  e `--all-features`; `cargo tree -e features` prova que o núcleo não puxa adaptador/crypto.
- `cargo package --list` de cada crate não inclui `_ref/`, `docs/ref/`, harness, target ou
  venv; `include`/`exclude` explícitos; pacote extraído compila em diretório limpo; `--dry-run
  --locked` antes de publicar; ordem folha→raiz respeitada.
- Secrets/tokens de registro só em secret do CI; nenhum token em arquivo/log/artefato.

## 6. Passos executáveis de A7

1. Confirmar A6 verde 2×; criar ADR de adaptadores que fixa crates/features (`auth-auy-adapters`
   ou dependência direta), bibliotecas/pins, parâmetros Argon2id/TOTP/WebAuthn e política de
   segredo/pepper/rotação; registrar se `passkey-rs` fica fora.
2. Criar primeiro os testes vermelhos/dublês de cada adaptador e o harness de contagem de
   operações; criar fixtures ui/ui-pass de `HardeningPolicy` e de feature BLAKE3/adaptadores.
3. Implementar `auth-auy-totp`, `auth-auy-webauthn`, `auth-auy-recovery` conforme §2–§4; adaptar
   `SecondFactor` com futures boxed e stores injetados; não colocar regra pura de política de
   autorização no adaptador.
4. Implementar/rodar testes comportamentais e hostis de cada adaptador; incluir stress concorrente
   determinístico de consumo single-use e crash-injection/atomicidade de store; erros uniformes e
   redação; não usar `sleep`, `Instant::now`, `SystemTime::now` em teste de regra.
5. Criar a fachada opcional (se aprovada) e testar todas as combinações de features; provar
   `HashAlgorithm::Blake3` sem backend falha fechado; `cargo package --list` e `--dry-run` por
   crate.
6. Rodar `./tools/verify.sh --strict` 2× e os comandos de feature/package; teste de remoção por
   adaptador (desligar replay/atomicidade, aceitar RP errado, liberar `uv=false`, baixar entropia,
   fallback de hash, salt/pepper ausente, rate-limit depois do KDF, feature vazando dependência)
   deve acusar; se não acusar, corrigir antes de A8.
7. Atualizar `auth.contract`, `MODULE.md` (se necessário), docs/usage e estados de evidência
   manual (dispositivos/navegadores/provedores) como pendentes até A9.

## 7. Definition of Done de A7

- [ ] Adaptadores separados compilam e passam com `--no-default-features`/`--all-features`;
      núcleo sem dependência de crypto/TOTP/WebAuthn/KDF/framework; `cargo tree` limpo.
- [ ] TOTP: skew explícito, relógio injetado, segredo no cofre, passo consumido atomicamente,
      replay/concorrência negam, erro redigido, rate-limit/admissão; `totp.*` verdes.
- [ ] WebAuthn: RP ID/origem do servidor, cerimônia single-use/TTL, `up`/`uv` persistidos,
      allowCredentials/userHandle restritos, discoverable por política, AAGUID/backup não eleva;
      `webauthn.*` verdes; conversão Signal API explicitamente adiada para A8.
- [ ] Recovery: 256 bits CSPRNG, Argon2id versionado/salt/pepper, tempo constante no adaptador,
      consumo atômico, revogação de sessões, não step-up default, redação; `recovery.*` verdes.
- [x] Hardening determinístico: contagem de KDF/operações, erro uniforme, admissão antes do KDF,
      backpressure/timeout/limites; `hardening.*` e `perf.argon2_backpressure` implementados no
      harness (`memory gate`, `BlockingRecoveryKdf`, teste de saturação antes do KDF); DDoS de
      borda não prometido.
- [ ] Feature matrix (`--each-feature`/powerset relevante) e `cargo package --list`/dry-run
      verdes; nenhum derivado/harness no pacote; publish order documentado; teste de remoção
      registrado.
- [ ] `verify --strict` 2×; docs/ADR/estado de homologação manual atualizados; rollback por
      adaptador descrito.
- [ ] Rollback: remover crate/feature/dependência/testes do adaptador; núcleo/outras fases
      continuam verdes 2×.

## 8. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Replay/concorrência em TOTP/WebAuthn/recovery | consumo atômico no store, stress determinístico, TTL/replay fixtures |
| Enumeração de conta por erro/tempo | erro público uniforme, dummy com mesmo custo lógico, contagem (não relógio) |
| RP ID/origem/allowCredentials do cliente | configuração do servidor; validação de cerimônia/UV/userHandle; testes negativos |
| KDF caro virar DoS | admissão/limite/fila/backpressure antes do KDF; orçamento/medição; DDoS volumétrico na borda |
| Segredo/PII em log/erro/golden | cofre/zeroize/`Debug` redigido, sentinelas, `secrets.absent` |
| Feature/adaptador vazar dependência no núcleo | crates separadas, `cargo tree -e features`, feature matrix e fixtures ui/ui-pass |
| Promessa de PQC/hardware sem prova | seam/ADR apenas; limites honestos em A11; entropia simétrica reavaliada |

**Rollback:** por adaptador, remover crate/feature/testes do workspace sem afetar `auth-auy`;
qualquer dependência que não passe no teste de remoção ou torne o núcleo não puro sai. A8 não
começa sem A7 verde 2× e sem evidência de que todos os gates de fator/hardening estão verdes ou
explicitamente bloqueando o aceite.
