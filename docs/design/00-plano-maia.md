# auth-auy — plano MAIA

> **Atualização (2026-12-22):** o desenho foi implementado no workspace `0.1.0` e verificado
> localmente por `./tools/verify.sh --strict`; a publicação e o aceite manual/externo continuam
> pendentes. Este documento preserva o estado de origem como registro histórico; estado atual em
> [`../design/09-plano-executado.md`](../design/09-plano-executado.md), [`../usage/README.md`](../usage/README.md)
> e [`../../MODULE.md`](../../MODULE.md).

**Status: rascunho, não é contrato nem medição.** O nome AIOA foi aposentado; onde houver histórico ou
material antigo, leia MAIA (`project-guidelines/docs/14-conformidade-maia.md`). Norma:
`MAIA-manifest/manifesto/` (03, 04, 07, 15, 19, 28), `project-guidelines/docs/` (03, 04, 06, 09, 13, 14, 16)
e [`MODULE.md`](../../MODULE.md); em divergência, o manifesto do módulo prevalece.

> **Superfícies consumidas:** `router-auy` 0.5.0, `template-auy` 0.5.0 e `html-auy` 0.4.0 são
> implementações de referência já verificadas por seus gates; o crate `auth-auy` continua proposta.

## 1. Estado atual

O diretório contém `MODULE.md`, `README.md`, `docs/design/00`–`07`, `docs/ref` de estudo e este plano.
Não há crate, `Cargo.toml`, `src`, contrato compilável, caso de uso, teste, adaptador, golden, sidecar,
ADR, gate executado nem versão publicada. `MODULE.md` já declara `id: auth`, `token: identity`,
`owner: auy-auth`, `adoption: critical`, contratos propostos, comandos e invariantes; `read_first`
nomeia `auth.contract`, `login.rs`, `login.test` e `assurance.rs`, que ainda não existem. Portanto
**ainda não é um módulo verificável do MAIA**: é uma proposta de desenho. Não há tag de versão.

**Superfícies já implementadas que o root pode consumir:** `router-auy` 0.5.0 (registry fechado,
`Authorizer::decide`, `Grant`, `ConfirmationLedger`, `CsrfConfig` e erros de auth estáveis),
`template-auy` 0.5.0 (`view!`, `FieldState` tipado para autenticação, `Field::input` e
`ShellData::status_id`) e `html-auy` 0.4.0 (`Field`, `Autocomplete`, `InputMode`, `EnterKeyHint`,
`Autocapitalize`, `Autocorrect`, `audit` com `autofocus_unique` e região viva `status`). Eles
continuam externos ao `auth-auy`: a view não abre sessão, não valida credencial, não decide MFA e
não emite cookies/CSRF; o root/adaptador faz a ponte.

## 2. Escopo: duas frentes

1. **Autenticação e identidade verificada.** Provedores são política e configuração no adaptador
   (Google/Gmail, Apple, GitHub OAuth-only, Discord); o núcleo possui `VerifiedIdentity`,
   `Assurance`, `AuthenticationMethod`, `AmrLedger`, `StepUpPolicy`, `SecondFactor` como porta,
   `RiskAssessment` que só eleva exigência, `AccessContext`/`AccessRequest`, `AuthzPolicy` por
   requisição, `Decision` fechada, `TokenVault` como porta e estados semânticos da sessão.
   Delegação/mandate de agente é extensão opcional ([`02`](02-integracao-ia-profunda.md)).
2. **Recibos de ação assinados.** `ActionClaim`/`ReceiptBody` canônico e opcional, `ReceiptIssuer`/
   `ReceiptVerifier` como portas puras e adaptador separado `auth-auy-receipts`; `ReceiptId` derivado
   do corpo canônico, `SHA-256` como perfil default, `BLAKE3` opt-in, `Ed25519` baseline e PQC como
   extensão futura ([`05`](05-recibos-de-acao.md)). Não é assinatura pessoal ou qualificada do usuário.

**Fora do núcleo:** OAuth/OIDC/JWT/JWKS/HTTP/criptografia, KDF, TOTP/WebAuthn, X.509/CMS/mTLS,
cookies, sessão efetiva, headers, redirects, UI, banco, motores de autorização (Cedar/OpenFGA/OPA/
Casbin), MCP, loop de agente, PSP e emissão de recibo no handler. Esses pertencem ao adaptador, ao
composition root ou ao destino; a divisão está em [`06`](06-integracao-web-e-empacotamento.md),
[`07`](07-consumo-do-router.md) e nos desenhos temáticos.

## 3. Como o desenho se alinha ao MAIA e ao `project-guidelines`

| Regra | Aplicação neste módulo |
|---|---|
| Manifesto único | `MODULE.md` é o único front matter; `README` e `docs/README` só resumem e linkam; `docs/` não tem front matter. |
| Fronteira e ownership | Um dono (`auy-auth`), um token (`identity`), fronteira de identidade verificada + política por requisição; sem `security.*`/`a11y.capabilities` e sem projeção acessível paralela. |
| Adoção | `adoption: critical` (C3); rebaixar exige ADR ligada ao diff. |
| Invariantes | Cada regra de `MODULE.md` nomeia teste; novas regras entram com prova e teste de remoção de gate. A regra de verificação distingue OIDC de OAuth-only. |
| Contrato e erro | Envelope `code/message/reproduce/hint?/retryable?`; `stdout` é dado, `stderr` é log; sem segredo/PII na dica; opções válidas e exit codes do MAIA. |
| Semântica | `SemanticNode` é a base de `semantic/json/summary/trace/voice/cli`; estados `locked`, `expiring`, `expired`, `recovery-available`, `logged-out` com `lang` e alternativa. |
| Compilação e determinismo | Omissão/inferência perigosa falha por tipo, campo privado, newtype, trait selada ou construtor sem `Default`; `Clock`, RNG e ids entram por porta; saída canônica. |
| Rust e supressão | Núcleo proposto `no_std + alloc`, sem `unsafe`; sem `unwrap`/`expect`/`panic`/índice/cast em biblioteca; lints do workspace; features aditivas. |
| Dependência mínima | Núcleo sem crypto, HTTP, runtime, KDF ou framework; adaptadores opcionais em crates separados, `default = []`; `trybuild` só como dev-dependency. |
| Orçamentos | `ctx --brief` ≤ 12.288 bytes, `ctx` < 1 s, `verify --strict` < 60 s, ≤ 5 arquivos em `read_first`, duas execuções sem flake; documentos ≤ 500 linhas. |
| Gates e decisões | `verify` é o único sinal de pronto; 14 gates base e condicionais do MAIA, mais `secrets.absent` quando houver CLI/golden; ADR no mesmo diff quando o gatilho disparar. |
| Documentação e evidência | Sem afirmação de segurança/desempenho sem medição; estudos em `docs/ref` são evidência não normativa; links e derivados não são editados à mão. |

## 4. Antes do primeiro crate

1. **Estrutura e manifesto:** criar o crate com `adoption: critical`, contendo os cinco arquivos de
   `read_first` (ou ajustar o layout por ADR, se o orçamento de cinco arquivos não couber com cofre e
   recibos). O `read_first` atual é alvo do primeiro diff, não arquivo existente.
2. **ADRs mínimas no diff:** pseudônimo de subject (`ADR-auth-002`), CPF fora do contrato
   (`003`), `TokenVault` e chave no root (`004`), ligação `state`/`nonce`/PKCE (`006`), integração
   web no root (`014`), `no_std`/futures boxed (`015`) e workspace/features (`016`); schema,
   canonicalização e suíte do recibo têm decisão própria antes de qualquer adaptador.
3. **Provas primeiro:** escrever os testes vermelhos nomeados no `MODULE.md` (`login.replay_is_rejected`,
   `api.id_token_never_forwarded`, etc.), fixtures `tests/ui` + `tests/ui-pass` para garantias de
   compilação e golden/sidecar gerados por comando; nenhum golden editado à mão.
4. **Dependências fixadas:** versões e commits de `openidconnect`, `oauth2`, `axum-login`,
   `tower-sessions`, `axum-extra`, `totp-rs`, `webauthn-rs`, `sha2`, `ed25519-dalek` e `blake3` só
   entram com pinagem, licença/deny e revisão; corrigir achados de segurança na origem, nunca
   silenciar por lint.

## 5. Limites e próximo comando

Nenhum item deste documento foi compilado, executado, medido ou homologado. A correção de bibliotecas
upstream, o comportamento real de navegadores/provedores (cookies, `SameSite`, `kid` da Apple),
a equivalência de `Assurance` com selos declarados/NIST/eIDAS, LGPD/CPF e certificado ICP-Brasil exigem
decisão humana e validação externa. Sem medição, não há alegação de desempenho nem de segurança.

**Próximo comando:** `cargo run -p auy -- ctx module=auth --brief` (deve falhar enquanto o crate e
`read_first` não existirem). Só depois: teste vermelho, ADR no mesmo diff, implementação mínima e
`cargo run -p auy -- verify module=auth --strict` duas vezes seguidas. Sem CLI `auy` disponível,
o desenho não vira verde: registrar `not_measured` e o dono do próximo passo.
