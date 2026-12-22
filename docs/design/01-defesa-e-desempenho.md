# auth-auy — defesa e desempenho

> **Atualização (2026-12-22):** as provas locais e benchmarks foram implementados no workspace
> `0.1.0`; evidência manual/externa continua pendente. O texto abaixo preserva o desenho de origem;
> estado atual em [`../implementation/README.md`](../implementation/README.md) e
> [`../usage/`](../usage/README.md).

**Status: rascunho, não é contrato nem medição.** Não há crate, teste, golden, sidecar ou
implementação; nada abaixo foi executado. Norma: `MAIA-manifest/manifesto/` (03, 07, 15, 23, 28),
`project-guidelines/docs/` (03, 06, 09, 13, 14) e [`../../MODULE.md`](../../MODULE.md). Plano de
adesão: [`00-plano-maia.md`](00-plano-maia.md). Integração web/root: [`06`](06-integracao-web-e-empacotamento.md);
router: [`07`](07-consumo-do-router.md); recibos: [`05`](05-recibos-de-acao.md).

## 1. Ameaças e superfícies

- **Forja e poison de afirmação:** callback com `iss`, `aud`, `exp`, assinatura, `nonce`, `state` ou
  `kid` inválidos; `sub` de outro issuer; `amr`/selos do provedor usados como assurance.
- **Replay de fluxo:** reutilização de `state`, `nonce`, verifier PKCE, código OAuth, cerimônia
  WebAuthn ou challenge de fator; sessão antiga reidratada.
- **Injeção por linguagem:** claim, documento, prompt, descritor ou mensagem de modelo tentando
  escolher provedor, rota, destino, escopo, audiência ou permissão. Linguagem é dado; não existe
  ferramenta aberta nem destino escolhido pelo request.
- **Exposição de segredo/PII:** token, código, cookie, CPF, e-mail, subject cru ou payload em golden,
  `ctx`, log, dica de erro, URL, Referer ou telemetria.
- **Elevação de privilégio:** presença de `AuthSession`/cookie tratada como autoridade; `Assurance`
  inferida; `RiskEngine` devolvendo `Allow`; ausência de política liberando ação.
- **Negação de serviço:** entrada ilimitada, KDF/Argon2id/WebAuthn/OTP sem admissão, fila/backpressure
  ou limite por sujeito/origem/fator; DDoS volumétrico fica na borda.
- **Recibos:** payload adulterado, campo obrigatório ausente, encoding não canônico, algoritmo fora da
  allowlist, chave revogada, recibo reutilizado ou chave privada fora do KMS/HSM.
- **Agente:** usar a sessão humana como credencial; mandate/prompt vira autorização; confirmação
  consequente feita pelo próprio agente ([`02`](02-integracao-ia-profunda.md)).

## 2. Modelo STRIDE/LINDDUN

| Eixo | Ameaça | Mitigação (dono) | Prova proposta |
|---|---|---|---|
| Spoofing | cookie/sessão forjado, login CSRF, passkey de outro sujeito | cookie `__Host-` + rotação; state/nonce/PKCE; `allowCredentials` do sujeito ativo | `web.cookie_attributes_and_prefix`, `login.replay_is_rejected`, `webauthn.step_up_allowlist_active_user` |
| Tampering | claims/JWS/JWE receptor, `redirect_uri`/`returnTo`, recibo | validação OIDC/OAuth, allowlist de URI, canonicalização e assinatura | `login.issue_validation`, `login.redirect_uri_exact`, `receipt.tamper_detected` |
| Repudiation | falta de trilha de login/step-up/decisão | eventos pseudônimos e ids estáveis; recibo opcional com retenção declarada | `golden.no_raw_subject`, `events.auth_audit`, `receipt.trace` |
| Disclosure | PII/token em golden, log, URL, Referer, erro ou CSP report | redação antes da projeção, `no-store`, `no-referrer`, PII fora do contrato | `secrets.absent`, `login.no_code_in_log_or_referrer` |
| DoS | KDF/OTP/WebAuthn caro sem limite, callback em massa | admissão e limite antes do KDF, backpressure, timeout, rate-limit por sujeito/fator; DDoS na borda | `hardening.rejects_before_kdf`, `hardening.same_kdf_call_count` |
| Elevation | sessão vira `Permit`, assurance inferida, `amr` desconhecido eleva nível | `AuthzPolicy` obrigatória, default deny, `Assurance` com fonte, enums fechados | `authz.deny_by_default`, `assurance.never_inferred_from_session` |
| LINDDUN | linkabilidade/identificação por subject/e-mail/IP; retenção excessiva | pseudônimo por chave do root, minimização, sem IP/device por default, retenção declarada | `golden.no_raw_subject`, `risk.no_pii_in_projection`, `privacy.purpose_and_retention` |

A tabela é modelo de trabalho, não certificação. Cookies, CSP, TLS, UI, AT e desempenho de navegador
dependem de teste real e revisão humana; os detalhes de borda ficam em [`06`](06-integracao-web-e-empacotamento.md).

## 3. Fronteira de confiança

| Camada | Possui | Não possui / não autoriza |
|---|---|---|
| Núcleo `auth-auy` | tipos puros, `VerifiedIdentity`, `Assurance`, `AmrLedger`, `StepUpPolicy`, `SecondFactor`/`TokenVault`/`ReceiptIssuer` como portas, `AuthzPolicy` pura, erros e nomes de teste | protocolo OAuth/OIDC/JWT/JWKS/WebAuthn, HTTP, cookie, cifra/KDF, store, tela, política global de acesso ou dependência de `router-auy` |
| Adaptador/root | valida iss/aud/exp/assinatura/nonce/state/PKCE, consome estado de uso único, verifica challenge/RP ID/origem/UV, faz KDF, cifra refresh token, emite/limpa cookies e headers, redige PII | decidir acesso por conta própria, fabricar assurance a partir de header, escolher destino/URL/credencial pelo request, esconder erro sem código |
| Destino | `AuthzPolicy` por requisição, efeito consequente com confirmação, recibo/outbox quando exigido | confiar em `AuthSession`, `id_token`, presença de cookie ou texto de modelo; autorizar por middleware global |

Fronteira de dados: `iss`, `aud`, `exp`, assinatura, `amr` e `acr` são **dados** até o adaptador
validar; `id_token` nunca é autorização de API; `subject` é pseudônimo interno; CPF fica no adaptador
gov.br/consumidor, nunca em golden/`ctx`/log. O `router-auy` 0.5.0 recebe apenas decisões traduzidas
pelo root (`Authorizer::decide`, `Authorization`/`Grant`, `ConfirmationLedger`).

## 4. Invariantes e provas

As regras vivem em [`../../MODULE.md`](../../MODULE.md); os nomes de teste são compromissos de prova
ainda não executados:

| Invariante | Prova nomeada |
|---|---|
| `auth.verify.always` — OIDC valida `iss`/`aud`/`exp`/assinatura/`nonce`; OAuth-only valida `state`/PKCE e `/user`, sem fabricar `id_token` | `login.verified_identity_requires_valid_token` |
| `auth.flow.single_use` | `login.replay_is_rejected` |
| `auth.no_id_token_in_api` | `api.id_token_never_forwarded` |
| `auth.subject.pseudonymous` | `golden.no_raw_subject` |
| `auth.assurance.declared` | `assurance.explicit_per_provider` |
| `auth.no_crypto_owned` | `boundary.imports` |
| `auth.status.semantic` | `semantic.auth_states_exhaustive` |
| `auth.no_password_hostile_rules` | `auth.usable_credentials` |
| `auth.provider.policy_only` | `provider.config_only` |
| `auth.email.verified` | `identity.email_requires_verified_claim` |
| `auth.stepup.freshness`, `auth.stepup.fail_closed`, `auth.recovery.single_use` | `step_up.freshness_inclusive`, `step_up.auth_time_missing_fails_closed`, `recovery.single_use_atomic` |
| `auth.receipt.tamper_detected`, `auth.receipt.deterministic_id` | `receipt.tamper_detected`, `receipt.deterministic_id` |

## 5. Desempenho, resiliência e limites

- Orçamentos do módulo: `ctx --brief` ≤ 12.288 bytes, `ctx` < 1 s, `verify --strict` < 60 s, ≤ 5
  arquivos em `read_first`, duas execuções sem flake (`project-guidelines/docs/03-testes.md` §11;
  `MAIA-manifest/manifesto/15-medicao.md`).
- Núcleo puro: nenhuma rede, crypto, KDF, relógio, RNG ou filesystem; decisão em memória e em
  microssegundos; `Clock`/`IdGen` e stores injetados nas bordas. Sem alegação de ganho sem baseline.
- Adapter/root: admissão e limites de tamanho antes do parse/KDF; calibração explícita de Argon2id;
  timeout, fila limitada e backpressure; verificação dummy com o mesmo orçamento no sujeito
  inexistente; nenhum KDF em validação de sessão já autenticada.
- Callback/login: cadeia mínima de redirects, sem terceiros bloqueando, `no-store` e custo de
  sessão/token medido; métricas de UI/Web Vitals são referência do consumidor em
  [`06`](06-integracao-web-e-empacotamento.md) e não prometidas pelo crate.
- Falha de cofre, store, challenge ou policy fecha a operação com erro tipado; sem retry ilimitado,
  sem degradação silenciosa para `Permit`.

## 6. Gates e limites honestos

Nenhum gate específico deste crate está ativo. Valem os gates base do MAIA, `secrets.absent` quando
existir CLI/golden, e `semantic.contract`/`semantic.exhaustive`/`evidence.semantic` se a superfície de
login for produto. Gate novo só com sinal observável, erro acionável, população, linha de base,
ADR no mesmo diff e teste de remoção; se desligá-lo não muda diff/erro/custo, ele sai.

Não há implementação, compilação, teste, golden, medição, homologação de provedor/navegador nem
auditoria das bibliotecas upstream. A tese/MAIA prova forma, não correção de domínio, segurança real,
conformidade LGPD/gov.br ou acessibilidade de pessoas reais. CPF, assurance e certificado digital
exigem decisão humana; nenhuma afirmação de conformidade é feita aqui.
