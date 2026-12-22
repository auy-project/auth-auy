# auth-auy — mapa da documentação

> **Estado:** workspace `0.1.0` implementado e verificado localmente; não publicado. Este
> índice não é contrato: a autoridade é [`../MODULE.md`](../MODULE.md) e, acima dele,
> `MAIA-manifest/manifesto/`. Prova local: `./tools/verify.sh --strict` 2×; limites humanos em
> [`implementation/11-aceite-release-e-manual.md`](implementation/11-aceite-release-e-manual.md).

## Duas frentes

| Frente | Entrega no núcleo | Entrega no adaptador/root |
|---|---|---|
| Autenticação e identidade verificada | `VerifiedIdentity`, `Assurance`, `AuthenticationMethod`, `AmrLedger`, `StepUpPolicy`, `SecondFactor`, `AccessContext`, `AuthzPolicy`, `Decision`, `TokenVault`, `SemanticNode` de sessão; `AuthEngine`/`SessionStore` (com época e `invalidate_subject`), `CredentialReset` e `ManualRecoveryEngine` | Provedores OIDC/OAuth2, WebAuthn/TOTP/recovery/senha (`auth-auy-password`), sessão/cookies, headers/CSRF, cofre, teto de custo e redação; store durável no root |
| Recibos de ação assinados | `ActionClaim`, `ReceiptBody`, `ReceiptId`, `ReceiptIssuer`, `ReceiptVerifier`, `SignedReceipt`/`VerifiedReceipt` | Canonicalização, hash/assinatura, key ring, outbox/ledger, retenção e âncora externa |

A delegação de agente, o mandate e a confirmação humana são extensão opcional da primeira frente
([`design/02`](design/02-integracao-ia-profunda.md)); MCP, loop de agente e PSP ficam fora.

## Ordem de leitura

1. [`../MODULE.md`](../MODULE.md) — manifesto único, contratos públicos, comandos e invariantes.
2. [`design/00-plano-maia.md`](design/00-plano-maia.md) — estado real, escopo das duas frentes,
   adesão ao MAIA/project-guidelines, lacunas e próximo comando.
3. [`design/01-defesa-e-desempenho.md`](design/01-defesa-e-desempenho.md) — ameaça, fronteira,
   desempenho e provas propostas.
4. [`design/02-integracao-ia-profunda.md`](design/02-integracao-ia-profunda.md) — autoridade de agente,
   delegado/mandate e confirmação humana (extensão opcional).
5. [`design/03-provedores-e-meios.md`](design/03-provedores-e-meios.md) — provedores como política,
   PKCE/OIDC, validação de tokens e adiamento de certificado digital.
6. [`design/04-mfa-assurance-e-liberacao.md`](design/04-mfa-assurance-e-liberacao.md) — MFA opcional,
   assurance, step-up por frescor, recuperação, risco e `AuthzPolicy`.
7. [`design/05-recibos-de-acao.md`](design/05-recibos-de-acao.md) — recibo assinado canônico, SHA-256
   default/BLAKE3 opt-in, Ed25519/PQC futura, verificação offline e limites.
8. [`design/06-integracao-web-e-empacotamento.md`](design/06-integracao-web-e-empacotamento.md) —
   baseline de root/navegador (cookies, CSRF, headers, UI acessível, performance) e empacotamento.
9. [`design/07-consumo-do-router.md`](design/07-consumo-do-router.md) — encaixe concreto no
   `router-auy` 0.5.0 (`Authorizer`, `Grant`, `ConfirmationLedger`, cookies/CSRF) e na view
   `template-auy` 0.5.0/`html-auy` 0.4.0 para formulários, OTP/passkey e live region.
10. [`ref/00-panorama.md`](ref/00-panorama.md) — estudo de referências externas e proveniência
    ([`ref/SOURCES.md`](ref/SOURCES.md)); evidência não normativa, fixada por commits.
11. [`implementation/README.md`](implementation/README.md) — plano executado A-1…A9, passos,
    provas negativas/gates e DoD verificável; parte operacional, não substitui este desenho nem
    `MODULE.md`.
12. [`../USAGE.md`](../USAGE.md) e [`usage/README.md`](usage/README.md) — caminho rápido com
    `AuthEngine` (sessão/autorização/step-up), guia por tarefa e índices de integração.
13. [`../SKILL.md`](../SKILL.md), [`../llms.txt`](../llms.txt) e [`../llms-full.txt`](../llms-full.txt)
    — derivados para agentes; em conflito, `MODULE.md` e rustdoc vencem.

## Guias operacionais (`docs/usage/`)

A wiki responde “como eu faço isto?” para a API implementada, sem substituir o contrato; o que
depende de humano/externo fica marcado `manual pendente`:

| Guia | Conteúdo |
|---|---|
| [`usage/README`](usage/README.md) | índice, ordem recomendada e comandos de prova por objetivo |
| [`usage/00`](usage/00-instalacao-e-features.md) | visão, instalação, matriz de features e limites |
| [`usage/01`](usage/01-engine-sessao-autorizacao.md) | `AuthEngine`, `SessionStore`, autorização e revogação |
| [`usage/02`](usage/02-login-e-identidade.md) | `AuthFlow`, OIDC/OAuth, provedores e identidade verificada |
| [`usage/03`](usage/03-mfa-assurance-step-up.md) | MFA/step-up, TOTP/QR, recovery e WebAuthn |
| [`usage/04`](usage/04-hardening-kdf-telemetria.md) | hardening antes de KDF, executor bloqueante e telemetria |
| [`usage/05`](usage/05-risco-autorizacao-delegacao.md) | risco, `AuthzPolicy`, delegação, mandato e confirmação |
| [`usage/06`](usage/06-recibos-de-acao.md) | recibos de ação, SHA-256/BLAKE3, Ed25519, key ring e outbox |
| [`usage/07`](usage/07-integracao-web-router-template.md) | ponte com router/template/html, cookies, CSRF, headers e UI |
| [`usage/08`](usage/08-operacao-diagnostico-producao.md) | erros, diagnóstico, desempenho e checklist de produção |
| [`usage/09`](usage/09-recuperacao-e-ciclo-de-vida.md) | senha local, reset por token, rotação/remoção de fatores, época de sessão e recuperação manual confiada |

## Regras de leitura

- `design/` preserva o desenho de origem; `implementation/` registra o plano executado e a
  evidência local. Onde o desenho divergir do código, valem `MODULE.md`, rustdoc e testes verdes.
- `implementation/` não cria contrato paralelo: em divergência, `MODULE.md` e o manifesto prevalecem.
- O que depende de humano/externo (navegador, AT, provedores reais, WebAuthn/TOTP reais, LGPD,
  Sonar, publicação) continua `pending`/`not_run`, nunca promovido a verde por documentação.
- `docs/ref/` é levantamento estático de fontes externas, não contrato; uma afirmação de runtime
  que dependa de navegador, provedor ou dispositivo é `manual pendente`.
- Decisões de telemetria opt-in, `HardeningGate`, KDF bloqueante e benchmarks estão em
  [`adr/0021-observabilidade-hardening-e-benchmarks.md`](adr/0021-observabilidade-hardening-e-benchmarks.md);
  a camada `AuthEngine`/`SessionStore`/`std` e a exigência de política no builder estão em
  [`adr/0022-engine-ergonomico-sessao-memoria.md`](adr/0022-engine-ergonomico-sessao-memoria.md);
  a feature `qr` do TOTP e a escolha de `qr-code-styling` estão em
  [`adr/0023-qr-code-totp-estilizado.md`](adr/0023-qr-code-totp-estilizado.md);
  a apresentação pública de desafio/WebAuthn está em
  [`adr/0024-challenge-publico-webauthn.md`](adr/0024-challenge-publico-webauthn.md);
  o step-up explícito de recovery em
  [`adr/0025-recovery-step-up-explicito.md`](adr/0025-recovery-step-up-explicito.md);
  e `AuthFlow` OIDC/OAuth-only em
  [`adr/0026-authflow-oauth-only-sem-nonce.md`](adr/0026-authflow-oauth-only-sem-nonce.md);
  época de sessão, senha local, ciclo de vida de fatores e recuperação manual confiada em
  [`adr/0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md`](adr/0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md);
  medições em [`evidence/`](evidence/).
- Mudança de contrato público, porta, costura, gate, feature ou evento exige ADR no mesmo diff;
  detalhes em `project-guidelines/docs/03-testes.md`, `04-documentacao.md` e `14-conformidade-maia.md`.
