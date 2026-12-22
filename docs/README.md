# auth-auy — mapa da documentação

> **Estado:** índice de proposta de desenho; não é contrato. A autoridade é
> [`../MODULE.md`](../MODULE.md) e, acima dele, `MAIA-manifest/manifesto/`.

## Duas frentes

| Frente | Entrega no núcleo | Entrega no adaptador/root |
|---|---|---|
| Autenticação e identidade verificada | `VerifiedIdentity`, `Assurance`, `AuthenticationMethod`, `AmrLedger`, `StepUpPolicy`, `SecondFactor`, `AccessContext`, `AuthzPolicy`, `Decision`, `TokenVault`, `SemanticNode` de sessão | Provedores OIDC/OAuth2, WebAuthn/TOTP/recovery, sessão/cookies, headers/CSRF, cofre, teto de custo e redação |
| Recibos de ação assinados | `ActionClaim`, `ReceiptBody`, `ReceiptId`, `ReceiptIssuer`, `ReceiptVerifier`, `SignedReceipt`/`VerifiedReceipt` | Canonicalização, hash/assinatura, key ring, outbox/ledger, retenção e âncora externa |

A delegação de agente, o mandate e a confirmação humana são extensão opcional da primeira frente
([`design/02`](design/02-integracao-ia-profunda.md)); MCP, loop de agente e PSP ficam fora.

## Ordem de leitura

1. [`../MODULE.md`](../MODULE.md) — manifesto único, contratos propostos, comandos e invariantes.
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
   `router-auy` 0.4.0 (`Authorizer`, `Grant`, `ConfirmationLedger`, cookies/CSRF) e na view
   `template-auy` 0.4.0/`html-auy` 0.4.0 para formulários, OTP/passkey e live region.
10. [`ref/00-panorama.md`](ref/00-panorama.md) — estudo de referências externas e proveniência
    ([`ref/SOURCES.md`](ref/SOURCES.md)); evidência não normativa, fixada por commits.

## Regras de leitura

- Nada aqui foi implementado, compilado, medido ou homologado; os "deve" são proposta até o diff
  com teste, golden, ADR e `verify`.
- `docs/ref/` é levantamento estático de fontes externas, não contrato; uma afirmação de runtime
  que dependa de navegador, provedor ou dispositivo é `manual pendente`.
- Mudança de contrato público, porta, costura, gate, feature ou evento exige ADR no mesmo diff;
  detalhes em `project-guidelines/docs/03-testes.md`, `04-documentacao.md` e `14-conformidade-maia.md`.
