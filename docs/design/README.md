# auth-auy — desenho e plano executado

Mapa dos documentos de desenho. Os `00`–`08` preservam o desenho de origem com atualização
datada; os `09`–`23` registram o plano executado e as melhorias do candidato `0.1.0`. Em
conflito, valem `MODULE.md`, rustdoc e testes verdes.

## Desenho

| Documento | Assunto |
|---|---|
| [00 — Plano MAIA](00-plano-maia.md) | escopo, duas frentes, adesão ao MAIA e lacunas |
| [01 — Defesa e desempenho](01-defesa-e-desempenho.md) | ameaças, fronteiras, desempenho e provas |
| [02 — Integração com IA](02-integracao-ia-profunda.md) | autoridade de agente, delegação, mandate e confirmação humana |
| [03 — Provedores e meios](03-provedores-e-meios.md) | provedores como política, OIDC/OAuth2, PKCE e identidade |
| [04 — MFA e assurance](04-mfa-assurance-e-liberacao.md) | assurance, step-up, MFA, risco, autorização e liberação |
| [05 — Recibos de ação](05-recibos-de-acao.md) | recibo canônico, hashes, assinatura e limites |
| [06 — Integração web](06-integracao-web-e-empacotamento.md) | root/harness, navegador, cookies, CSRF, headers e UI |
| [07 — Consumo do router](07-consumo-do-router.md) | `router-auy 0.5.0`, `template-auy 0.5.0`, `html-auy 0.4.0` |
| [08 — Certificado digital ICP-Brasil](08-certificado-digital-icp-e-disponibilidade.md) | requisitos pendentes e disponibilidade |

## Plano executado

| Documento | Assunto |
|---|---|
| [09 — Plano executado](09-plano-executado.md) | visão das fases A-1…A9, melhorias e critérios de pronto |
| [10 — Rigor e gates](10-rigor-e-gates.md) | workspace, lints, MSRV, supply chain, CI e verificação |
| [11 — Contrato e tipos](11-contrato-e-tipos.md) | contrato puro, tipos opacos, erros, `SemanticNode` e `tests/ui` |
| [12 — Provedores e login](12-provedores-e-login.md) | provedores, login OIDC/OAuth-only, identidade e pseudônimo |
| [13 — MFA e hardening](13-mfa-assurance-hardening.md) | assurance, `AmrLedger`, step-up, recovery e hardening |
| [14 — Risco e autorização](14-risco-e-autorizacao.md) | risco, consistência, `AccessRequest`, `AuthzPolicy` e `Decision` |
| [15 — Agente e mandato](15-agente-mandato-e-confirmacao.md) | delegação, mandate e confirmação humana |
| [16 — Recibos de ação](16-recibos-de-acao.md) | recibo no núcleo e adaptador `auth-auy-receipts` |
| [17 — Adaptadores e features](17-adaptadores-e-features.md) | TOTP, WebAuthn, recovery, fachada e empacotamento |
| [18 — Integração web](18-integracao-web-router-e-template.md) | harness/root, router, template, HTML e provedores |
| [19 — Sequência e DoD](19-sequencia-e-dod.md) | ordem operacional, entradas, provas e critérios por fase |
| [20 — Provas adversariais](20-provas-adversariais-e-remocao.md) | matriz de ameaças, provas negativas, fuzz e remoção de gates |
| [21 — Engine ergonômico](21-camada-ergonomica-engine.md) | `AuthEngine`, `SessionStore`, `std` em memória e fachada |
| [22 — QR TOTP estilizado](22-qr-totp-estilizado.md) | feature `qr`, SVG, logo e política de segredo |
| [23 — RBAC e router](23-rbac-e-adaptador-router.md) | `auth-auy-rbac`, `auth-auy-router`, `AccessTable` e `HttpAuthorizer` |

Documentos operacionais ficam em [`../ops/README.md`](../ops/README.md); decisões datadas em
[`../adr/README.md`](../adr/README.md); uso em [`../usage/README.md`](../usage/README.md).
