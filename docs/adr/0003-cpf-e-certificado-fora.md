# ADR-auth-003: CPF e certificado digital fora do contrato

- **Status:** aceita (A0/A8)

## Decisão

CPF, documento, certificado X.509/CMS/mTLS e validação ICP-Brasil não existem em `auth-auy`.
gov.br é provedor de identidade via OIDC/OAuth conforme política e mapeia selos/`amr` sem CPF no
contrato. Certificado digital nativo permanece adiado pelo gatilho de `docs/design/03` §4; a
abertura futura exige ADR própria, invariante e teste de PRNG/cripto.

## Consequências

Nenhum tipo ou campo de CPF/documento/certificado é exportado. Projeções e erros usam somente
referências opacas (`EvidenceRef`, `SubjectId`).
