# ADR-auth-003: CPF e certificado digital fora do contrato

- **Status:** aceita (A0/A8)

## Decisão

CPF, documento, certificado X.509/CMS/mTLS e validação ICP-Brasil não existem em `auth-auy`.
Não há provedor público de identidade baseado em selos no contrato; o provedor OIDC público
anterior foi removido. Certificado digital permanece fora do contrato e adiado por
`docs/design/03` §4 e [`docs/design/08`](../design/08-certificado-digital-icp-e-disponibilidade.md);
a abertura futura exige ADR própria, invariante e teste de PRNG/cripto.

## Consequências

Nenhum tipo ou campo de CPF/documento/certificado é exportado. Projeções e erros usam somente
referências opacas (`EvidenceRef`, `SubjectId`).
