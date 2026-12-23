# ADR-auth-012: certificado digital adiado

- **Status:** aceita (A0/A9)

## Decisão

Não implementar X.509, CMS, mTLS nem validação de certificado ICP-Brasil neste ciclo. O provedor
OIDC público anterior foi removido do contrato e do harness de referência; não há provedor público
substituto. A abertura de certificado exige nova ADR, gatilho em `docs/design/03` §4, requisitos de
certificado e disponibilidade em
[`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md),
invariante própria, vetores e revisão de criptografia.

## Consequências

Nenhum crate ou dependência de certificado entra no lockfile. A evidência de homologação de
certificado permanece `deferred`, nunca `pass`.
