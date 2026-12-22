# ADR-auth-012: certificado digital adiado

- **Status:** aceita (A0/A9)

## Decisão

Não implementar X.509, CMS, mTLS nem validação de certificado ICP-Brasil neste ciclo. O fluxo
current para quem tem certificado é gov.br; a abertura de certificado nativo exige novo gatilho em
`docs/design/03` §4, ADR, invariante própria, vetores e revisão de criptografia.

## Consequências

Nenhum crate ou dependência de certificado entra no lockfile. A evidência de homologação de
certificado permanece `deferred`, nunca `pass`.
