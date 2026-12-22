# ADR-auth-002: subject pseudônimo e ausência de PII no contrato

- **Status:** aceita (A0/A1)

## Decisão

`SubjectId` é um identificador opaco derivado pelo adaptador/root a partir do subject do provedor
com chave/segredo fora do núcleo. O valor bruto do provedor, e-mail e CPF nunca entram em
`SubjectId`, `Debug`, `Display`, erro, golden, `ctx` ou log. `VerifiedEmail` só nasce de evidência
`email_verified` verdadeira, tem `Debug` redigido e não é identidade. Gmail é domínio da conta
Google, não provedor; Apple relay continua e-mail.

## Consequências

Fixtures `golden.no_raw_subject` e `identity.email_requires_verified_claim` usam sentinelas e
verificam ausência byte a byte. `Display` de `SubjectId` nunca mostra o valor bruto.
