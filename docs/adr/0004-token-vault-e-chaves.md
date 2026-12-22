# ADR-auth-004: `TokenVault` e chaves no root

- **Status:** aceita (A0/A8)

## Decisão

O núcleo define apenas a porta `TokenVault` e o tipo transitório `SecretBytes` (com `Debug`
redigido). Armazenamento cifrado, KMS/HSM, rotação, pepper, chaves privadas de assinatura e
revogação ficam no adaptador/root. Tokens (`access_token`, `refresh_token`, `id_token`) nunca são
colocados no cliente nem em `SessionView`; `id_token` nunca autoriza API.

## Consequências

O harness usa cofre em memória com segredo injetado e prova que validação de sessão já autenticada
não executa KDF. Chave privada de recibo nunca é exposta em `Debug`, erro ou golden.
