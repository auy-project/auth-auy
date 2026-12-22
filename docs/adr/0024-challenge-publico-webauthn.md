# ADR-auth-024 — Apresentação pública de desafio e WebAuthn no `AuthEngine`

- **Status:** aceita
- **Data:** 2026-12-22
- **Escopo:** `auth-auy`, `auth-auy-webauthn`

## Contexto

A revisão final de usabilidade encontrou uma lacuna entre o contrato de `SecondFactor` e o
`AuthEngine`: `StepUpAction::Challenge` entregava apenas `ChallengeOffer`
(handle/método/propósito/expiração), enquanto o WebAuthn precisa de `options_json` para o
navegador chamar `navigator.credentials.get`. O `WebauthnFactor::begin` chamava
`begin_authentication`, criava a cerimônia e descartava o JSON. O root contornava chamando
`begin_authentication` de novo, o que criava uma segunda cerimônia e deixava a primeira órfã.

## Decisão

1. Adicionar ao núcleo `ChallengePresentation`, um newtype opaco de apresentação pública com
   `try_new(&str)` (`1..=65.536` bytes), `as_str()` e `Debug` redigido. Não é segredo nem prova;
   o root entrega o valor ao cliente, sem log/telemetria/erro.
2. Manter `ChallengeOffer::try_new` compatível (sem apresentação) e acrescentar
   `with_presentation(ChallengePresentation)` e `presentation()`. O campo continua privado e
   `ChallengeOffer` permanece a única oferta entregue pelo engine.
3. `WebauthnFactor::begin_authentication` e `begin_registration` serializam as opções e as
   colocam na oferta via `ChallengePresentation`; `WebauthnChallenge::options_json()` continua
   sendo o acesso direto para quem usa o adaptador sem engine. `SecondFactor::begin` devolve a
   oferta com apresentação e `AuthEngine` a preserva em `StepUpAction::Challenge { offer }`.
4. O contrato continua sem protocolo: o núcleo só carrega dados públicos opacos; WebAuthn é
   quem decide o conteúdo. O trait `SecondFactor` não ganha método novo.
5. Testes: `engine.rs` prova que `StepUpAction::Challenge` preserva a apresentação;
   `auth-auy-webauthn` prova que a oferta de `begin_registration` contém `options_json` idêntico
   ao acessador direto; `tests/ui-pass/trusted_constructors.rs` cobre a apresentação pública.

## Consequências

- O fluxo de step-up WebAuthn com `AuthEngine::require_step_up` passa a ser suficiente: o root
  lê `offer.presentation()` (JSON de opções), pede a credencial e monta
  `StepUpProof::from_offer`. Não há cerimônia duplicada nem handle sem opções.
- Adaptadores existentes que não precisam de apresentação continuam usando
  `ChallengeOffer::try_new` sem mudança; fatores customizados podem adotar
  `with_presentation`.
- `ChallengePresentation` não substitui `WebauthnChallenge::options_json` e não contém chave,
  segredo ou prova; logar o conteúdo continua proibido.
- Custo: um campo opcional e um tipo público novos no contrato; nenhuma dependência nova e
  nenhum conhecimento de WebAuthn no núcleo.
