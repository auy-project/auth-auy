# ADR-auth-025 — Recovery com step-up explícito coerente com o perfil

- **Status:** aceita
- **Data:** 2026-12-22
- **Escopo:** `auth-auy-recovery` e documentação de MFA/assurance

## Contexto

`RecoveryFactor::with_explicit_step_up` trocava o perfil declarado para
`FactorProfile::recovery_code_explicit_step_up()` (`Aal2`, elegível e MFA-equivalente), mas
`RecoveryFactor::verify` continuava devolvendo `FactorProofResult` com `Aal1`. Uma política de
step-up que exigisse `Aal2` emitia um desafio que nunca poderia ser satisfeito; o método público
era, na prática, enganoso. O default `recovery_code_default()` em `Aal1`/não elegível estava
correto e precisa permanecer assim.

## Decisão

1. `RecoveryFactor::new` mantém o perfil default: `Aal1`, não elegível a step-up e não
   MFA-equivalente.
2. `with_explicit_step_up` continua sendo o opt-in explícito do root, mas agora a prova
   resultante usa `self.profile.level()`: `Aal1` no default e `Aal2` quando o perfil explícito
   foi escolhido.
3. O KDF Argon2id, o consumo one-shot do verifier/desafio, o hardening gate e o retorno uniforme
   não mudam. O código de recuperação continua sendo prova de uso único; não vira fator
   resistente a phishing nem eleva `Aal3`.
4. O root só deve chamar `with_explicit_step_up` com decisão de política registrada. Sem o
   opt-in, `StepUpPolicy` rejeita recovery como fator elegível e a prova continua `Aal1`.
5. Testes: `recovery_explicit_step_up_returns_declared_aal2` prova que o opt-in devolve `Aal2`;
   os testes default continuam provando `Aal1` e não elegibilidade.

## Consequências

- Perfil e prova deixam de divergir; uma política que aceita recovery explicitamente e exige
  `Aal2` agora é satisfazível, com a semântica de segurança claramente opt-in.
- O default seguro não muda: nenhum deployment aceita recovery em step-up por acidente.
- A documentação de `docs/usage/03` e `docs/usage/08` deixa de instruir que o opt-in não altera
  o nível; passa a exigir decisão explícita e alertar que recovery não é phishing-resistant.
- Nenhuma dependência, feature ou porta nova.
