# auth-auy — mapa da documentação

> **Estado:** release `0.1.0` (primeira publicação); evidência humana/externa em `manual
> pendente`. Este índice não é contrato: a autoridade é [`../MODULE.md`](../MODULE.md) e, acima
> dele, `MAIA-manifest/manifesto/`. Limites humanos/externos em
> [`ops/aceite-release-e-manual.md`](ops/aceite-release-e-manual.md).

## Comece por

1. [`../MODULE.md`](../MODULE.md) — contrato, tipos públicos, comandos e invariantes.
2. [`../USAGE.md`](../USAGE.md) — instalação, features e caminho rápido; guia completo em
   [`usage/README.md`](usage/README.md).
3. [`design/README.md`](design/README.md) — desenho de origem e plano executado.
4. [`adr/README.md`](adr/README.md) — decisões datadas e gatilhos de reavaliação.
5. [`ops/README.md`](ops/README.md) — aceite, release e evidência manual.
6. [`../CHANGELOG.md`](../CHANGELOG.md) — o que mudou para quem usa.

## Áreas

| Área | Mapa | Papel | Estado |
|---|---|---|---|
| Uso por tarefa | [`usage/README.md`](usage/README.md) | guias operacionais `00`–`10` | vigente |
| Desenho e plano | [`design/README.md`](design/README.md) | desenho de origem e plano executado | histórico datado + executado |
| Decisões | [`adr/README.md`](adr/README.md) | ADRs 002–029 | aceitas |
| Operação e release | [`ops/README.md`](ops/README.md) | aceite e limites externos | manual pendente |
| Evidência | [`evidence/README.md`](evidence/README.md) | medições, benchmarks e limites | medido/local |
| Referências | [`ref/README.md`](ref/README.md) | fontes externas fixadas | não normativo |
| Agentes | [`../SKILL.md`](../SKILL.md), [`../llms.txt`](../llms.txt), [`../llms-full.txt`](../llms-full.txt) | material auxiliar derivado | derivado |

## Regras de leitura

- `design/` preserva o desenho de origem com atualização datada; o plano executado e os critérios
  por fase ficam nos documentos `09`–`23` e em [`ops/aceite-release-e-manual.md`](ops/aceite-release-e-manual.md).
- O que depende de humano/externo (navegador, AT, provedores reais, WebAuthn/TOTP reais, LGPD,
  Sonar, publicação) continua `pending`/`not_run`, nunca promovido a verde por documentação.
- `ref/` é levantamento estático de fontes externas, não contrato; afirmação de runtime que
  dependa de navegador, provedor ou dispositivo é `manual pendente`.
- Mudança de contrato público, porta, costura, gate, feature ou evento exige ADR no mesmo diff;
  detalhes em `project-guidelines/docs/03-testes.md`, `04-documentacao.md` e `14-conformidade-maia.md`.
