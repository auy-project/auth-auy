# Certificado digital ICP-Brasil e disponibilidade: requisitos pendentes

> **Estado:** requisitos e lacunas; **não implementado**. O provedor OIDC público anterior foi
> removido do contrato e do harness de referência; não existe substituto ativo para autenticação
> por certificado. **Norma:** [`../../MODULE.md`](../../MODULE.md), `ADR-auth-003`,
> `ADR-auth-012` e `project-guidelines/docs/11-publicacao-semver.md`. Em divergência, `MODULE.md`
> prevalece. **Relacionado:** [`03-provedores-e-meios.md`](03-provedores-e-meios.md),
> [`04-mfa-assurance-e-liberacao.md`](04-mfa-assurance-e-liberacao.md) e
> [`../ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md).

## 1. Estado atual e escopo

Hoje `ProviderKind::ALL` contém somente `Local`, `Google`, `Apple`, `GitHub`, `Discord` e
`Unknown`. Não há tipo público de certificado, fluxo mTLS, validação de cadeia, revogação ou
adaptador de certificado; o núcleo continua sem criptografia, X.509, ASN.1, CMS, HTTP ou TLS.
Este documento registra o que falta antes de qualquer implementação e o que precisa estar
comprovado para disponibilizar o fluxo com segurança.

Fora de escopo nesta frente:

- assinatura digital de documentos, CMS/PKCS#7, assinatura qualificada ou valor jurídico;
- upload de PKCS#12/arquivo A1 para o servidor e custódia de chave privada;
- implementação própria de ASN.1/X.509/CRL/OCSP ou de primitiva criptográfica;
- autenticação por certificado como único meio de acesso;
- promessa de `Aal3` baseada apenas no perfil A3 do certificado.

## 2. O que falta — lacunas por área

| Área | Falta | Critério mínimo para iniciar |
|---|---|---|
| Governança | ADR nova substituindo `ADR-auth-012` e ajustando `ADR-auth-003`; dono de PKI/revogação e responsável de produto nomeados | ADR aceita por humano antes de contrato ou dependência |
| Consumidor | Caso real fora de provedor público OIDC; rotas e população definidas; decisão e-CPF versus e-CNPJ | Escopo escrito, incluindo quem pode entrar e o que perde acesso |
| Núcleo | `ProviderKind::IcpBrasil` (ou decisão equivalente), `FlowCapability::Certificate`, `AuthenticationMethod::Certificate` e regras de política | Contrato puro, sem dependência de X.509/TLS, com testes e goldens |
| Fluxo | Fluxo de login diferente de `AuthFlow` OIDC/OAuth; prova de posse, expiração, single-use e binding à sessão | Nenhum atalho para criar `VerifiedIdentity`; replay negado |
| Transporte | mTLS terminado pelo root ou por proxy confiável; extração da cadeia do peer; remoção de headers de cliente | Teste de spoofing de header e de ausência de certificado falhando fechado |
| Adaptador | Crate opcional separado, por exemplo `auth-auy-icp`, com `default = []` | Fora do `auth-auy`; dependência aprovada por ADR de supply chain |
| Biblioteca | Escolha entre pilha Rust validada e `openssl`/binding, com licença, MSRV e auditoria aceitas | Spike comparando validação de cadeia, CRL/OCSP, falhas e empacotamento |
| Confiança | Trust anchors oficiais, certificados intermediários, política de A1/A3, matriz de OIDs e processo de atualização | Raízes e intermediários versionados, com dono e rotação documentados |
| Revogação | CRL/OCSP, cache, frescor, rollback, indisponibilidade e efeito nas sessões | Matriz de falha fechada aprovada e testada com fixtures |
| Identidade | Extração de e-CPF/e-CNPJ, normalização, pseudonimização com segredo versionado e vínculo com renovação | CPF/CNPJ fora do contrato, log, erro, `Debug` e golden |
| Sessão | Ligação do certificado à sessão, `auth_time`, step-up, logout, revogação e retomada TLS | Sessão revogada quando credencial/sessão deixa de valer |
| Disponibilidade | Metas de disponibilidade, alertas, runbook, NTP/clock skew, plano de degradação e capacidade | Operação consegue detectar e agir sem fallback inseguro |
| UI/acessibilidade | Entrada por certificado no navegador/OS, seleção de certificado, erros, foco e mensagens; suporte a A1/A3 | Matriz real de navegadores e dispositivos homologada |
| Provas | Fixtures sintéticas, testes negativos, fuzz/decoder, homologação com certificados reais controlados | Evidência local e manual; nenhum certificado real no repositório |
| Publicação | Feature na fachada `auth-auy-adapters`, ordem de publicação e `Cargo.lock` | Gate local 2×, package-list e decisão de release registradas |

## 3. Requisitos do certificado digital ICP-Brasil

### 3.1 Cadeia e política

A validação, quando existir, deve ocorrer inteira no adaptador/root, nunca no núcleo:

1. Rejeitar entrada vazia, excessiva, malformada, com múltiplas cadeias ambíguas, certificado de
   CA como folha e cadeia com ciclos ou profundidade acima do limite configurado.
2. Construir e validar a cadeia até uma âncora confiável configurada, verificando assinatura em
   cada elo, `BasicConstraints`/CA, `pathLen`, `keyUsage` de CA e `extendedKeyUsage` de cliente
   na folha.
3. Validar `notBefore`/`notAfter` no instante injetado, com clock skew explícito e limite; não
   usar relógio global no adaptador.
4. Aplicar allowlist de algoritmos de assinatura/chave; rejeitar algoritmos fracos, parâmetros
   inválidos, curvas/tamanhos não aprovados e extensões críticas desconhecidas.
5. Exigir política de certificado compreendida e permitida pela configuração; OIDs oficiais de
   AC, e-CPF e e-CNPJ devem vir de fonte documentada e configurável, nunca de literais soltos.
6. Validar o vínculo do certificado ao serviço/root esperado e a prova de posse da chave privada
   (handshake mTLS ou desafio assinado, conforme a ADR de transporte).

### 3.2 A1, A3 e assurance

- A1 significa chave em arquivo/software; A3 significa chave em token, smart card ou hardware.
- O servidor pode verificar certificado, política, assinatura e posse da chave; não consegue
  provar, apenas pelo certificado, que a chave está em hardware não exportável.
- O mapeamento política/OID → A1/A3 → `AssuranceLevel` deve ser explícito, documentado e aprovado
  por PKI/segurança. Até essa aprovação, não declarar `Aal3` automaticamente para A3.
- Autenticação por certificado não substitui step-up quando a política exigir outro fator ou
  assurance superior; o mínimo de dois meios e as regras de `AuthEngine`/`AmrLedger` continuam.
- Certificado de login não é assinatura de documento nem recibo de ação.

### 3.3 Identidade e privacidade

- Separar e-CPF (pessoa natural) de e-CNPJ (organização, eventualmente com responsável) na
  decisão de produto; não colapsar organização e pessoa no mesmo `SubjectId`.
- Extrair CPF/CNPJ somente no adaptador, normalizar de forma determinística e pseudonimizar com
  segredo do root, domínio de separação e versão de chave. O `SubjectId` deve ser estável na
  renovação do certificado e suportar rotação planejada do segredo.
- CPF, CNPJ, nome, subject completo, serial, fingerprint e chave privada não entram em
  `VerifiedIdentity`, `Debug`/`Display`, erro, log, telemetria, golden ou telemetria de auditoria.
- Revogação/expiração deve alcançar sessões ligadas à credencial; o root precisa manter o mapa
  interno certificado/sessão apenas pelo tempo necessário, com retenção e base legal definidas.
- Revisão LGPD/DPO obrigatória antes de produção: finalidade, base legal, retenção, acesso,
  minimização, resposta a eventos de segurança e direitos do titular.

### 3.4 Revogação e confiança

- Revogação deve ser verificada por CRL e/ou OCSP assinados, com validação do emissor, assinatura,
  número de CRL e `nextUpdate`; CRL sem assinatura válida, expirada, de emissor errado ou com
  número de CRL menor que o anterior é recusada.
- Status desconhecido, resposta expirada ou ausência de revogação para a cadeia exigida deve
  negar em assurance alto. Não existe fallback silencioso para “válido” ou para assurance menor.
- Não buscar URLs de CRL/OCSP contidas no certificado sem allowlist: risco de SSRF e vazamento.
  Preferir bundle de CRLs oficiais obtido pelo root/ops e OCSP com endpoints oficiais permitidos.
- Guardar versão/hash do bundle e número de CRL para detectar rollback; manter histórico mínimo
  para auditoria forense sem PII.
- Trust anchors e intermediários devem ser versionados, auditados e rotacionados com dry-run e
  possibilidade de rollback; nunca atualizar confiança automaticamente a partir do request.

### 3.5 Transporte, proxy e mTLS

- Preferência inicial: TLS/mTLS terminado no próprio root, que extrai a cadeia do peer. Se um
  proxy terminar mTLS, a aplicação só aceita a cadeia dele por socket/loopback autenticado e o
  proxy deve remover qualquer header de certificado vindo do cliente.
- `X-Client-Cert`, `X-Forwarded-Client-Cert` ou equivalentes nunca são confiáveis por si; teste
  negativo de spoofing é obrigatório.
- A rota de login por certificado deve exigir `clientAuth` no handshake; ausência de certificado
  não pode ser convertida em login local, anônimo ou fallback público.
- Retomada de sessão TLS não pode gerar novo `auth_time` nem dispensar revalidação de revogação.
  Para assurance alto, exigir handshake novo ou prova de sessão compatível com a política.
- Desabilitar/limitar tickets de sessão TLS na rota mTLS se isso permitir reutilizar identidade
  sem nova prova; o comportamento precisa ser medido no terminador escolhido.
- O logout local revoga a sessão do `AuthEngine`; logout no cliente/OS não é garantido e não pode
  ser prometido.

### 3.6 Experiência A1/A3

- A1 em arquivo normalmente precisa ser instalado no armazenamento de certificados do navegador/OS
  para mTLS; não aceitar upload de PKCS#12 no servidor como atalho.
- A3 depende do token e do provedor PKCS#11/CNG do sistema operacional; a disponibilidade de
  navegadores, leitores, extensões e suporte mobile deve ser homologada por dispositivo/versão.
- Se o produto exigir desafio assinado/CMS, isso é uma frente adicional com ADR própria, análise
  criptográfica, prova de posse sem mTLS e proteção contra replay; não entra escondido no adaptador
  de validação de certificado.
- Mensagens de erro devem orientar sem revelar CPF, serial, política interna ou detalhes de PKI;
  refazer login deve ser possível após troca de certificado, token removido ou expiração.

## 4. Disponibilidade e operação

### 4.1 Requisitos operacionais

1. **Fonte de confiança:** bundle de raízes/intermediários e bundle de CRLs oficiais com versão,
   hash, dono, periodicidade de atualização, alerta de proximidade de expiração e rollback.
2. **Relógio:** servidores e terminadores com NTP confiável e monitorado; clock skew máximo
   explícito por política; alerta para desvio de relógio e para certificados/CRLs prestes a
   vencer.
3. **Revogação:** definir janela máxima de frescor de CRL (`nextUpdate`) e cache OCSP; se a
   atualização falhar além da janela, negar login por certificado de assurance alto e alertar.
   Não reduzir assurance ou aceitar certificado “provisoriamente” sem decisão humana.
4. **OCSP:** timeout curto, limite de resposta, validação completa do responder e cache com TTL
   limitado; indisponibilidade/timeout negam para assurance alto. Avaliar privacidade: consulta
   OCSP revela uso do certificado ao emissor; preferir CRL em bundle ou OCSP com proxy permitido
   quando aprovado por privacidade.
5. **Capacidade e abuso:** timeouts de handshake, limite de tamanho de cadeia/CRL, limite de
   conexões, rate limit de tentativas e backpressure antes de validação cara; DDoS volumétrico é
   responsabilidade da borda/proxy, não do crate. Métricas não podem conter PII.
6. **Disponibilidade do terminador:** se o proxy/TLS cair, a rota de certificado fica indisponível
   e nenhum outro método é ativado automaticamente como substituto silencioso; o root pode ter
   rotas alternativas explícitas já autorizadas, sem elevar assurance.
7. **Rotação:** rotação de chaves de pseudonimização, trust anchors, CRLs, segredo de proxy e
   certificados do servidor precisa de plano com sobreposição, versão e rollback; rotação de
   segredo de pseudônimo não deve trocar `SubjectId` de usuários ativos sem migração planejada.
8. **Sessões:** expiração, revogação por logout, por revogação do certificado e por reset de
   credencial devem ser observáveis. Sessões ativas devem ser revalidadas ou encurtadas conforme
   a política de assurance; login novo nunca reutiliza estado de falha.
9. **Auditoria e suporte:** registrar decisão de negação e motivo tipado sem CPF/serial/nome,
   com correlação por id opaco; runbook para token perdido, certificado revogado, CRL vencida,
   erro de relógio e falha de proxy.
10. **Backup/DR:** trust bundle, CRL bundle, configuração de proxy e chaves operacionais devem
    estar em backup com integridade; recuperação não pode aceitar bundle antigo sem alerta.

### 4.2 Matriz de falha fechada

| Situação | Ação esperada | Evidência exigida |
|---|---|---|
| Cadeia inválida, expirada, CA como folha ou EKU errado | Negar; não criar identidade | Teste negativo para cada caso |
| Política/OID desconhecida ou não permitida | Negar; não inferir A1/A3/assurance | Teste com OID divergente e ausente |
| Certificado revogado | Negar e invalidar sessões vinculadas | Fixture revogada + revogação de sessão |
| CRL ausente, expirada, mal assinada, rollback ou emissor errado | Negar em assurance alto | Matriz de CRL negativa |
| OCSP timeout/indisponível/resposta inválida | Negar em assurance alto; alertar | Teste com fonte indisponível |
| Header de certificado forjado pelo cliente | Ignorar/rejeitar; nunca confiar no header | Teste de spoofing no proxy/root |
| Sessão TLS retomada sem nova prova | Não renovar `auth_time`; exigir prova conforme política | Teste de retomada TLS |
| CPF/CNPJ presente em entrada | Pseudonimizar; nunca vazar em resposta/log/golden | Teste de redação e golden |
| Relógio fora de sincronia | Negar ou aplicar skew explícito; alertar | Teste de fronteira temporal |
| Fonte de confiança/CRL indisponível | Falhar fechado no fluxo de certificado; não cair para outro meio por padrão | Teste de indisponibilidade + runbook |

### 4.3 Metas a definir antes de produção

Ainda não há SLO/SLA aprovado para o fluxo de certificado. Antes de produção, o dono de produto e
ops devem registrar: disponibilidade alvo do terminador e do validador, latência p95/p99 do
handshake e da validação, idade máxima de CRL/OCSP, tempo de propagação de revogação, taxa de
erro aceitável, alertas, plantão e critério de degradação. Nenhuma meta deve ser preenchida por
documentação sem medição real.

## 5. Provas e artefatos necessários

Fixtures sintéticas mínimas: cadeia válida A1/A3, certificado expirado, ainda não válido, CA como
folha, cadeia truncada, intermediário errado, certificado sem `clientAuth`, OID divergente,
política ausente, serial inválido, CRL válida, CRL expirada, CRL mal assinada, CRL de emissor
errado, revogado, rollback de número de CRL, resposta OCSP inválida/timeout, certificado sem
identificador de pessoa, e-CPF e e-CNPJ separados, renovação com mesmo titular, e entradas
malformadas/grandes. Nenhum certificado real ou chave privada de pessoa pode ser commitado.

Provas de software (quando o adaptador existir): validação de cadeia, política, validade, EKU,
key usage, revogação, fail-closed, pseudonimização estável, rotação de segredo, redação de PII,
spoofing de header, binding de sessão, replay e liberação por `AuthEngine`. Provas manuais:
browser/OS reais com A1 e A3, leitor/token, acessibilidade, revisão de PKI/segurança, LGPD/DPO,
runbook de indisponibilidade e revisão de logs/telemetria. Até execução registrada, o estado é
`pending`/`deferred`, nunca `pass`.

## 6. Ordem de execução recomendada

1. Aprovar ADR de certificado/transporte e atualizar `MODULE.md`/`auth.contract`; nomear donos.
2. Definir matriz oficial de trust anchors, OIDs, A1/A3, assurance e e-CPF/e-CNPJ.
3. Implementar somente o contrato puro no núcleo e testes negativos de política.
4. Criar o adaptador opcional isolado e a biblioteca de validação com fixtures sintéticas.
5. Integrar mTLS no root/proxy com teste de spoofing, binding de sessão e revogação.
6. Implantar operação de bundles/CRL/OCSP, alertas, NTP e runbook de falha fechada.
7. Homologar browsers/dispositivos/PKI/LGPD e só então marcar a evidência manual como realizada.

## 7. Decisões abertas

- e-CPF apenas para pessoa natural ou também e-CNPJ/organização? Quem é o sujeito no segundo caso?
- A1 e A3 podem declarar qual assurance? Quem assina a equivalência e com qual evidência?
- Trust anchors, ACs intermediárias, CRLs e OCSP oficiais: fontes, período de atualização e dono.
- mTLS direto no root ou proxy confiável? Qual terminador entrega a cadeia sem header confiável?
- CRL em bundle, OCSP online ou ambos? Qual janela de frescor e comportamento de indisponibilidade?
- Biblioteca criptográfica e política de licença/supply chain; qual spike aprova a escolha?
- Identidade de e-CNPJ, renovação, rotação de segredo de pseudônimo e retenção de evidência.
- Metas de SLO, alertas, plantão e critério de bloqueio/rollback operacional.
