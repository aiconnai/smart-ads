# Decomposição do legado

## Etapas 4 e 5 publicadas

O [PR #38](https://github.com/aiconnai/smart-ads/pull/38) publicou o Registry
Epoch 5, o bootstrap D4, o manifesto inicial de 122 unidades com disposições
ratificadas e o head inicial da Etapa 5. A configuração pública do Trust
Anchor D4 está em [trust-anchor](../trust-anchor/cell_trust_anchor_config.d4.json).
Os objetos assinados ficam no [cell object store](../cell-objects/sha256).

Os parâmetros em [stage4-5/params](../stage4-5/params) localizam os objetos
usados na execução histórica. O [recibo de admissão](../stage4-5/params/decomposition_admission.out)
registra `verification_status: VERIFIED`. A [leitura do head D4](../stage4-5/params/decomposition_head_d4_tip.out)
registra a transição e a leitura posterior. Ambos registram
`authority_mode: local_file_runtime_non_production` e `effect_authorized: false`.

### Revisão histórica

Use os locators dos parâmetros para localizar os objetos correspondentes no
store e conferir seu conteúdo. Para repetir a admissão histórica com
`verify-decomposition-admission` e a leitura com `verify-decomposition-head
--mode d4-tip`, são necessários os pins da execução, o estado do runtime local,
o checkout legado vinculado e os limites de relógio da execução. Os recibos
versionados registram a execução anterior. O estado do runtime e os pins
específicos daquela execução precisam ser fornecidos separadamente.

Em um ambiente de teste, use `--clock-provider fixture` com o intervalo
registrado e o estado de teste correspondente. A janela dos objetos
históricos consta nos [parâmetros D4](../stage4-5/params/params_d4_common.json).

### Validação operacional

Use o runtime protegido do ambiente alvo, os pins vigentes e o relógio
autenticado. Registre a leitura do head e dos checkpoints e a autorização
aplicável a cada efeito. Os recibos acima documentam o modo local.

## Fluxo local de candidatos

O comando histórico `build-decomposition-manifest` gera candidatos
`step4-local-draft-v2`. Seu contrato de rascunho está na
[emenda proposta](ADR-AMENDMENT.proposed.patch). O manifesto assinado publicado
acima usa o fluxo de admissão D4.

## Execução offline

Execute no checkout deste código com CPython 3.12 real. A seleção AST recusa
outro runtime; `feature_version` não substitui o parser ABI. O workflow pytest
foi fixado em Python 3.12 por esse motivo; os comandos anteriores continuam
com o requisito de versão geral do projeto.

```bash
python3.12 -m tools.governance.cli resolve-decomposition-inventory \
  --legacy-repo /caminho/para/mbras-campaigns \
  --out /diretorio/local/inputs.json

python3.12 -m tools.governance.cli build-decomposition-manifest \
  --legacy-repo /caminho/para/mbras-campaigns \
  --params /diretorio/local/inputs.json \
  --generated-at 2026-09-07T00:00:00Z \
  --out /diretorio/local/candidate.json

python3.12 -m tools.governance.cli verify-decomposition-manifest \
  --legacy-repo /caminho/para/mbras-campaigns \
  --in /diretorio/local/candidate.json
```

Substitua os caminhos locais e a data ilustrativa. A data é um argumento
explícito para permitir reprodução; não constitui atestação de tempo.
Cada saída deve usar um caminho novo. A escrita é atômica e recusa sobrescrita.
Uma falha no fsync/readback posterior à criação pode deixar o arquivo final:
inspecione-o; não trate qualquer erro de I/O como prova de ausência de arquivo.
Não é feita chamada de rede, checkout ou execução/import do código legado.
O Git lê os blobs do commit e árvore pinados, sem substituição por estado de
working tree, Git replace ou baseline arbitrária.

`resolve` e `build` retornam exit 0 se produziram o artefato local. Isso não é
PASS de admissão. `verify` recomputa o candidato e consulta os predecessores
públicos locais; retorna `INCOMPLETE`, exit **5**, enquanto este modo de draft
estiver em uso. Dados inválidos são recusados com erro, sem promover o candidato.

## Revisão dos inputs

O inventário real contém 44 paths e 122 unidades: 43 arquivos inteiros e 79
definições AST/regiões residuais do arquivo de segurança. O template deixa
owner, status, modo e destino nulos. Não aceite em lote decisões só para zerar
a contagem. Preencha cada unidade com a análise do código, invariantes e testes
adequados; um status resolvido exige owner explícito.

O verificador exige IDs atribuídos exatamente uma vez, cobertura de todos os
bytes, seletores recomputados e combinações válidas de status/modo/destino.
Tooling fica fora do wheel. O arquivo de segurança exige a partição canônica
em definições externas e resíduos: uma região de texto integral ou um corte
arbitrário não substitui a separação das unidades.

O v2 aceita seletores de retenção exata e assemblies de decorador/definição,
conforme [RUNTIME-CONTRACT.proposed.md](RUNTIME-CONTRACT.proposed.md). Demais
destinos compartilhados, sobreposição e correções/supersession são recusados.
Candidatos v1 continuam verificáveis pelas regras originais.

## Limite de autoridade

O candidato não tem `$schema` de envelope nem `integrity` e sempre informa
`signable: false`. `sign` e `store-put` existentes o recusam. Seu digest é do
payload proposto, não de um objeto P1 assinado. `STRUCTURALLY_VALID` é somente
consistência mecânica; os invariantes declarados não são provados pelo builder.

O preflight histórico registra `NOT_INSTALLED` no contrato de rascunho. Para
verificar a Etapa 4 e o head da Etapa 5, siga os recibos publicados acima e
seus locators. O ADR aprovado permanece byte-idêntico e a proposta de emenda
continua disponível como referência do builder local.

## Preparar o contrato e a revisão das unidades

```bash
python3.12 -m tools.governance.cli prepare-decomposition-review \
  --legacy-repo /caminho/para/mbras-campaigns \
  --out /diretorio/local/review-bundle.json
```

O comando produz um pacote de propostas: os 116 perfis do ADR, a sequência de
bootstrap/owner proposta e uma análise para cada uma das 122 unidades. O exit 0
confirma a escrita local; o pacote continua não assinável e sem decisões humanas.
Cada unidade inclui seletor/digest, linhas, justificativa, invariantes, testes
planejados e vínculos de helpers/decoradores. A revisão histórica identifica
os destinos compartilhados. O comando abaixo os materializa como seletores v2,
mantendo todos os owners e decisões nulos:

```bash
python3.12 -m tools.governance.cli prepare-decomposition-dispositions \
  --legacy-repo /caminho/para/mbras-campaigns \
  --out /diretorio/local/dispositions.json
```

Use esse arquivo como `--params` do build. Ele contém propostas, não código
de destino nem aprovação humana. São um grupo de retenção e três assemblies.

Leia [ADMISSION-CONTRACT.proposed.md](ADMISSION-CONTRACT.proposed.md) e
[UNIT-REVIEW.proposed.md](UNIT-REVIEW.proposed.md). O resumo por grupo serve
para navegar; o JSON identifica cada unidade pelo inventory_id completo.
Essa revisão propõe disposições; o novo comando cria um arquivo separado.
