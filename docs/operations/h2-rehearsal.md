# H2.F · Ensaio privado sem infraestrutura

Este roteiro só usa dados sintéticos, arquivos efêmeros e o PostgreSQL
descartável já configurado no CI. Não habilita uma instalação privada.

## Sequência e critérios de interrupção

| Etapa | Responsável | Evidência para prosseguir |
| --- | --- | --- |
| [Política](h2-policy.md) | Dono da release | Confrontar os três jobs no mesmo SHA e comparar a proteção efetiva. Uma proposta local não muda a branch. |
| [Custódia](../../tools/readiness_ops/PRIVATE_CUSTODY.md) | Custodiante | Conferir ponta externa, sequência, revogações, estado e amostra com desafio novo. |
| [Admissão](../../tools/readiness_ops/PRIVATE_ADMISSION.md) | Revisor | Recalcular v3, conferir release, composição e recibo. Somente ADMITTED no escopo offline. |
| [Publicação](../../tools/readiness_ops/PRIVATE_PUBLICATION.md) | Aprovador e supervisor | Conferir aprovação distinta, instalação e concessão. Ler head, histórico e efeito após commit. |
| [Recuperação](../../tools/readiness_ops/PRIVATE_RECOVERY.md) | Supervisor e custodiante | Revogar escritor. Conferir identidade da cópia, conteúdo e duas provas de escopo. Mesmo RECONCILED mantém quarentena. |

Interrompa na primeira divergência. Não confunda a aprovação de uma etapa
com a de outra. Guarde recibos e referências em domínio independente. Em caso
de confirmação incerta, mantenha o escritor revogado e siga o [encerramento
administrativo](../../tools/readiness_ops/PUBLICATION_CLOSURE.md). Não repita
a publicação automaticamente.

## Reprodução

Execute na raiz com o ambiente de testes do projeto.

```sh
python -m pytest -q tests/readiness_ops/test_private_*.py tests/contract/test_private_policy.py
```

Sem o banco descartável, os testes PostgreSQL ficam pendentes. Exija o recibo
do CI com o SHA da tentativa, digest da matriz revisada, todos os casos
obrigatórios aprovados e zero ignorados. A política offline também é coberta
pelo pytest geral. Não use um recibo de PR como recibo de push na main.

O teste de integração v3 usa um pacote sintético real e corrompe seu arquivo
de aceitação antes de restaurá-lo. O teste da cadeia PostgreSQL usa uma decisão
simulada para compartilhar a cerimônia da fixture entre as etapas. Publica no
banco descartável e reconcilia uma representação sintética dos dados. Não
restaura um servidor. As entradas são independentes e o sequenciamento depende
do supervisor do ensaio. Nenhuma delas é uma interface de produção.

## Saída

Registre SHA, tentativa, digest da matriz, resultados e pendências. A próxima
decisão é a autorização separada do [plano de ambiente](h1-plan.md). Ainda
faltam uma âncora externa efetiva,
identidades independentes, privilégios no banco gerenciado, ensaio de perda da
sessão do ledger, restauração entre clusters, versões de objetos e medições
de RPO/RTO. Não abra rede, instale credenciais ou execute a certificação.

A [H2.2](h22-rehearsal.md) acrescenta o caso integrado com decisão v3
recalculada e PostgreSQL na mesma cerimônia. A proteção da main consultada
na revisão já exige pytest, oci-governance e postgres-governance.
