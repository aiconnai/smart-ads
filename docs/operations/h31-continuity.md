# H3.1.E · Recuperação conjunta em quarentena

Use apenas os conjuntos sintéticos. O CI usa duas instâncias descartáveis do
PostgreSQL 18. A execução local sem elas usa o banco em memória e arquivos
temporários. Nenhum resultado comprova PITR gerenciado ou desempenho real.

1. Antes de perder a origem, leia os objetos referenciados pelos heads com
   `recovery_inventory.pin`. Registre fora do destino o inventário, as versões,
   o manifesto, a geração, o checkpoint e o recibo da testemunha independente.
   Fixe o digest do plano no supervisor. Não derive a referência do backup.
2. Meça os intervalos no mesmo relógio monotônico em milissegundos. Recuse
   sobreposição, intervalo entre cortes acima de 240 s ou defasagem do
   export do ledger em relação ao corte acima de 60 s. O teste mede um par
   de cortes, sem inferir a cadência contínua de um serviço.
3. Com a origem isolada, valide a testemunha e a ausência de acessos no
   destino. Restaure uma vez, confira novamente o inventário, a testemunha,
   o isolamento e a marca de publicação. Não desbloqueie o destino.
4. O RPO máximo é 300 s. O RTO máximo de 1.800 s começa no incidente,
   incluindo o tempo até a resposta do operador. A resposta é simulada.
   O artefato `joint-capacity-*/h31-continuity.json` contém medidas e
   digests sintéticos. O recibo de aceitação permanece separado.

O [BPMN](../bpmn/continuidade.bpmn) e o [PDF](../bpmn/continuidade.pdf)
descrevem a decisão. Qualquer falha mantém a quarentena. Em caso de
`PUBLICATION_UNCERTAIN`, preserve os volumes e a referência, inspecione o
destino e reconcilie antes de qualquer nova decisão. Nem `VERIFIED_OFFLINE`
autoriza retentativa, liberação ou efeito real.

Calcule o RPO conjunto do início do export do ledger até o fim do intervalo
do incidente, incluindo a defasagem em relação ao corte. Um atraso de
cadência só recebe `OUTSIDE_TARGET` após validar identidade, integridade e
isolamento. Nesse caso não há restauração nem RTO medido. Um erro anterior
mantém `QUARANTINED`. A marca `inspect_target` indica tentativa de restauração.
