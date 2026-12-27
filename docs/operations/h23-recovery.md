# H2.3.E · Ensaio entre clusters descartáveis

Use somente o teste test_joint_backup_restores_without_source no CI isolado.
O escritor perde a resposta após a publicação. O supervisor registra a
âncora do checkpoint, inventaria os dois ledgers, a ponta, o volume, o journal
e os objetos por digest de conteúdo. O conjunto deve ser restaurável após
a remoção do banco de origem. Confira a revogação e a marca original antes
de qualquer substituição da geração. Um exercício posterior separado no
mesmo teste verifica a geração seguinte sem repetir coleta ou publicação.

Registre os intervalos em milissegundos desde o corte até o incidente e
do incidente à verificação da marca. Os limites são 300000 e 1800000.
São tempos de laboratório, sem resposta humana, PITR gerenciado ou versões
de armazenamento externo. Em erro preserve o destino em quarentena.
Não retome operações. O teste não concede permissão para restaurar dados reais.
