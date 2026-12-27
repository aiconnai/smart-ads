# H2.2 · Ensaio integrado sem infraestrutura

Use somente material sintético. O resultado operacional permanece BLOCKED.
A implantação privada e a cerimônia real exigem decisões separadas.

1. Confira os [modelos e observações](../../deploy/homologation/README.md).
   Substituições apenas em memória. Mantenha o relógio e o executor separados.
2. Confira a [instalação de teste](../../tools/readiness_ops/PRIVATE_MANAGED.md)
   no PostgreSQL descartável do CI. Registre o digest fora do banco.
3. Fixe o pacote v3, a referência e a última âncora independente. O ponto de
   entrada local é `tools.runtime_host.private_rehearsal.run`. O [supervisor](../../tools/readiness_ops/PRIVATE_SUPERVISION.md)
   recalcula a decisão, simula e solicita uma aprovação vinculada ao resultado.
   Não há transporte de campanha. Preserve os recibos mesmo após exceção.
4. Pare o executor, revogue a geração, coloque os papéis em quarentena e [reconcilie](../../tools/readiness_ops/PRIVATE_RECONCILIATION.md).
   Confirme o isolamento dos papéis e a parada das duas máquinas antes do TTL.
   Em divergência ou ausência de confirmação impeça retomada e preserve a cópia.
5. Execute separadamente o [ensaio de restauração](h22-restore.md).
   Os testes de recuperação usam banco simulado. Não comprovam PITR gerenciado,
   durabilidade externa, isolamento real ou capacidade de cumprir os tempos.

## Evidência

Rode `python -m pytest -q tests/readiness_ops/test_h22_*.py tests/runtime_host/test_h22_*.py tests/contract/test_h22_profile.py`.
O teste test_one_ceremony exige o serviço descartável do CI. Compare o SHA
testado com o merge temporário, a tentativa e o digest da matriz em
`tools/ci/acceptance_cases.txt`. Exija todos os casos aprovados sem omissões,
além da validação do perfil no pytest geral. Para a main exija novo recibo.
Não publique os arquivos de custódia. Não execute a 7B real.

A etapa seguinte é o [ensaio integrado H2.3](h23-rehearsal.md).
