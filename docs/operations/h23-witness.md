# H2.3.C · Testemunha local

Execute `python -m tools.runtime_host.offline_witness append ARQUIVO` em
processo do supervisor, com diretório privado exclusivo e um banco por
contrato. A entrada JSON contém contract, pin e append. O supervisor deve
verificar a assinatura antes de gravar. Somente o primeiro registro admite
pin nulo. Preserve o digest devolvido fora dos dois bancos e confirme sua
persistência antes de avançar. Em perda de resposta suspenda o ensaio.

Ao executor entregue exclusivamente a leitura, com montagem somente leitura
e sem acesso ao diretório original do supervisor. Use o comando read com
contract e pin. Confira o recibo retornado com private_reconciliation.anchor.
O histórico SQLite não autentica por si só a procedência ou a atualidade.
A separação de processos no teste não substitui isolamento de permissões
entre identidades reais. Nunca derive o pin da cópia restaurada.

Regressão em tests/runtime_host/test_h23_witness.py. Divergência de qualquer
cópia, indisponibilidade ou recuo exigem quarentena sem nova tentativa.

O retorno de append fixa a cadeia acumulada. A leitura verifica essa cadeia
e retorna o digest do recibo para o verificador de assinatura. O supervisor integrado cria
a reserva automaticamente em diretório privado persistente fora do volume
restaurável antes de iniciar o executor. Mesmo em falha não remova essa reserva. O executor nunca
recebe o caminho de escrita. Perda da autoridade inteira exige bloqueio externo.

Antes de confirmar append, o supervisor persiste a previsão da cadeia em
arquivo privado por sequência. Após perda de resposta, use confirm ARQUIVO
com contract e sequence para conferir a previsão sem escrever nem repetir.
Se faltar o registro, isole e investigue. Não apague arquivos pendentes.
Somente em teste isolado, reserve DIRETORIO recebe signed e chain_pin e cria a reserva
exclusiva. O supervisor integrado já a cria automaticamente. Não a antecipe.
