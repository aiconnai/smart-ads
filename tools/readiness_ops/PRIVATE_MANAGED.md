# H2.2.C · Publicador pré-instalado

Ensaio exclusivo do PostgreSQL 18 descartável. Não executar em banco real.
O dono instala H1 e aplica uma vez o plano de `private_managed.migration`
em transação. Guarde o digest de `installation` fora da cópia. O intermediário
e o publicador usam NOLOGIN no laboratório. O teste simula a sessão separada
com SET SESSION AUTHORIZATION. A autenticação de uma identidade gerenciada
continua pendente. Não atribua essa identidade ao executor.

O intermediário não herda permissões. Pode assumir o publicador somente
durante a transação. A credencial do intermediário é privilegiada porque
permite SET ROLE. Mantenha-a fora do alcance do processamento. Exija a
aprovação independente vinculada à admissão e ao resultado. A marca de
publicação usa o digest da admissão. Aplique reconciliação em confirmação
incerta. Não reutilize a autorização.

Use a quarentena deste módulo para revogar também o publicador. Confirme
a auditoria e o isolamento das sessões. A restauração dos direitos de H1
não readmite o publicador. Em reversão, mantenha dados e histórico, confira
dependências e remova apenas associações e papéis da instalação verificada.

Teste com `python -m pytest tests/readiness_ops/test_h22_managed.py`.
O CI descartável não comprova privilégios disponíveis no Neon.

## H2.3.D · Sessão direta no CI

Execute `tests/readiness_ops/test_h23_direct.py` apenas no serviço descartável
PostgreSQL 18 do CI. A autoridade da fixture abre LOGIN só para estabelecer
a sessão pelo socket Unix local com trust e imediatamente restaura NOLOGIN.
A publicação usa a sessão restrita. Verifique a identidade após RESET, recusa
de DML direto e impossibilidade de assumir o proprietário. Simule a perda da
conexão antes e após o consumo da aprovação. Exija NO_COMMIT ou REVIEW,
respectivamente, e bloqueio de nova admissão. Revogue os privilégios antes da
reconciliação. A prova não valida autenticação do banco gerenciado.

Além do publicador, exija os testes de encerramento da sessão do ledger
em test_postgres_provider_runtime.py. A geração do escritor não substitui
a exclusão do ledger. Nunca retome coleta após recuperar uma reserva incerta.

A migração habilita políticas por linha na ponta e no histórico. O publicador
só pode gravar com uma permissão emitida por sessão independente após consumo,
vinculada à transação e à marca de efeito. O proprietário da fixture representa
essa autoridade apenas no CI. A prova não permite credenciais de proprietário
no executor gerenciado. A contenção bloqueia LOGIN e acesso ao esquema, aguarda
sessões por até três segundos e revoga geração e privilégios em transações
separadas. Qualquer etapa incompleta mantém bloqueio e exige investigação.

Após as revogações, confira de novo a geração sob trava que exclui outros
escritores. Troca ainda em curso exige nova contenção e impede atestar
isolamento. A auditoria compara papéis, comandos e expressões das políticas
com a referência que o proprietário fixou na instalação descartável. Na
desmontagem, confirme a quarentena e remova as políticas que citam o
publicador antes de excluir o papel. Mantenha a segurança por linha ligada.
