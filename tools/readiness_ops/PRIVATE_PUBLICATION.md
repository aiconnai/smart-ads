# H2.C · Publicação sintética no PostgreSQL descartável

Somente nos esquemas descartáveis de H1.C. O executor mantém as permissões
originais. Nenhum papel recebe login. O dono do esquema, com privilégios de
laboratório, cria o papel de publicação dentro da transação e o remove antes
do commit. Isso não prova viabilidade em um banco gerenciado.

1. Fixe a referência mais recente por canal independente. Compare a cerimônia,
   checkpoint, geração, identidade, antecessor e resultado completo. Mantenha o
   escritor único. O aprovador sintético autoriza exatamente esse conjunto.
2. Entregue amostra com desafio novo ao verificador. A função `publish` confere
   a aprovação contra a custódia e verifica a cerca de escrita no banco.
3. A marca, o head e o histórico compartilham a mesma transação. A autorização
   é consumida em SQLite antes do commit PostgreSQL. Não há transação distribuída.
4. Se a confirmação falhar, mantenha a cerimônia isolada. Reconcilie o recibo,
   a marca e o head em conjunto. Uma marca sozinha nunca comprova publicação.
   Não reutilize a aprovação nem repita automaticamente a tentativa.
5. A garantia depende do supervisor confiável, do isolamento externo e do uso
   exclusivo desta entrada. O dono do banco continua privilegiado. Este ensaio
   não valida o conteúdo dos artefatos reais nem habilita saídas externas.

Teste com `python -m pytest tests/readiness_ops/test_private_publication.py`.
Os testes transacionais requerem o serviço descartável do CI.
