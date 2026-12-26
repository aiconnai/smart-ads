# H2.A · Custódia independente simulada

Uso exclusivo no ensaio local. O contrato H1 continua sem assinatura. O módulo
autentica o registro que o identifica e os recibos com HMAC de chaves sintéticas
separadas por função. Quem verifica conhece o segredo compartilhado e também
pode emitir. Isso não demonstra independência entre pessoas nem não repúdio.

1. Abra um arquivo SQLite em diretório privado do custodiante, separado da
   cópia recuperável. Fixe a identidade da custódia e as chaves por canal
   independente. Veja o [exemplo sintético](../../tests/readiness_ops/_h2.py).
2. Use um arquivo por ambiente e contrato. Faça uma única matrícula com
   `enroll`. Preserve o registro mais recente fora do arquivo e do backup.
   Não reinicie a sequência em outra base para contornar uma parada.
3. Antes de avançar, confronte a referência externa com `verify_pin` e a ponta
   de `read_head`. Use um desafio novo escolhido pelo verificador para cada
   ação. O relógio é simulado. Uma amostra autenticada sozinha não prova a
   hora atual. A inspeção de um recibo não o consome.
4. Use `advance` com a sequência e digest anteriores para uma revogação ou
   parada. Guarde o novo registro mesmo quando ele impedir a operação.
   Para uso único, exija função, finalidade, desafio e contrato esperados em
   `consume_receipt`. Se houver dúvida sobre o consumo, isole e reconcilie.
5. Verifique a integridade e confronte o histórico após reiniciar. A reversão
   conjunta do arquivo e da âncora externa não é detectável localmente.
   Não existe rotação automática entre contratos, relógio real, cofre ou
   admissão de produção. Mantenha bloqueio até revisão independente.

Teste com `python -m pytest tests/readiness_ops/test_private_custody.py`.
