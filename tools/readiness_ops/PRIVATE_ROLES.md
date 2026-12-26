# Ensaio dos papéis privados do banco

NON-PRODUCTION. `private_roles.py` aplica o `DATABASE_GRANTS` do [contrato privado](PRIVATE_CONTRACT.md) a um esquema descartável do PostgreSQL 18, confere as permissões efetivas e ensaia a recuperação de uma cópia. Não é um procedimento de implantação. Nenhum papel publica, e nenhum resultado autoriza efeito operacional.

Todas as operações recusam um esquema fora do padrão `provider_test_<32 hex>`, usado pelos testes, outra versão do PostgreSQL ou quem não seja o dono do esquema.

## API

`connect` segue a [cerca](POSTGRES_FENCE.md): autocommit, linhas em tupla e `search_path` fixo. Cada operação ocorre em uma única transação e, se recusar algo, não altera nada. Após `FenceOutcomeUnknownError`, o COMMIT pode ter ocorrido: confira com `audit` antes de repetir.

| Função | Efeito |
| --- | --- |
| `role_names(schema)`, `grant_statements(schema)` | Nomes e SQL derivados do contrato, sem conexão |
| `install(connect)` | Confere a cerca e o head, cria os dois papéis e concede só o contrato. Recusa papéis já existentes e devolve recibo vinculado aos OIDs do banco, esquema e papéis |
| `audit(connect, quarantined=False)` | Recusa permissão a mais ou a menos. Com `quarantined=True`, recusa qualquer permissão ou concessão ativa |
| `quarantine(connect)` | Retira todas as permissões dos dois papéis e revoga as concessões ativas |
| `snapshot_receipt(connect, subject, reference)` | Calcula o recibo no original isolado com concessão revogada |
| `readmit(connect, contract, reference, retained, subject, receipt=..., at=..., uncertainty_ms=...)` | Devolve as permissões a uma cópia em quarentena |
| `uninstall(connect, installation=...)` | Exige o recibo retornado por `install`, confere os privilégios e remove permissões e papéis. Preserva tabelas e linhas |

`audit` considera também o que vem de `PUBLIC`, opções de delegação (`WITH GRANT OPTION`), associação a outros papéis, posse de objetos, atributos como `SUPERUSER` e `LOGIN`, funções `SECURITY DEFINER` e gatilhos desligados.

## Separação

| Papel | Pode | Não pode |
| --- | --- | --- |
| `executor` | Gravar marcas e piso temporal com a concessão vigente, ler o head | Escrever ou bloquear linhas do head e do histórico, mudar a concessão, desligar gatilhos |
| `supervisor` | Matricular, substituir e revogar o escritor | Gravar marcas ou piso, ler o head, encerrar a quarentena |
| Dono do esquema | Instalar, isolar, readmitir e remover | Fica fora do contrato. Tem poder total sobre as tabelas |

## Recuperar uma cópia

Uma cópia restaurada no mesmo servidor traz de volta permissões e concessões já revogadas. A cerca sozinha não percebe isso.

1. Restaure e chame `quarantine` antes de liberar qualquer conexão. Se falhar, descarte a cópia.
2. Isole a origem e revogue a concessão. O custodiante emite uma referência nova, sucessora direta da retida, e calcula `snapshot_receipt` na origem já isolada. Guarde o recibo e a referência fora da cópia em canal independente. A própria retida não serve.
3. Chame `readmit` com o recibo. O digest vincula a referência nova, a geração, a concessão, o piso e todas as marcas, inclusive os identificadores de transação. Divergências bloqueiam a readmissão. A cópia precisa conter só a cerimônia do contrato, no checkpoint esperado, com a concessão revogada e o piso temporal igual ou posterior ao da referência.
4. Retenha a nova referência. Depois, o supervisor inspeciona as marcas e chama `replace`. A concessão anterior continua inválida.

## Limites

- **Publicação:** está negada. O `LiveCertHeadStore` falha com este executor, então uma execução completa não termina com estes papéis. Para publicar, falta um trabalho futuro com autorização independente: um papel próprio de publicação, uma liberação assinada por outra pessoa, a escrita do head e do efeito na mesma transação e testes próprios.
- **Marcas:** o executor pode registrar qualquer identificador de efeito, inclusive `publication:initial`, sem head correspondente. Só o head comprova publicação.
- **Alvo:** o nome do esquema evita engano, mas não prova que o servidor é descartável.
- **Sessões:** os testes usam `SET SESSION AUTHORIZATION` a partir de um superusuário. Logins, senhas e `pg_hba` não são ensaiados.
- **Recuperação:** só o mesmo servidor é ensaiado. Em outro, os papéis não existem e `quarantine` falha.
- **Referência:** a referência e os recibos não têm assinatura. A independência, a atualidade e a procedência dependem do custodiante. Sem o original isolado ou um recibo final independente, mantenha a quarentena. O recibo cobre a cerca e as marcas, sem comprovar o conteúdo dos demais objetos.
- **Original:** `readmit` não verifica se o banco de origem foi isolado. Dois bancos ativos não são detectados.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error tests/readiness_ops/test_private_roles.py \
  tests/readiness_ops/test_readiness_ops_hygiene.py
```

Sem `SMART_ADS_TEST_POSTGRES_DSN`, só os casos offline rodam. Os demais exigem superusuário no PostgreSQL 18 descartável, e a recuperação também usa `pg_dump` e `pg_restore` 18. O job PostgreSQL existente já inclui este diretório.
