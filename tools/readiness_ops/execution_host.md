# Host local de ensaio 7B — NON-PRODUCTION

Este host compõe a [cerimônia](CEREMONY.md), o [orquestrador](certification_runner.md) e a recuperação do par consumido. A saída sempre contém `effect_authorized: false`. O sucesso demonstra o fluxo de ensaio com dados sintéticos.

## Executar

Na raiz do repositório, com o ambiente de testes instalado, execute:

```sh
python -B -m pytest -p no:cacheprovider -q -W error tests/readiness_ops/test_execution_host.py
```

O teste gera chaves e evidências descartáveis, usa dois ledgers em arquivos SQLite distintos e uma base separada para o certificado. O candidato responde em memória. A referência usa um servidor HTTP temporário em loopback numérico com credencial sintética fixa. A variante PostgreSQL do caso de sucesso requer o ambiente descartável do CI e usa três esquemas isolados removidos ao término. Outra variante abre duas conexões no mesmo esquema e exige bloqueio antes do despacho. Sem esse ambiente, o pytest ignora as variantes PostgreSQL. Não informe credenciais privadas, endereços de provedores nem dados de clientes.

A função `main(["run"], host=host)` exige uma instância de `OfflineHost` injetada pelo programa de ensaio, com `synthetic=True`. Não há carregamento de adaptadores pelo ambiente nem pela linha de comando. Sem essa instância, `python -m tools.readiness_ops.execution_host run` deve retornar `blocked` e código 1. O teste acima mostra a configuração completa.

## Condições e retomada

1. Use um diretório de diário privado e permanente durante o ensaio. Isole o armazenamento enumerável, a identidade de publicação inicial, os ledgers e os assinantes. Os adaptadores injetados e o relógio de teste são parte da base de confiança. O ambiente deve restringir a rede dos testes a loopback.
2. Fixe os resumos esperados das evidências e dos parâmetros de confiança de uma fonte independente antes de iniciar. `inventory` deve reler ambos e `instant` deve entregar o instante UTC atual do ensaio e a incerteza em milissegundos a cada consulta. O relógio do host deve preservar o piso monotônico entre reinícios.
3. `preflight` e `simulate` em diário novo conferem a admissão sem coleta. `run` registra a intenção e os resumos da cerimônia antes do par. A seleção, os comprovantes, a autoridade e os papéis devem corresponder aos adaptadores usados. A verificação independente usa a âncora fixada. Antes de publicar, o host exige o mesmo par recuperado a partir dos dois consumos.
4. Pare o processo anterior antes de usar `resume`. A retomada não repete despachos. `verify` relê os efeitos e o certificado. `status` consulta apenas o diário. Não apague marcadores para contornar uma divergência.
5. Após a intenção de publicação, a expiração da janela de despacho não impede conferir o head já publicado. A releitura verifica os mesmos resumos, a âncora fixada, os recibos e a cadeia assinada. Nunca repita o CAS. Antes da intenção, uma janela expirada impede publicar.
6. Em caso de troca de parâmetros, perda do diário, evidência ambígua ou confirmação incerta, interrompa e siga o [procedimento de incidente](../../docs/operations/incident-response.md). `complete` identifica o resultado sintético confirmado.
