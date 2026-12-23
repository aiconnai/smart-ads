# Ensaio de homologação privada da 7B

NON-PRODUCTION. O comando lê arquivos locais e verifica evidências sintéticas. Não consulta provedores nem GitHub, não solicita credenciais e não altera a proteção da branch. O resultado nunca autoriza execução.

## Executar

Prepare o mesmo diretório de ensaio e as três referências independentes da [decisão v3](DECISION.md). O comando recalcula a decisão diretamente dos arquivos. Não aceita um relatório v3 pronto. Acrescente `private.json` ao diretório e forneça a referência privada por um canal independente.

```sh
PYTHONPATH=.:src python -B -m tools.readiness_ops.diagnose homologation \
  --inputs "$ENSAIO" --pins "$PINS" --acceptance-pin "$CI_PIN" \
  --head-pin "$HEAD_PIN" --private-pin "$PRIVATE_PIN" --format json
```

Para o diagnóstico em tabela, use `--format markdown`. O código de saída **1** é intencional mesmo com `rehearsal=PASS`. O estado geral e o operacional permanecem `BLOCKED`, a autorização continua `NOT_GRANTED`, e `dispatch_available` e `effect_authorized` permanecem falsos. Os bloqueios e próximos passos do relatório referem-se apenas ao ensaio. Quando a engenharia é validada e o vínculo é recalculado, o diagnóstico inclui o objeto `subject`, o instante `at` e a incerteza `uncertainty_ms` para identificar a avaliação.

## Contrato v1

Os arquivos são objetos JSON de campos fechados. Digests de objetos usam SHA-256 sobre JCS, com prefixo `sha256:`. O [teste de referência](../../tests/readiness_ops/test_homologation.py) monta um exemplo completo com chaves efêmeras geradas localmente. Não inclua material privado no pacote.

- `private.json` contém `$schema=smart_ads/private_package/v1` e `observations`, um mapa com os quatro papéis da tabela abaixo.
- Cada observação contém `$schema=smart_ads/private_evidence/v1`, `role`, `subject`, `facts`, `issued_at_utc`, `valid_until_utc` e `integrity`. Use o envelope Ed25519 de [P1](../governance/p1.py) com domínio `SMART-ADS:PRIVATE-REHEARSAL:V1` seguido de LF. O bloco de integridade contém apenas `key_id`, `content_digest` e `signature_base64`.
- O `subject` compartilhado contém `environment=synthetic`, `repository=aiconnai/smart-ads`, `branch=main`, `source_commit_sha`, `ceremony_digest`, `checkpoint_digest` e `scope_digest`. O último campo é o digest de `gate3.authorized_certification_scope`. Todos são recalculados a partir das evidências de engenharia verificadas. Uma troca de checkpoint exige novas observações.
- A referência independente contém `$schema=smart_ads/private_trust/v1`, `subject`, `issued_at_utc`, `valid_until_utc`, `keys`, `evidence_digests`, `revoked_keys` e `revoked_evidence`. Os dois mapas usam os quatro papéis. Em `keys`, cada valor contém `public_key_base64` e `public_key_sha256`. Em `evidence_digests`, cada valor identifica o envelope completo assinado. As listas de revogação contêm IDs P1 e digests dos envelopes completos, respectivamente. Listas vazias são explícitas. O mapa de digests deve ter exatamente os quatro papéis e cada valor deve ter o prefixo `sha256:` seguido de 64 caracteres hexadecimais minúsculos. Erros de formato bloqueiam a referência. Uma divergência contra um digest bem formado bloqueia a observação do papel.
- O custodiante deve fornecer a versão vigente da referência independente, inclusive revogações. A ferramenta não detecta a reapresentação de uma referência antiga ainda válida. Um envelope listado por digest como revogado mantém o diagnóstico `REVOKED` mesmo que a referência já fixe o digest do substituto. Cada papel exige chave distinta, separada das chaves da cerimônia e das âncoras dos registros verificados. A referência e as observações devem cobrir a incerteza do relógio e ultrapassar a margem de 60 segundos do ensaio. A avaliação usa o instante da decisão v3. Não demonstra atualidade no relógio de produção.

| Papel | Campos de `facts` | Responsável |
| --- | --- | --- |
| `custody` | `exclusive_writer`, `revocation_verified`, `independent_anchor` | Custodiante |
| `target` | `isolated_restore`, `source_offline`, `rpo_met`, `rto_met` | Operações |
| `providers` | `same_scope`, `independent_sources`, `limits_verified` | Revisor de provedores |
| `protection` | `strict` e `contexts` | Responsável pela release |

Os três primeiros papéis exigem todos os campos booleanos verdadeiros. A proteção exige `strict=true` e uma lista sem duplicatas contendo `pytest`, `oci-governance` e `postgres-governance`. Contextos extras são aceitos e preservados na origem.

## Tratar pendências

1. Se `engineering` falhar, consulte a decisão v3. Os demais campos ficam sem avaliação.
2. Em `MISSING`, solicite o pacote ou a observação ausente ao responsável. Em `EXPIRED`, obtenha uma versão vigente vinculada ao mesmo checkpoint ou repita a avaliação na nova fase.
3. Em `REVOKED`, suspenda o uso do material e confirme a revogação com o custodiante. Para substituir a chave ou o envelope, obtenha também uma referência independente atualizada.
4. Em `BLOCKED`, confira assinatura, escopo, digest, chave e resultado do ensaio. Se `missing_contexts` incluir `postgres-governance`, proponha ao dono da branch sua inclusão como check obrigatório, mantendo os checks existentes e a atualização estrita. Para `strict=false`, solicite aprovação para exigir atualização estrita da branch. Se essas condições coexistirem, o diagnóstico lista ambas. Qualquer mudança depende de autorização específica e verificação posterior.
5. Mesmo com todos os papéis aprovados, o ensaio demonstra somente a coerência das declarações sintéticas. A medição real de recuperação, a coleta independente da proteção, a custódia da referência mais recente e a aprovação humana continuam pendentes.
