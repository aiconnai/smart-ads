# H1.D · Plano de homologação privada da 7B

**Somente planejamento.** O estado é `BLOCKED`, com `effect_authorized=false`. Este plano não concede acesso, autoriza gastos ou altera a proteção da branch. O exercício futuro H1.E usará dados sintéticos sem contato com provedores de anúncios. Acesso às fontes, credenciais operacionais e certificação real exigem decisões posteriores distintas.

## Aprovações independentes

| Decisão | Responsável | Evidência necessária antes de avançar |
| --- | --- | --- |
| Preparação offline | Engenharia | Contrato, composição privada desativada e testes de privilégios mínimos no PostgreSQL descartável aprovados no mesmo SHA |
| Política da branch | Dono do repositório | Aprovação específica da alteração, fotografia da configuração anterior e ensaio dos checks em PR |
| Ambiente e despesas | Dono do orçamento e operações | Cotação regional, teto, prazo de expiração, responsáveis e plano de desligamento aprovados por escrito |
| Exercício H1.E | Supervisor e custodiante independente | Release pelo digest, relógio e referências vigentes, escritor exclusivo, isolamento e restauração demonstráveis |

## Política proposta para a main

O responsável pela release deve consultar a [lista de verificações](acceptance-7b.md) e registrar a configuração efetiva de proteção e regras herdadas antes de qualquer decisão. O cenário de referência é `strict=true` com `pytest` e `oci-governance`. Os três jobs agregadores já existem. A proposta acrescenta **postgres-governance** aos requisitos da branch.

1. Confirmar os três resultados no mesmo SHA de PR e a origem GitHub Actions de cada check. Se a origem ou o nome forem ambíguos, suspender.
2. Se a observação mostrar `strict=false`, bloquear o avanço e exigir aprovação específica para habilitar a atualização estrita. Somente após aprovação, exigir a união dos contextos atuais com os três previstos no [diagnóstico](../../tools/readiness_ops/HOMOLOGATION.md). Manter atualização estrita, vínculos de aplicação, contextos adicionais, revisões, restrições e demais regras vigentes.
3. Reler a configuração e comparar com a fotografia anterior. Em PR de validação, constatar o bloqueio enquanto PostgreSQL estiver pendente e a liberação apenas após todos os requisitos. Não usar bypass.
4. Se o resultado divergir, suspender merges. O dono deve aprovar a reversão específica. Reverter somente o acréscimo desta intervenção, conciliando mudanças concorrentes e conferindo novamente a proteção. Com PostgreSQL ausente, manter a homologação bloqueada.

## Inventário proposto

Parâmetros de referência do [ADR-0002](../adr/ADR-0002-runtime-infrastructure.md). O manifesto abaixo é uma entrada de revisão offline. Não contém identificadores de contas ou endpoints.

```json
{
  "phase": "H1.D",
  "effect_authorized": false,
  "provider_access": false,
  "protection": {
    "strict": true,
    "preserve_existing": true,
    "minimum": ["pytest", "oci-governance", "postgres-governance"]
  },
  "fly": {"region": "gru", "size": "shared-cpu-1x", "memory_mb": 1024, "writers": 1, "journal_gb": 2},
  "clock": {"region": "gru", "machines": 1, "volume_gb": 1, "independent": true},
  "neon": {"region": "aws-sa-east-1", "major": 18, "direct": true, "suspend_timeout_seconds": -1, "history_retention_seconds": 604800},
  "ledger": {
    "lock": "pg_advisory_lock",
    "scope": "session",
    "sessions": 2,
    "same_schema_key": true,
    "holder": "pg_advisory_lock_shared",
    "recovery": "pg_try_advisory_lock",
    "while_held": false,
    "after_disconnect": true,
    "on_loss": "suspend_and_quarantine"
  },
  "recovery": {"ledger_export_seconds": 60, "joint_interval_seconds": 240, "rpo_seconds": 300, "rto_seconds": 1800, "audit_days": 365, "monthly_drills": 1},
  "budget_usd": {"month_hours": 730, "base": 58.25, "drill_hours": 2, "drill_increment": 2.27, "month_with_drill": 60.52, "month_limit": 80, "alert_pct": 80, "drill_limit": 3}
}
```

### Sequência futura após aprovação

| Etapa | Responsável | Configuração e prova de saída |
| --- | --- | --- |
| 1. Delimitar | Operações | Registrar ambiente isolado, finalidade, SHA, digest OCI, responsável e expiração em UTC. Conferir recibo de push na main, tentativa e manifesto. Bloquear rotas de produção, provedores e entrada pública. |
| 2. Preparar persistência | Administração do banco | Neon PostgreSQL 18 pago em São Paulo, primário direto sem `-pooler`, TLS verificado, always-on e PITR de pelo menos 7 dias. Conferir parâmetros efetivos, versão, privilégios mínimos e bloqueio de gravação direta. Separar migração, execução, supervisão e restauração. |
| 3. Separar custódia | Custodiante | Tigris com objetos privados, retenção e Object Lock conferidos, âncora independente e destino de backup em conta separada. Proibir a identidade do executor de apagar ou substituir âncoras e cópias. Confirmar residência, acesso e retenção antes de gravar. |
| 4. Preparar executor | Supervisor | Fly.io em São Paulo, imagem sem estado, um único escritor ativo. Montar journal exclusivo em volume persistente fora da imagem. Prever outra máquina sempre ativa para o [relógio autenticado](../../deploy/fly/clock.fly.toml) com volume exclusivo de 1 GB para o piso. Manter o relógio restrito à rede privada do ensaio. Verificar lease, geração, piso e relógio autenticado independente. Validar revogação da concessão anterior antes de substituir o escritor. |
| 5. Ensaiar | Operador | Usar somente transportes simulados. Exportar o ledger a cada minuto. Seguir a sequência de captura e restauração abaixo. Interromper a prova se a exportação atrasar ou se qualquer escritor escapar do controle do supervisor. |
| 6. Avaliar | Revisor independente | Confrontar checkpoint, referência mais recente, piso temporal, geração e marcas de início. Negar reentrada quando houver dúvida. Registrar [tempo, volume e memória](../../tools/runtime_host/joint_capacity.md), RPO observado de até 5 minutos e RTO de até 30 minutos, incluindo a reconciliação. Repetir mensalmente enquanto ativo. |

Uma janela configurada de sete dias não comprova que sete dias de histórico já estejam disponíveis. Documentar a cobertura observada. A liberação da quarentena depende de reconciliação assinada e evidência independente atual. Sem essa prova, preservar bloqueio mesmo se a restauração técnica terminar.

### Prova de recuperação conjunta e PITR

1. Na janela de carga sintética, iniciar uma captura a cada 4 minutos. Suspender entradas, parar o executor, o supervisor da cerca e todos os demais escritores do banco, volume e conjunto de objetos antes da cópia. Confirmar a parada e o último evento exportado. Se a parada exigir intervenção, registrar o atraso. Não presumir que a meta foi cumprida.
2. O [backup conjunto](../../tools/runtime_host/joint_backup.md) copia somente o banco e o volume local. Uma etapa adicional de H1.E deve inventariar os objetos Tigris referenciados pelos heads, materializar as versões exatas no volume local e verificar tamanho e SHA-256. Guardar no manifesto de objetos a chave opaca, versão, tamanho e digest por item. Vincular o manifesto à cerimônia, geração e checkpoint. Se faltar essa etapa, bloquear o ensaio.
3. Capturar banco, journal e objetos materializados com os escritores ainda parados. Conferir a estabilidade das referências antes e depois. Guardar a cópia cifrada no destino independente e fixar juntos, em canal externo assinado, os digests dos dois manifestos, o instante recuperável e a referência do ledger exportado. Retomar a carga somente após validar o conjunto. Suspender se o último ponto recuperável ficar mais de 5 minutos atrás do relógio vigente.
4. Simular falha inesperada durante a carga entre capturas, sem cópia final. Isolar a origem e restaurar a última referência aprovada em destino vazio de outro cluster, sob quarentena. Reidratar os objetos em bucket Tigris isolado, conferir cada digest e registrar a correspondência entre versões. Todo head deve resolver para o conteúdo esperado. Rejeitar divergências ou itens ausentes.
5. Em prova separada R-03, restaurar via PITR gerenciado no Neon em branch isolada no instante T. Comparar contagens e digests com o registro externo em T. Conferir que eventos posteriores não foram incorporados e que autorizações consumidas depois de T não podem ser reutilizadas. Conservar a quarentena até reconciliação assinada.
6. Para cada prova, medir da última referência recuperável até a falha (RPO) e da falha até a retomada validada (RTO). Não descontar espera do operador. Medir o pior caso e preservar as duas séries separadamente. A frequência de captura é uma hipótese sujeita a validação.

### Prova obrigatória de exclusão no ledger · D5

O supervisor deve exigir o teste abaixo em H1.E antes de aceitar a etapa 4. A trava de sessão `pg_advisory_lock` do [ledger](../../tools/provider_runtime/README.md) protege a exclusão entre execução e recuperação. A geração do escritor da cerimônia não substitui essa trava.

1. Identificar duas sessões diretas A e B no mesmo primário, com PIDs distintos, `lock_timeout` e `statement_timeout` finitos e a mesma chave derivada do esquema. A mantém `pg_advisory_lock_shared` durante uma operação sintética. Confirmar que a trava persiste após o commit da reserva.
2. Em B, `pg_try_advisory_lock` exclusivo deve retornar falso enquanto A mantiver a trava. Se retornar verdadeiro, suspender o exercício. Preservar a evidência de falha e isolar o destino.
3. Simular a perda de A. Suspender novas entradas e a finalização pelo escritor antigo. Manter o ledger em quarentena. Depois de confirmar o encerramento de A, B deve conseguir a trava exclusiva dentro do prazo. Uma aquisição bem-sucedida permite examinar o incidente, sem liberar nova coleta.
4. Exigir recuperação explícita, reconciliação assinada e liberação da trava exclusiva antes de considerar a retomada. Preservar `in_doubt` diante de resultado incerto. Guardar no relatório restrito a versão, a distinção das sessões, a ordem dos eventos, os dois resultados e a recusa da finalização. Qualquer ausência ou timeout mantém a suspensão.

Referência para os cenários de queda e disputa no [CI PostgreSQL descartável](../../tests/provider_runtime/test_postgres_provider_runtime.py). Este plano não executa a prova no alvo.

## Orçamento de referência em USD

Referências públicas consultadas em 2026-12-26 UTC. O cálculo estima um ambiente por 730 horas e um exercício adicional de duas horas. Não há autorização de compra. Revalidar preços, disponibilidade regional e cobranças mínimas no dia da decisão.

| Parcela | Hipótese de planejamento | USD |
| --- | --- | ---: |
| Máquinas | Duas reservas mensais hipotéticas de 12,00 em gru, uma para o executor e outra para o relógio. A [tabela Fly.io](https://fly.io/docs/about/pricing/) indica 6,70 para 1 GB em iad, sem confirmar esse preço em gru | 24,00 |
| Volumes | 2 GB de journal e objetos locais mais 1 GB do relógio × 0,15 por GB-mês | 0,45 |
| Banco | [Neon Launch](https://neon.com/pricing), 0,25 CU × 730 h × 0,106 por CU-hora, sem suspensão | 19,345 |
| Dados | 5 GB médios × 0,35 por GB-mês | 1,75 |
| Objetos | [Tigris Standard](https://www.tigrisdata.com/pricing/), 10 GB-mês entre objetos e cópias × 0,02 mais 100 mil operações A × 0,005 por mil, sem descontar franquias | 0,70 |
| Margem mensal | Provisão hipotética para histórico PITR, tráfego, demais requisições, snapshots, âncoras e observabilidade | 12,00 |

**Base mensal estimada de US$ 58,25.** O exercício reutiliza a máquina e acrescenta um destino temporário a 1 CU por 2 h, 5 GB por 2 h proporcionais a 730 h, dez mil operações A e US$ 2 de margem. O adicional é US$ 2,27, totalizando **US$ 60,52** ao mês com um exercício. Somar cada conjunto de parcelas sem arredondar. Arredondar apenas a base e o adicional, separadamente, ao centavo comercial antes de somá-los. Não inclui impostos, câmbio, novos planos de suporte, CI ou provedores de anúncios. Recalcular se o porte mínimo, a escala, os custos residuais de retenção ou a cobrança do destino diferirem.

### Limites e desligamento

- Propor teto de **US$ 80 por mês** e **US$ 3 adicionais por exercício**. O dono financeiro deve contabilizar inclusive compromissos de retenção e custos ainda não faturados. Sem limite verificável ou projeção confiável, não iniciar.
- Operações deve configurar alerta em 80% de cada teto e bloqueio de novos trabalhos ao atingir ou projetar o limite. Encerrar o exercício em até duas horas e revisar o ambiente a cada ciclo mensal. Não renovar automaticamente. O alerta do fornecedor sozinho não limita despesas.
- Em falha de relógio, perda de custódia, risco de acesso indevido ou expiração, suspender entradas, revogar o escritor e isolar o destino. Tratar efeitos incertos pelo [livro administrativo](../../tools/readiness_ops/PUBLICATION_CLOSURE.md). Proibir nova tentativa automática.
- Na expiração ou risco de ultrapassar o teto, acionar a parada reversível prevista na aprovação. Após isolar escritores e preservar evidências, impedir reinício automático, parar as duas máquinas Fly.io e suspender os computes Neon. Não destruir volumes, dados nem referências nessa etapa. Confirmar a parada por leitura independente. Se a suspensão não for possível, escalar imediatamente ao dono financeiro. A retenção e o armazenamento continuam faturáveis. Para reativar, exigir nova autorização e restaurar always-on antes de validar o relógio e a custódia.
- Antes da remoção, conferir cópia recuperável, referências externas e inventário de recursos. O responsável deve aprovar a lista exata de exclusões. Revogar acessos temporários e remover somente recursos de ensaio identificados. Verificar separadamente máquinas, volumes, snapshots, bancos, armazenamento e serviços ainda faturados.
- Preservar auditoria e logs restritos por 365 dias com digests e referências opacas, sem segredos, dados pessoais ou payloads. Manter objetos protegidos até o fim da retenção. Registrar responsáveis, custos remanescentes e data de revisão final.
