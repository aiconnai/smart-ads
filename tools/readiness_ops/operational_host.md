# Contrato do executor 7B e substituição do host

Decisão da Rodada 2 para o [ADR-0002](../../docs/adr/ADR-0002-runtime-infrastructure.md).
Manter um executor por cerimônia em uma máquina dedicada com volume POSIX
persistente de escritor único. Uma Fly Machine só é elegível após comprovar
essas propriedades. Desativar réplicas concorrentes e reinício com volume vazio.
A razão é que o journal do CertificationRunner sobrevive ao processo e o
bloqueio POSIX coordena processos locais cooperativos. Ele não impede uma
segunda máquina de usar uma cópia do volume. O supervisor precisa impedir o
acesso do executor antigo ao volume e aos provedores antes da substituição.
O estado protegido e os recibos de consumo continuam independentes do disco.

## Preparação restrita

1. O operador responsável atesta persistência com reabertura após reinício,
   isolamento do escritor anterior e supervisão externa com alertas de ausência
   de heartbeat. Guardar recibos separados. Só então definir respectivamente
   persistent, fenced e supervised em HostContract. São declarações de
   configuração confiável, não medições. Os três campos nascem desativados.
2. Em uma cerimônia nova e sob custódia, reservar um diretório absoluto
   exclusivo 0700, sem links, do usuário executor. Preparar executor.lock
   regular 0600 com os bytes ASCII do content_digest do contexto de migração,
   incluindo sha256: e sem quebra de linha. Não reutilizar o diretório nem
   trocar o arquivo. Registrar checkpoint_digest(journal, run_digest) fora do
   volume por canal independente. O digest identifica conteúdo e não detecta
   uma cópia idêntica ou rollback sem a âncora externa atualizada.
3. Fixar os provider_target_ref aprovados do candidato Pipeboard e da
   referência Meta em candidate_target e reference_target. Obter os pins e os
   envelopes conforme a [cerimônia](CEREMONY.md). Usar o instante e a incerteza
   provenientes do relógio confiável. Nunca criar pins ou o checkpoint esperado
   a partir do pacote apresentado na admissão.
4. Chamar tools.readiness_ops.operational_host.assess(config, evidence, pins,
   at=at, uncertainty_ms=uncertainty_ms). O diagnóstico só aceita início novo,
   compara o inventário assinado e mantém o bloqueio durante a inspeção local.
   PASS expira com a observação e não reserva a máquina. Nenhuma credencial é
   materializada. A disponibilidade dos adaptadores reais permanece pendente.

## Interrupção ou divergência

Parar despachos e desativar o executor anterior. Conservar o volume e os
recibos, bloquear outra réplica e restaurar em isolamento. Conferir a última
âncora externa, os recibos protegidos, o ledger e o estado do journal.
Nunca apagar uma intenção, recriar executor.lock, atualizar a referência para
fazer o diagnóstico passar ou repetir uma chamada. Havendo intenção, encaminhar
para recuperação por consulta aos recibos existentes. Evidência ambígua,
checkpoint ausente ou impossibilidade de isolar o escritor antigo exigem
quarentena e revisão humana. Só iniciar novo ciclo após decisão independente.

Este módulo não implementa despacho. Uma composição futura precisará manter
o bloqueio durante toda a operação, verificar consumo e estado protegido,
revalidar antes da reserva e do socket e aplicar o Gate 3. O
[OfflineHost](execution_host.md) continua exclusivamente sintético.
