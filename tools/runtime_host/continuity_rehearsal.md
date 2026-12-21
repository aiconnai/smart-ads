# Ensaio local de continuidade da Rodada 2

Execute com Python 3.12 ou posterior na raiz do checkout.

```sh
PYTHONPATH=src:. python -m tools.runtime_host.continuity_rehearsal
python -m pytest -W error -q tests/runtime_host/test_continuity*.py
```

O comando cria e descarta uma pasta temporária privada. Para inspecionar os arquivos, chame
`run_rehearsal(directory)` a partir de um processo dedicado com proteção
`if __name__ == "__main__"`. Passe um caminho absoluto, vazio e com modo 0700.
O ensaio usa os workers, os journals e a leitura de recibos de [continuidade](README.md).
Os exportadores são sintéticos e não carregam a configuração de produção.

1. Grave um evento e seu backup. Acrescente outro evento e simule falha de armazenamento.
2. Interrompa com SIGKILL um subprocesso após gravar apenas um fragmento da segunda cópia.
3. Confronte o journal com a presença do subprocesso antes e depois do SIGKILL.
   Avance o relógio monotônico simulado em 61 segundos sem renovar o heartbeat
   do processo morto, mesmo quando o journal ainda registra execução. Exija
   detecção de atraso do backup e alerta de RPO no ledger.
4. Restaure o último backup completo em outro arquivo SQLite. Confira o recibo, tamanho,
   digest, integridade e conteúdo antes de reiniciar. O evento ainda sem backup deve faltar.
5. Confira o alerta de interrupção na retomada, a nova cópia e os dois journals saudáveis.

`PASS` vale somente para o ensaio. `recovery_ms` mede a leitura e restauração local
até a validação do conteúdo. `restart_ms` mede separadamente a retomada local
dos workers até a confirmação dos recibos e sondas saudáveis. `simulated_gap_events=1` registra a perda simulada.
Em falha, descarte o ensaio e investigue em isolamento. Nunca promova o fragmento.

`operational_targets=NOT_EVALUATED` permanece obrigatório. Em ambiente autorizado,
validar separadamente o monitor externo, o arquivo de ledger e a âncora independente,
o backup PostgreSQL e a recuperação em outro destino com os verificadores do runtime.
Medir RPO de até cinco minutos e RTO de até trinta minutos, comprovar PITR de sete dias
e repetir o exercício mensalmente conforme o [ADR-0002](../../docs/adr/ADR-0002-runtime-infrastructure.md).
O ensaio não concede permissão para a 7B nem para operação real.
