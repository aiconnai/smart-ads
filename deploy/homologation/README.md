# H2.2.B · Perfil privado de ensaio

Os dois modelos contêm marcadores deliberadamente inválidos. Não use os
manifests públicos de MCP para esta janela. O perfil não publica serviços.
O relógio precisa de rede privada isolada e piso persistente. O executor
precisa de journal exclusivo. Um processo de cada tipo por janela.

## Antes de solicitar autorização

1. Fixe por canal independente nomes exclusivos, região, duas imagens por
   digest e fim da janela em UTC. O relógio e o executor precisam de imagens
   com entradas próprias. Não reutilize o ponto de entrada MCP.
2. Renderize cópias privadas dos modelos. Compare com as referências e com
   observações independentes de ingresso, saída para provedores, reinício e
   contagem de processos. Use `tools.runtime_host.private_profile.inspect_profile`.
   O [teste](../../tests/contract/test_h22_profile.py) exemplifica os argumentos.
3. Exija controle de rede externo e prova de bloqueio nos dois sentidos.
   A variável de ambiente declara a intenção. Não configura firewall.
   A função não autentica capturas, cria recursos ou interrompe máquinas.
4. Registre supervisor, orçamento, alerta de 80%, expiração de até duas horas
   e responsável pela parada fora do executor. Não renove automaticamente.
5. Na expiração, falha ou incerteza, suspenda entradas, revogue o escritor,
   preserve o journal e peça parada externa. Confirme ausência de processos
   e reinício desativado em nova captura com `stopped=True`. Verifique banco,
   retenção e custos separadamente. Sem evidência, mantenha o bloqueio.

`PROFILE_MATCH` e `STOPPED` descrevem somente as capturas recebidas.
Nunca representam permissão para provisionar ou executar a certificação.

O perfil inicial restringe o relógio ao loopback. Antes de prover, valide um
canal privado autenticado entre máquinas e revise o perfil. Não abra o relógio
na Internet. O supervisor deve observar a configuração efetiva sem segredos
em `config` e o total de máquinas, inclusive paradas, em `total`. A política
de reinício segue a [referência Fly](https://fly.io/docs/reference/configuration/).
