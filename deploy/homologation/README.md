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

## H2.3.B · Imagens locais

Na raiz, use `sh deploy/homologation/build-local.sh clock` e, após integrar A,
`sh deploy/homologation/build-local.sh executor`. O contexto é o commit local
sem arquivos ignorados. A base linux/amd64 é fixada por digest. Não envie as
imagens ao registro. O executor aceita um pacote sintético por stdin e exige
um diretório descartável exclusivo em /data. Sem configuração o relógio deve
recusar a partida. Nenhuma chave está incluída nas imagens.

Use `python -m pytest tests/runtime_host/test_h23_clock.py` para verificar
comunicação entre processos via loopback, assinatura, parada e reinício com
piso persistente. A prova local não demonstra conectividade entre máquinas.
Não publique portas. Mantenha a implantação bloqueada até comprovar rede
privada, autenticação, desligamento e negação de saída externamente.

Prepare o pacote para o caminho absoluto do journal dentro do contêiner.
O alvo padrão usa /data. Mover a cópia para outro caminho sem preparar nova
evidência bloqueia o checkpoint. O executor inclui o ADR-0001 exigido por D4.

O supervisor exige também /authority, persistente e separado de /data.
O CI roda `bash deploy/homologation/smoke.sh` em Linux, constrói os dois
alvos e testa a recusa com rede desativada e diretórios vazios efêmeros.
Isso verifica as entradas e seus códigos de saída, sem publicar imagens.
Para um ensaio com admissão, preserve a autoridade fora do rollback do executor.

## H3.1 · Conferência do build local

O teste de CI confere a revisão gravada nas duas imagens e executa uma
consulta assinada ao relógio em loopback, dentro do contêiner sem rede.
O vetor público de teste é injetado por stdin e fica apenas no tmpfs.
O artefato `h31-images` registra o SHA e os dois digests de configuração
Docker locais. Eles permitem identificar as imagens do ensaio, mas ainda
é preciso atestar a proveniência do manifesto OCI antes de qualquer uso
privado. Nenhuma imagem é enviada a um registro.

No mesmo job, após instalar os pacotes de teste fixados, rode
`bash deploy/homologation/h31-smoke.sh`. O script usa o inventário
de `RUNNER_TEMP` criado pelo passo anterior. Ele assina uma amostra
sintética no host e monta apenas a referência pública em leitura.
O supervisor usa a imagem do executor com UID 10003, rede desativada
e uma reserva efêmera. A segunda invocação no mesmo diretório deve
bloquear a repetição. O worker Python recebe dados por stdin e usa
o mesmo UID do supervisor neste teste. Verifique o isolamento por
identidade e volume em ambiente privado antes de qualquer uso real.
O [roteiro de integração](../../docs/operations/h31-rehearsal.md)
delimita o que este teste demonstra.
