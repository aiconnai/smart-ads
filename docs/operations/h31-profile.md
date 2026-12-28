# H3.1 · Perfil privado estrito de homologação (offline)

Este perfil é independente e preserva integralmente o perfil H2.2. Os modelos
`deploy/homologation/h31-clock.fly.toml` e `deploy/homologation/h31-executor.fly.toml`
contêm marcadores `REPLACE_*` deliberadamente não implantáveis. Não reutilize
manifests públicos de MCP nem habilite efeitos operacionais, retentativas ou release.

## Invariantes exigidas

1. **Duas máquinas isoladas**: exatamente 1 máquina de relógio (`h31-clock`) e
   1 de executor (`h31-executor`), com prefixo `smart-ads-h31-<id>-{clock,executor}`
   em `gru`, `total = 1` por papel e `restart.policy = "never"`.
2. **Sem exposição pública ou egresso a provedores**: nenhum `[http_service]`,
   `[[services]]`, `[processes]` ou porta pública. Variáveis `[env]` como
   `SMART_ADS_EGRESS = "deny"` e `SMART_ADS_CLOCK_AUTH_REQUIRED = "true"`
   **declaram apenas intenção e não aplicam firewall nem autenticam tráfego**.
   O bloqueio de ingresso/egresso e a autenticação do canal precisam ser
   comprovados por observações externas confiáveis.
3. **Canal privado autenticado do relógio**: o relógio vincula-se somente a
   `fly-local-6pn` e o executor aponta para `<clock_app>.internal` (ou
   `gru.<clock_app>.internal`). Loopback (`127.0.0.1`, `::1`, `localhost`),
   wildcard (`0.0.0.0`, `::`) e endereços públicos bloqueiam o perfil.
4. **`/authority` separado, durável e exclusivo do supervisor**: cada máquina
   Fly monta somente seu próprio volume em `/data` (`h31_clock` e `h31_executor`),
   pois máquinas Fly suportam um único volume e `fly.toml` não define ACLs.
   `/authority` deve residir fora de `/data` e fora do rollback do executor, com
   armazenamento durável distinto e acesso exclusivo do supervisor (sem acesso
   de `executor` ou `clock`), confirmado em `observations["authority"]`.
5. **Identidades não-root únicas**: `executor`, `clock` e `supervisor` devem
   operar com `user`, `uid` e `gid` não-root (`1..65533`, sem `root`/`nobody`)
   estritamente distintos entre si.
6. **Proveniência independente e atestações por papel**: as duas imagens devem
   ser fixadas por digest `@sha256:...` distintos e vinculadas ao **mesmo git
   SHA completo (40 hex)** e repositório via proveniência externa independente
   (`observations["provenance"]`), além de atestações distintas verificadas por
   papel (`observations[papel]["attestation"]`).
7. **Janela máxima de 2 horas**: ambas as máquinas compartilham o mesmo
   `SMART_ADS_EXPIRES_UTC`, sempre com duração `<= 7200s` a partir de `at`.

## Procedimento de verificação e encerramento

1. Renderize cópias privadas dos dois modelos H3.1 com os pinos fixados fora
   da banda. Não inclua segredos em `fly.toml` nem nas capturas `config`.
2. Colete capturas externas confiáveis de máquinas, rede, `/authority`,
   identidades, proveniência e atestações no mesmo instante UTC `at`, e valide
   com `tools.runtime_host.h31_profile.inspect_profile(files, pins, observations, at=at)`.
   O smoke positivo OCI é executado separadamente na integração.
3. Na expiração, falha ou incerteza: suspenda entradas, revogue o escritor em
   `/authority`, preserve `/data` e `/authority`, interrompa ambas as máquinas
   externamente e execute nova captura com `stopped=True`, confirmando
   `running = 0`, `state = "stopped"`, `auto_start = false`, `auto_restart = false`
   e `writer_revoked = true`.

`PROFILE_MATCH` e `STOPPED` descrevem apenas as capturas fornecidas e sempre
retornam `effect_authorized = False`, `dispatch_available = False` e
`release_authorized = False`. Nunca autorizam provisionamento, retentativas,
efeitos operacionais ou release. Na ausência de evidência, mantenha `BLOCKED`.

O CI inspeciona o usuário configurado e o efetivo das duas imagens locais.
O executor usa h31_executor (10001) e o relógio h31_clock (10002), cada qual
com seu grupo. A região observada de ambas as máquinas deve ser gru.
O teste em loopback confere a chave, o registro, o desafio e a assinatura.
