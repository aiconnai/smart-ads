# Runbook Operacional — Ensaio Sintético Offline H3.1

## Escopo e Invariantes de Segurança
O comando `tools.runtime_host.h31_rehearsal` é **exclusivamente de verificação offline** para o ensaio sintético Smart Ads H3.1. Ele **nunca** cria infraestrutura, consulta rede/provedores, grava banco de dados, publica artefatos nem autoriza efeitos operacionais, retries ou release.

Toda saída JSON preserva invariantes fechados:
- `synthetic=true`, `operational="BLOCKED"`, `dispatch_available=false`, `release=false`, `retry=false`, `effect_authorized=false`
- Apenas digests `sha256:` seguros e códigos fechados (`VERIFIED_OFFLINE` ou `BLOCKED`), sem payloads brutos, segredos ou mensagens de erro brutas.

## Pré-requisitos do Diretório `/authority`
1. Diretório `/authority` pré-existente, pertencente exclusivamente ao usuário supervisor, permissão exata `0700`, sem symlinks em nenhum componente do caminho.
2. Arquivo regular `/authority/trusted.json` (sem symlinks nem hardlinks extras) contendo o snapshot protegido:
   `{keys, revoked, at, run, files, pins, observations}` com chaves Ed25519 em hexadecimal minúsculo canônico (64 caracteres) e amostra externa de relógio sintético `at` (nunca relógio do host ou do solicitante).
3. Envelope em `stdin` JSON estrito e limitado (`{manifest, signatures, pair}`) com assinaturas em hexadecimal minúsculo canônico (128 caracteres), `manifest.synthetic_run_digest == trust.run`, `manifest.authority_intent_digest` vinculado ao JCS de `{run, files, pins, observations}`, `pair_digest` ao JCS de `pair`, `image_pins` aos dois sufixos de digest de `pins.images` e `expires_utc == pins.expiry`.

## Execução
```bash
python -m tools.runtime_host.h31_rehearsal /authority < envelope.json
```

- **Exit `0` (`VERIFIED_OFFLINE`)**: perfil (`h31_profile.inspect_profile`), atestação (`h31_identity.verify`), comparação isolada (`h31_pair.compare`) e reverificação do mesmo snapshot + janela monotônica aprovados.
- **Exit `1` (`BLOCKED`)**: qualquer violação de esquema, permissão, assinatura, perfil, divergência de par, revogação, deriva, troca de snapshot, regressão de relógio, expiração ou replay.

## Persistência, Crash e Replay
Antes de invocar `h31_pair.compare`, o supervisor persiste sob `/authority` via `O_EXCL` + `fsync`:
- `<run_hex>`: reserva única da execução;
- `<run_hex>.intent`: registro da intenção verificada.

Somente após sucesso completo e reverificação final, persiste `<run_hex>.result` em modo somente leitura (`0400`).

**Regra de incidente**: **nunca** remover ou limpar `<run_hex>`, `<run_hex>.intent` ou `<run_hex>.result`. Em caso de crash, divergência, revogação ou bloqueio, o ensaio permanece interrompido e qualquer replay retorna `BLOCKED`; novo ensaio exige nova execução sintética com novo `run` e nova atestação.

## Evidência de integração

Use o [roteiro de aceitação](certification-7b.md) e os mapas de
[preparação](../bpmn/preparacao-7b.pdf), [comparação](../bpmn/certificacao-7b.pdf)
e [continuidade](../bpmn/continuidade.pdf). No CI confira os passos abaixo.

1. `DuckDB integration` verifica usuários e revisão das imagens, executa o
   desafio do relógio em loopback e compara duas fontes assinadas no
   contêiner sem rede. A segunda execução precisa recusar a reserva usada.
   A hora da comparação vem de uma captura de teste independente.
2. `postgres` valida os casos obrigatórios da matriz, incluindo a permissão
   por canal separado e a recuperação conjunta. Confira no recibo a revisão
   testada, o digest da matriz, a igualdade de obrigatórios e aprovados e zero
   casos ignorados. Confira também `h31-continuity.json` no artefato separado.
3. O supervisor grava primeiro em `.pending` e só cria `.result` após
   proteger o conteúdo. Se houver erro, arquivo pendente ou confirmação
   perdida, preserve tudo e investigue. O modo 0400 restringe escrita,
   mas não impede um proprietário de modificar o arquivo posteriormente.

Os casos de banco são independentes da CLI. A captura simulada não comprova
frescor de relógio remoto, persistência após perda do host ou isolamento
entre usuários de infraestrutura real. O [ensaio OCI](../../deploy/homologation/README.md)
usa armazenamento efêmero. Mantenha a operação real bloqueada.
