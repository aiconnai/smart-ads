# Custódia e exclusão em ensaio sintético

Uma instância de `SimulatedCustody` representa uma autoridade independente para uma única cerimônia. Compartilhe essa instância entre todos os supervisores e preserve-a quando o executor for substituído. O único destino é uma lista em memória de marcadores inertes, sem chamada de provedor, publicação ou acesso a conta.

1. Verifique o [checkpoint](CEREMONY_IDENTITY.md) com `inspect_checkpoint`. O supervisor recebe separadamente o digest aprovado do recibo inteiro. Esse digest difere do digest dos arquivos do journal.
2. `enroll(inspection, trusted_digest)` inscreve uma única vez e entrega a primeira concessão. Somente o supervisor usa `replace(lease, expected_digest)` após isolar o executor antigo. A substituição incrementa a geração e invalida imediatamente o objeto anterior. Copiar só a geração não concede acesso.
3. Para cada gravação, `write(lease, expected_digest, marker)` verifica concessão e cabeça sob a mesma trava da gravação. Use identificadores sintéticos únicos. Não separe a verificação da escrita.
4. Após nova inspeção, `advance(lease, inspection, trusted_digest)` compara o predecessor com a cabeça e valida a sucessão antes de atualizar. A concessão permanece, a referência anterior perde a validade. Em disputa, pare o perdedor e reconcilie o estado.
5. `set_available(False)` suspende escritas e progressão. Restabelecer o serviço não reativa uma concessão interrompida. Após reconciliação e isolamento, o supervisor precisa obter nova concessão com `replace`.

## Observação posterior na mesma fase

`reobservation.reobserve(contract, evidence, pins, dependencies, head=..., trusted_head_digest=..., trusted_checkpoint_digest=...)` gera uma observação `smart_ads/ceremony_observation/v1` sem criar checkpoint nem mover a cabeça. Exige:

- relógio assinado por chave ativa de papel `clock` no registro fixado;
- instante estritamente posterior e limite inferior sem regressão;
- mesma fase, mesmo escopo e journal idêntico ao registrado na cabeça;
- inventário ainda dentro das janelas.

Para encadear, informe `previous` e `trusted_previous_digest` da última observação. `observe(lease, resultado, observation_digest)` guarda o piso de tempo na autoridade, e `advance` recusa sucessor anterior a ele. O piso fica em memória. `inspect_checkpoint` e a conferência `successor` não o conhecem.

A função pura `assess(checkpoint, trusted_head_digest)` compara um checkpoint já inspecionado com a cabeça independente. Não comprova atualidade, posse da concessão ou existência de supervisão externa. Um PASS é sempre sintético.

O teste usa threads e uma trava em memória. A separação entre supervisor e escritor é lógica. Se a autoridade for perdida, interrompa o ensaio. Recriá-la vazia não recupera seu histórico. A versão persistente está em [exclusividade no PostgreSQL](POSTGRES_FENCE.md), também restrita a ensaio. Para operação real ainda são necessárias persistência externa, autorização de supervisores, isolamento de máquinas e aplicação da exclusividade pelo próprio destino.

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -W error tests/readiness_ops/test_custody.py
```
