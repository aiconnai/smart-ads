# Identidade da cerimônia e continuidade do journal

O ensaio reproduz o bloqueio por mudança de checkpoint quando o inventário original inclui o arquivo inteiro de referências da CLI v1. O hash do arquivo muda inclusive quando a release permanece igual. O novo contrato aplica-se a cerimônias novas, sem alterar o significado de recibos antigos.

- A identidade de release agrega os localizadores canônicos de 7A e GOV1 finais. A admissão exige separadamente o [verificador de origem](RELEASE_ADMISSION.md).
- A identidade de cerimônia inclui a release, os digests integrais do inventário e das referências imutáveis, run, destinos, configuração dos adaptadores, slots e teto de incerteza. Na inscrição, use `split_pins` no manifesto aprovado. Guarde `host` e `composition_digest` separadamente e forneça o mesmo conjunto imutável ao executor e a todas as verificações da cerimônia. Toda chave desconhecida continua vinculada.
- A observação contém o digest da composição com a amostra de relógio, limites temporais, fase e hashes dos arquivos privados. A máquina e seu caminho podem mudar após isolamento comprovado do escritor anterior. A inspeção verifica o mesmo inventário e o checkpoint sob bloqueio local.

## Operação restrita

1. Use `ceremony_identity.inspect_checkpoint(contract, evidence, pins, dependencies)` para inspecionar o início novo. O contrato contém o checkpoint inicial cadastrado de forma independente. Nunca cadastre como nova uma execução já iniciada.
2. Guarde o objeto `checkpoint` e seu `checkpoint_digest` em custódia externa ao volume. O supervisor deve controlar o último digest por cerimônia e permitir apenas uma inscrição inicial.
3. Na substituição, forneça o último objeto como `previous`, a cabeça protegida como `trusted_previous_digest` e o digest da cópia aprovado em canal independente como `trusted_checkpoint_digest`. Nunca derive esses valores da cópia apresentada. A fase precisa avançar de novo para selado, publicação incerta ou conclusão, podendo pular etapas. Os arquivos anteriores devem permanecer idênticos. Repetição de fase e coleta incerta exigem análise separada. Use a inspeção de substituição para consultar uma fase já registrada sem avançar.
4. Após PASS, publique o novo digest somente por atualização condicional contra a cabeça anterior. Sem essa operação externa, a função pura não detecta a reapresentação de todos os insumos antigos nem arbitra escritores concorrentes. Preserve os recibos em ambiente restrito.

O relógio deve vir de fonte autenticada independente. A inspeção compara instante e limite inferior e aceita a mesma observação em uma reprodução offline. Nenhum resultado prova atualidade para despacho, concede autoridade ou substitui o exame completo dos recibos pelo executor.

Para journals antigos, preserve arquivo, referências originais e mecanismo de leitura da versão original. Não remova campos retroativamente, não regrave o inventário e não repita a coleta. Na ausência do material original, suspenda a recuperação e reconcilie com o responsável pela confiança.
