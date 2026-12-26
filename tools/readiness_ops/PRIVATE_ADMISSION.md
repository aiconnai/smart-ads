# H2.B · Admissão ao ensaio sem rede

O revisor recalcula a decisão v3 com as evidências originais, confere a
release OCI pelo digest e registra o manifesto aprovado. Use um desafio novo
por ação. O digest da imagem deve vir da release independente. A revisão
sintética não inspeciona o registro OCI nem autentica o operador humano.

O manifesto fixa dois destinos reservados, caminho, timeout, tamanho máximo,
chave do relógio, composição, descritores, contrato e decisão. Qualquer mudança
exige nova revisão. Confira a ponta com o custodiante antes de usar `admit`.
O recibo do revisor só vale uma vez. Compare as referências antes e durante o
consumo. Se o resultado for incerto, suspenda e confira o registro de consumo.

`ADMITTED` vale exclusivamente para a simulação offline. A função não cria
transportes, concede acessos ou autoriza publicação. Falhas retornam
`BLOCKED`. Consulte [custódia](PRIVATE_CUSTODY.md) para os limites da simulação.

Teste com `python -m pytest tests/readiness_ops/test_private_admission.py`.
