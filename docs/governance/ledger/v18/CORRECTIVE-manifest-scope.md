# Escopo do recibo terminal v18

O `manifest_sha256` do [recibo terminal](terminal-receipt.json) corresponde
aos bytes das primeiras 21 linhas do [manifesto](manifest.jsonl). O hash
é `c9a0d3351dc154e8d04883ac095e1b6be4ad30a81d290081491d152ad8a45f8f`. A linha 22
foi anexada posteriormente e aponta à decisão sobre `sdf-003`. Seu próprio
registro declara `appended_after_terminal_receipt: true`. Preserve o manifesto
e o recibo originais ao conferir o digest.

O veredito terminal cobre as duas frentes validadas em [checks.json](checks.json).
O manifesto também enumera os pareceres de outras cinco frentes. A contagem do
recibo reflete o subconjunto validado, e a presença de pareceres adicionais no
manifesto registra sua inclusão no acervo. Leia os itens de outras frentes no
[conjunto de pareceres](lanes/) e confira sua disposição antes de usar qualquer
contagem como conclusão da revisão inteira.

A correção já registrada para `fd-101` permanece em
[CORRECTIVE-fd101-present.json](CORRECTIVE-fd101-present.json).
