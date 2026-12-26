# H2.2.A · Supervisor de simulação

Use `private_supervision.run` somente com adaptadores locais confiáveis.
Não carregue callbacks de arquivos do pacote. A decisão é recalculada por
`private_admission.admit`; uma aprovação inválida bloqueia a simulação.

1. Confira a âncora por canal independente e a imagem por digest.
2. Entregue a amostra autenticada, a matrícula e a aprovação do revisor.
   O recibo de admissão consumido identifica a execução.
3. O simulador devolve concessão, instalação, identidade, antecessor e
   resultado candidato. Um aprovador distinto vincula a publicação a esses
   dados, à admissão e ao manifesto. Use outro desafio.
4. O adaptador de publicação deve validar a aprovação e consumir o recibo
   dentro da janela de commit. Confira a linha devolvida.
5. Em caso de erro depois da admissão, preserve o resultado QUARANTINED e
   suspenda o escritor. Não repita o ensaio. O estado relatado não revoga por
   si só sessões externas. O supervisor externo responde pela contenção.

Teste com `python -m pytest tests/readiness_ops/test_h22_supervision.py`.
Os adaptadores de teste não acessam provedores nem concedem autoridade real.
