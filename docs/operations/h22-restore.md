# H2.2.E · Recuperação isolada

Prepare o plano fora do conjunto restaurado. Fixe seu digest, os identificadores
de sistema, manifesto, cerimônia, geração revogada na origem, checkpoint,
versões exatas dos objetos e inventário de banco, volume, livro e objetos.
Não use a versão mais recente como substituta. Exija origem cercada e destino
isolado, vazio e distinto antes da cópia. Não forneça conexão real ao ensaio.

Use `private_restore.rehearse` com adaptadores locais. O ensaio exercita
arquivos reais temporários e banco simulado. Verifique depois da cópia a
revogação, o checkpoint e o inventário recomposto. Não autorize o destino.
Para PITR futuro exija evidência independente do ponto recuperado, da linha
temporal e da ausência de tentativas posteriores não reconciliadas.

Forneça limites em milissegundos UTC incluindo incerteza. Meça da primeira
data recuperável do corte escolhido até o último instante possível do incidente
e do início possível do incidente até a conclusão da validação humana.
Limites inclusivos de 5 e 30 minutos. Falha, ambiguidade ou estouro mantém
a quarentena, sem repetição automática. Os tempos sintéticos não medem SLA.

Regressões em `tests/runtime_host/test_h22_restore.py`.
