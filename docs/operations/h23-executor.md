# H2.3.A · Executor local de uso único

Use `python -m tools.runtime_host.offline_executor DIRETORIO` com o pacote
JSON em stdin. Use exclusivamente diretório privado descartável, sem links,
com a custódia sintética inicializada, evidências v3, arquivo de aceitação
e referências independentes. O contrato de exemplo está em
`tests/readiness_ops/test_h23_executor.py`. Forneça o perfil observado,
a admissão, a âncora, o relógio e a aprovação calculada fora do executor.
As chaves de teste são públicas. O ensaio não constitui autorização.

O processo recalcula v3, gera os localizadores pelo manifesto e grava uma
única ponta em result.sqlite. Saída zero exige PUBLISHED local. Preserve o
diretório após qualquer falha. Não repita uma admissão consumida. Use a
reconciliação antes de qualquer decisão. O caminho PostgreSQL é exercitado
separadamente no serviço descartável do CI.
