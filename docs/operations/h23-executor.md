# H2.3.A · Executor local de uso único

Use `python -m tools.runtime_host.offline_executor DIRETORIO AUTORIDADE` com o pacote
JSON em stdin. Use exclusivamente diretório privado descartável, sem links,
com a custódia sintética inicializada, evidências v3, arquivo de aceitação
e referências independentes. O contrato de exemplo está em
`tests/readiness_ops/test_h23_executor.py`. Forneça o perfil observado,
a admissão, a âncora, o relógio e a aprovação calculada fora do executor.
As chaves de teste são públicas. O ensaio não constitui autorização.

O processo recalcula v3, gera os localizadores pelo manifesto e grava uma
única ponta em result.sqlite. Saída zero exige PUBLISHED local. Preserve o
diretório após qualquer falha. Não repita uma admissão consumida. Siga a
investigação manual abaixo. O caminho PostgreSQL é exercitado
separadamente no serviço descartável do CI.

## Supervisor obrigatório

Use agora dois argumentos, DIRETORIO e AUTORIDADE. A autoridade fixa,
privada e externa ao diretório restaurável contém anchor.sqlite criado pelo
supervisor e o histórico de reservas. Informe chain no pacote a partir do
pin independente. Não reutilize um diretório vazio nem permita que o
operador do executor selecione a autoridade. O processo pai reserva antes
da admissão e persiste a intenção. O filho consulta novamente a autoridade
antes de publicar. A separação de processos local não isola identidades.

Em perda de resposta ou interrupção do processo SQLite, mantenha a reserva,
preserve os arquivos e faça investigação manual de custody.sqlite, intenção e
result.sqlite em cópias isoladas. Descarte o resultado para uso operacional.
Não execute o reconciliador PostgreSQL sobre SQLite nem tente publicar de novo.
