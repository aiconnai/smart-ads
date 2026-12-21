# Ensaio temporal do Gate 3

Na raiz do checkout com as dependências de desenvolvimento, execute apenas os cenários sintéticos.

```sh
python -B -m pytest -W error -q tests/readiness_ops/test_gate3_window.py \
  tests/readiness_ops/test_execution_host.py::test_expired_dispatch_window_allows_only_confirming_a_lost_ack \
  tests/provider_runtime/test_live_lifecycle.py tests/provider_runtime/test_revalidation_equations.py
```

O executor usa a seleção assinada de 04h05 a 04h20 UTC (900 segundos) de 11/11/2026. O relógio fornece amostras sintéticas assinadas para desafios distintos. O teste substitui o transporte do relógio em memória e conserva a verificação de assinatura, vínculo do desafio, frescor e monotonicidade. A referência atende apenas em loopback e o candidato usa dados fixos.

| Condição | Resultado exigido |
| --- | --- |
| Antes da janela, incerteza acima de 1.000 ms ou menos de 60 s disponíveis | Nenhuma reserva |
| Recuo do relógio ou janela insuficiente após materialização | Nenhuma chamada daquele lado |
| Autorização expirada após materialização com seleção ainda vigente | Estado terminal incerto, descarte da credencial sintética e nenhuma criação de socket |
| Candidato consumido e referência fora da janela | Não repetir candidato nem enviar referência |
| Duas leituras válidas | Uma coleta por lado com reservas distintas e uma única requisição local |
| Confirmação perdida após publicação e janela expirada | Apenas verificar o efeito anterior, sem novo CAS |

O limite superior do intervalo de relógio mais o prazo de despacho pode coincidir com o fim da seleção, mas precisa anteceder estritamente a expiração da autorização. A suíte de equações cobre as bordas. Uma falha exige inspeção dos recibos antes de qualquer decisão. O resultado não concede autorização, não seleciona a versão real da API e não comprova o relógio do ambiente definitivo.
