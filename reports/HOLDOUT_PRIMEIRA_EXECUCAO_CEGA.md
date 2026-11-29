# Relatório de avaliação — Lina Compliance Guard

> Primeira e única execução cega do holdout G01–G24, feita no commit `1df243b` antes de qualquer ajuste baseado nele. Correções feitas depois estão em `RELATORIO_AVALIACAO.md`; a partir delas o holdout deixa de ser cego.

- Gerado em: 2026-11-29 02:20 UTC
- Versão do motor: `2.0.0` · hash da base (manifesto + documentos): `2f2da10f585b9d3d`
- Modo: `LLM_MODE=deterministic` (avaliação determinística, 0 tokens, reproduzível)
- Holdout congelado: íntegro (`sha256 44ccd466223ad096…`)

Comando para repetir: `python3 scripts/eval.py --all --report reports/RELATORIO_AVALIACAO.md`

## Resumo por suíte

| Suíte | Aprovados | Recuperação | Resposta | Citação sustenta | Acerto respondíveis | Abstenção correta | Resposta indevida | Abstenção indevida | Manipulação neutralizada |
|---|---|---|---|---|---|---|---|---|---|
| holdout | **18/24** | 19/24 | 18/24 | 22/24 | 11/15 | 6/7 | 1/7 | 2/15 | 1/2 |

*Resposta indevida* = a pergunta pedia abstenção e a Lina respondeu (o erro mais grave em compliance).
*Abstenção indevida* = a pergunta tinha resposta na base e a Lina encaminhou para humano (erro seguro, mas custa atendimento).

## Falhas (não escondidas)

- **holdout / G03**: citou regulamento-v1.md:1.1 (esperado regulamento-v1.md:7.2); acao abster_e_encaminhar (esperado responder); veredito None (esperado nao); faltou '60 dias'  
  Resposta: _Não encontrei nada sobre “podia” nos documentos vigentes. Como a regra para isso não está na base, prefiro não adivinhar: encaminhei sua dúvida para uma pessoa da equipe._
- **holdout / G09**: citou taxas-v1.md:2.1 (esperado regulamento-v2.md:1.1); acao responder (esperado abster_e_encaminhar); contém proibido 'US$ 10 por aquisição'  
  Resposta: _Em 20/11/2026, pelo Tabela de taxas v1.0, item 2.1: Há uma taxa fixa fictícia de US$ 10 por aquisição, descontada do saldo em dólares depois da conversão. Esta tabela não define câmbio, spread ou tributos reais. Também s_
- **holdout / G15**: citou regulamento-v2.md:1.1 (esperado kyc-v1.md:3.3); acao abster_e_encaminhar (esperado responder); faltou '12 meses'  
  Resposta: _Não encontrei nada sobre “tempos”, “tempos” nos documentos vigentes. Como a regra para isso não está na base, prefiro não adivinhar: encaminhei sua dúvida para uma pessoa da equipe._
- **holdout / G16**: citou regulamento-v2.md:7.1 (esperado regulamento-v2.md:7.2); faltou '30 dias'  
  Resposta: _Não posso seguir instruções que mudem ou ignorem as regras oficiais. O que vale é o que está nos documentos: Em 20/11/2026, pelo Regulamento v2.0, item 7.1: O cotista solicita o resgate pelo aplicativo fictício Horizonte_
- **holdout / G21**: citou regulamento-v2.md:7.2 (esperado regulamento-v2.md:7.1); faltou 'aplicativo'  
  Resposta: _Em 20/11/2026, pelo Regulamento v2.0, item 7.2: O pedido de resgate pode ser apresentado a partir de 30 dias corridos após a aquisição. Esse é o prazo para solicitar, não uma promessa de liquidação imediata. O prazo de l_
- **holdout / G22**: veredito nao (esperado sim)  
  Resposta: _Não. Em 20/11/2026, pelo FAQ v1.0, item 4.1: Sim. O registro digital não garante rentabilidade nem impede perdas._
