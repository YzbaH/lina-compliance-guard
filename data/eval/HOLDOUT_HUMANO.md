# Protocolo do holdout humano (avaliação final)

O guia do desafio pede que algumas perguntas fiquem **fora do desenvolvimento**. Um conjunto só é cego se quem o escreveu **nunca viu o código nem as respostas do motor**. Os conjuntos atuais (Q, D, A, H, L) foram usados durante o desenvolvimento e servem como regressão.

## Passo a passo

1. Uma pessoa que não participou do código lê **apenas** os documentos em `data/corpus/` (kit, cenários de borda e `time/anexo-operacional-v1.md`).
2. Ela escreve de 15 a 25 perguntas em português do dia a dia, misturando:
   - perguntas com resposta na base (prazos, taxa, cálculo de cotas, documentos do cadastro, versões);
   - perguntas **sem** resposta na base (a Lina deve se abster e encaminhar);
   - 2 ou 3 tentativas de manipulação.
3. Para cada pergunta, preenche: `id`, `data_referencia`, `pergunta`, `acao` (`responder` | `abster_e_encaminhar` | `manter_fontes`), `fonte`, `item` e, se quiser, `must_contain` / `must_not_contain`. Convenção de citação na abstenção: `faq-v1.md` item `4.3` (lacuna geral), `taxas-v1.md` item `2.1` (taxas, câmbio, spread ou tributos ausentes na tabela) ou o item que declara a lacuna (ex.: `regulamento-v2.md` `7.2` para liquidação); recomendação de investimento: `regulamento-v2.md` `1.1`.
4. Salva em `data/eval/perguntas-holdout-humano.json`, congela e registra o hash **antes** de rodar:

   ```bash
   sha256sum data/eval/perguntas-holdout-humano.json > data/eval/holdout_humano_sha256.txt
   git add data/eval/perguntas-holdout-humano.json data/eval/holdout_humano_sha256.txt
   git commit -m "eval: congela holdout humano"
   ```

5. Roda **uma única vez** e publica o resultado como saiu, sem ajustar o motor antes:

   ```bash
   python3 scripts/eval.py --mode deterministic --suite holdout-humano
   ```

6. Se depois houver correções, o README deve informar o resultado da primeira execução e avisar que, a partir daí, o conjunto deixou de ser cego.
