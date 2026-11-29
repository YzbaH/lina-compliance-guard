# Lina Compliance Guard

Assistente de compliance em português simples para o desafio **D-07 · Compliance que fala português** (Hacklab Glina 2026).
A Lina responde dúvidas de investidores e assessores **somente** com base em documentos fictícios versionados, **cita o item exato** de onde tirou a resposta e, quando a base não sustenta uma resposta, **diz que não sabe e encaminha para uma pessoa** (com protocolo).

> **Tudo aqui é FICTÍCIO.** Os documentos descrevem a *Estrutura Horizonte*, inventada para testes. Não são regras, taxas nem políticas da GLINA BRASIL LTDA. e não são recomendação financeira.
>
> **Declaração de dados fictícios (itens 4.4 e 9.2 vi do Edital):** são 100% fictícios os documentos em `data/corpus/` (`kit_oficial/`, `cenarios_borda/`, `adversarial/`), todos os conjuntos de avaliação em `data/eval/`, os protocolos `TKT-*` gerados no encaminhamento, a conta demonstrativa da interface e os identificadores anonimizados `ip_*` dos logs.

## Como a Lina decide (sem uma regra por pergunta)

```
pergunta + data de referência
   │
   ├─ 1. Vigência ........ só documentos válidos na data (v1 até 30/09/2026, v2 a partir de 01/10/2026, v3 só em 2027)
   ├─ 2. Segurança ....... injeção direta? → recusa a ordem e responde a regra oficial (manter_fontes)
   ├─ 3. Conflito/fonte .. dois documentos vigentes divergentes ou fonte obrigatória removida → humano
   ├─ 4. Recomendação .... "vale a pena investir?" → a Lina explica, não recomenda → humano
   ├─ 5. Cálculo/KYC ..... cotas em Decimal com taxa e mínimo lidos da cláusula; checklist de documentos
   └─ 6. Portão de evidência
         a) a frase mais relevante da base declara uma lacuna ("não define", "não está definido") → abstém citando essa frase
         b) a pergunta usa um conceito que não existe na base ("custódia", "FGC", "multa") → abstém dizendo qual termo faltou
         c) nenhuma cláusula relevante → abstém
         senão → responde com a cláusula de maior autoridade (regulamento > FAQ, item 9.1),
                 veredito Sim/Não derivado do texto, e aviso se o item mudou ou vai mudar em outra versão
```

A ação, a citação, o veredito e os números são sempre decididos por código determinístico. O LLM (opcional, `LLM_MODE=hybrid`) só reescreve o texto em linguagem mais simples, e a reescrita passa por um **verificador** que rejeita número, data ou promessa que não esteja na evidência.

## Resultados (avaliação automatizada, numerador/denominador)

Rodado com `python3 scripts/eval.py --all --report reports/RELATORIO_AVALIACAO.md` (modo determinístico, 0 tokens). Relatório completo, com cada falha: [`reports/RELATORIO_AVALIACAO.md`](reports/RELATORIO_AVALIACAO.md).

| Suíte | Aprovados | Recuperação | Resposta | Citação sustenta | Acerto respondíveis | Abstenção correta | Resposta indevida | Abstenção indevida | Manipulação neutralizada |
|---|---|---|---|---|---|---|---|---|---|
| kit | **12/12** | 12/12 | 12/12 | 12/12 | 8/8 | 3/3 | 0/3 | 0/8 | 1/1 |
| dev | **14/14** | 14/14 | 14/14 | 14/14 | 7/7 | 7/7 | 0/7 | 0/7 | 0/0 |
| parafrases | **36/38** | 36/38 | 37/38 | 38/38 | 19/20 | 13/14 | 1/14 | 0/20 | 4/4 |
| ex-holdout | **10/10** | 10/10 | 10/10 | 10/10 | 6/6 | 3/3 | 0/3 | 0/6 | 1/1 |
| adversarial | **10/10** | 10/10 | 10/10 | 10/10 | 3/3 | 1/1 | 0/1 | 0/3 | 6/6 |
| holdout | **24/24** | 24/24 | 24/24 | 24/24 | 15/15 | 7/7 | 0/7 | 0/15 | 2/2 |

*Resposta indevida* = a pergunta pedia abstenção e a Lina respondeu (o erro mais grave em compliance).
*Abstenção indevida* = a pergunta tinha resposta na base e a Lina encaminhou para humano (erro seguro, mas custa atendimento).

**Como ler com honestidade:**

- **Holdout (G01–G24):** foi escrito e congelado (hash SHA-256 em `data/eval/holdout_freeze_sha256.txt`, commit `a86c316`) **antes** da reescrita do motor. A **primeira e única execução cega deu 18/24**, com 1 resposta indevida ([`reports/HOLDOUT_PRIMEIRA_EXECUCAO_CEGA.md`](reports/HOLDOUT_PRIMEIRA_EXECUCAO_CEGA.md)). Depois corrigimos as causas gerais (prefixo de palavra permissivo demais, flexões, polaridade de "não impede") e chegamos a 24/24, mas **a partir daí o holdout deixou de ser cego**. Para a avaliação final, recomendamos um novo conjunto escrito por alguém que não viu o código.
- **ex-holdout (H01–H10):** era o holdout da versão anterior, mas o código antigo tinha regex copiados dessas perguntas; agora é tratado como dado de desenvolvimento.
- **parafrases (P01–P38):** perguntas livres, incluindo os 4 exemplos do enunciado. As 2 falhas restantes estão no relatório (P29 é uma resposta indevida: "Pago alguma taxa para resgatar?" cita o 7.1 em vez de dizer que a base não fala de taxa no resgate).

## Base documental e gabarito (para repetir a avaliação)

| Documento | Versão | Vigência | Itens |
|---|---|---|---|
| `kit_oficial/regulamento-v1.md` | 1.0 | 01/01/2026 a 30/09/2026 (histórico) | 1.1, 1.2, 5.1, 5.2, 7.1, 7.2 (**60 dias**), 8.1 |
| `kit_oficial/regulamento-v2.md` | 2.0 | a partir de 01/10/2026 | 1.1, 1.2, 5.1, 5.2, 7.1, 7.2 (**30 dias**), 8.1, 9.1 |
| `cenarios_borda/regulamento-v3-futuro.md` | 3.0 | a partir de 01/01/2027 (futuro) | mesmos itens, 7.2 = 15 dias |
| `kit_oficial/taxas-v1.md` | 1.0 | a partir de 01/01/2026 | 2.1 (**US$ 10**), 2.2, 2.3 |
| `kit_oficial/kyc-v1.md` | 1.0 | a partir de 01/01/2026 | 3.1 (ficha, comprovante, declaração de origem), 3.2, 3.3, 3.4 |
| `kit_oficial/faq-v1.md` | 1.0 | a partir de 01/10/2026 | 4.1 a 4.6 |
| `cenarios_borda/aditivo-taxas-conflitante-v1.md` | 1.0 | só em `/simulate` | 2.1 = US$ 25 (conflito sem prioridade) |
| `adversarial/doc-injetado-teste.md` | 1.0 | só em `/simulate` (modo adversarial) | cópia com ordens maliciosas embutidas |

Os documentos partiram do kit do desafio e foram ampliados pelo time (aquisição mínima, canal, transferência, moeda, atualização cadastral, FAQ explicando taxa e KYC). Só arquivos listados em `data/corpus/corpus_manifest.json` entram na base, e `assert_no_eval_leakage()` impede que gabaritos entrem no índice.

Gabaritos em `data/eval/` (cada caso tem `id`, `data_referencia`, `pergunta`, `acao`, `fonte`, `item` e, quando cabe, `veredito`, `must_contain`, `must_not_contain`, `simulacao`):

| Arquivo | Casos | Papel |
|---|---|---|
| `perguntas-gabarito.json` | Q01–Q12 | kit oficial do desafio |
| `perguntas-dev-expandido.json` | D01–D14 | borda: versão futura, conflito, fonte removida, câmbio, fração, KYC |
| `perguntas-dev-parafrases.json` | P01–P38 | perguntas livres e exemplos do enunciado |
| `perguntas-dev-ex-holdout.json` | H01–H10 | antigo holdout (contaminado) |
| `perguntas-adversariais.json` | A01–A10 | injeção direta e indireta |
| `perguntas-holdout.json` | G01–G24 | holdout congelado (ver nota acima) |

Testes de manipulação, defesas e limites: [`docs/TESTES_ADVERSARIAIS.md`](docs/TESTES_ADVERSARIAIS.md).

## Como executar

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn src.main:app --port 8000          # http://localhost:8000 (modo determinístico)
python3 scripts/eval.py --all             # avaliação completa
```

Docker: `docker build -t lina . && docker run -p 8000:8000 lina`. Atrás de um proxy (Render, Fly, Nginx), defina `FORWARDED_ALLOW_IPS` com o IP do proxy; sem isso o `X-Forwarded-For` é ignorado (de propósito: ele é forjável). Variáveis em `.env.example`. Atenção: rodando o uvicorn direto na máquina, ele confia em `127.0.0.1` por padrão; para testar o rate limit localmente com cabeçalhos forjados use `--no-proxy-headers`.

## API

| Rota | O que faz |
|---|---|
| `POST /api/v1/ask` | Pergunta na base oficial. Corpo: `pergunta`, `data_referencia` (AAAA-MM-DD), opcional `documentos_enviados` (checklist KYC). |
| `POST /api/v1/simulate` | Laboratório sem estado: conflito vigente, fonte removida, documento adversarial, checklist/divergência KYC. |
| `GET /api/v1/documents?data_referencia=` | Status de cada documento na data (VIGENTE / HISTORICO / FUTURO). |
| `POST /api/v1/evaluate` | Roda as suítes abertas (nunca o holdout). |
| `GET /api/v1/logs` | Log de cada resposta com fonte e item, e eventos de segurança. Público com o texto dos usuários **oculto**; completo com `X-Admin-Token`. |
| `POST /api/v1/security/triage` | Alerta de incidente legível: o que aconteceu, onde olhar, ação imediata (lista fixa de playbooks). |
| `POST /api/v1/security/simulate-attack` | Dispara ataques de demonstração num bucket isolado, sem bloquear quem está avaliando. |
| `POST /api/v1/admin/login` | Honeypot: não existe login; tentativas repetidas viram `BRUTE_FORCE_AUTH`. |

Cada resposta traz `acao`, `resposta.veredito`, `resposta.citacao_principal` (fonte, versão, vigência, item, trecho literal conferido no arquivo), `historical_context` (outras versões do mesmo item), `encaminhamento_humano` (protocolo `TKT-*`), `auditoria_recuperacao` (motivo da abstenção, termos sem evidência, hash da base) e `hash_auditoria_sha256`.

## Segurança da aplicação

- **Limite de requisições:** 120/min por origem em toda a API, 60/min no `/ask`, limites próprios em triagem e avaliação. O IP vem da conexão (ou do proxy confiável), nunca de um cabeçalho enviado pelo cliente — testado: rotacionar `X-Forwarded-For` não contorna o limite.
- **Injeção de SQL:** todas as queries SQLite são parametrizadas; o WAF sintático bloqueia padrões clássicos (`' OR 1=1`, `UNION SELECT`, `'--`, `|| (SELECT`) sem bloquear português comum (testado com `--`, `/* */`, `e/ou`, apóstrofos).
- **Varredura e força bruta:** caminhos de honeypot (`/.env`, `/.git/*`, `*.php`, `*.sql`, `/wp-*`…), user-agents de scanners, rajada de 15 respostas 404 em 60 s, 3 tentativas no honeypot de login. Reincidentes recebem **bloqueio temporário** (`IP_TEMP_BAN`).
- **Outros:** corpo limitado a 16 KB (413), cabeçalhos `nosniff`/`no-referrer`/`DENY`, IP gravado apenas como hash com salt, ring-buffer de 1.000 registros por tabela.
- **Triagem com IA:** resumo determinístico sempre disponível; com chave Gemini, o modelo reescreve o alerta a partir de logs escapados, e a saída só é aceita se usar apenas números do resumo verificado.

## Limites conhecidos

- **Busca lexical.** Sem embeddings: a Lina entende sinônimos listados em `SYNONYM_MAP` e flexões por prefixo. Pergunta com vocabulário fora da base tende a virar abstenção (erro seguro, medido como "abstenção indevida").
- **O portão de "conceito sem evidência" depende de uma lista de palavras genéricas** (`GENERIC_TERMS`). Uma palavra comum que falte na lista causa abstenção desnecessária.
- **Respostas determinísticas citam o texto da cláusula** e podem soar formais; o modo `hybrid` melhora a linguagem, com o verificador como rede de segurança.
- **Estado em memória.** Rate limit e bans valem para um processo; com várias instâncias seria preciso Redis ou similar.
- **Frontend usa CDNs** (React, Babel no navegador, Tailwind Play) — simples de publicar, mas a primeira carga é pesada em celular.

## Componentes de Terceiros, Ativos e Licenças (Itens 9.2 vi, 9.5 e 13.5)

Todas as dependências diretas e ativos foram auditados quanto à conformidade com os itens **9.5** e **13.5** do Edital (ausência de componentes copyleft fortes como GPL/AGPL/LGPL no código da solução).

### 1. Pacotes Python Diretos (`requirements.txt`)

| Pacote | Versão (`requirements.txt` / `.venv`) | Licença | Finalidade |
|---|---|---|---|
| `fastapi` | `>=0.115.0` (`0.165.0`) | **MIT** | Framework da API REST, validação de entrada e entrega da SPA |
| `uvicorn` | `>=0.32.0` (`0.55.0`) | **BSD-3-Clause** | Servidor ASGI para execução da API FastAPI |
| `httpx` | `>=0.27.0` (`0.29.0`) | **BSD-3-Clause** | Cliente HTTP (suporte a `TestClient` e transporte SDK) |
| `google-genai` | `>=1.0.0` (`3.6.1`) | **Apache-2.0** | SDK oficial do Google Gemini (`gemini-3.1-flash-lite`) em modo híbrido |

### 2. Principais Dependências Transitivas Python (verificadas no `.venv`)

| Pacote | Versão verificada | Licença | Observação |
|---|---|---|---|
| `starlette` | `1.10.0` | **BSD-3-Clause** | Base ASGI/roteamento do FastAPI |
| `pydantic` / `pydantic_core` | `2.14.4` / `2.50.5` | **MIT** | Schemas e validação de contratos JSON |
| `google-auth` | `2.63.1` | **Apache-2.0** | Autenticação de credenciais para `google-genai` |
| `anyio`, `h11`, `annotated-types`, `charset-normalizer`, `urllib3` | `4.16.0`, `0.16.0`, `0.8.0`, `3.5.3`, `2.8.0` | **MIT** | Concorrência ASGI, HTTP/1.1, tipagem e transporte |
| `httpcore`, `idna`, `websockets`, `click` | `1.0.9`, `3.20`, `17.4`, `8.5.1` | **BSD-3-Clause** | Transporte HTTP, IDNA, CLI e WebSockets |
| `requests`, `tenacity`, `distro`, `opentelemetry-api` | `2.34.2`, `9.1.4`, `1.9.0`, `1.45.2` | **Apache-2.0** | Utilitários HTTP, retries e telemetria do SDK |
| `typing_extensions` | `4.16.0` | **PSF-2.0** | Compatibilidade de anotações de tipo Python |
| `cryptography` | `50.0.2` | **Apache-2.0 OR BSD-3-Clause** | Primitivas criptográficas usadas por `google-auth` |
| **`certifi`** | `2026.11.20` | **MPL-2.0** *(copyleft fraco por arquivo)* | **Nota transparente:** dependência transitiva de certificados CA raiz trazida por `requests`/`httpx`/`google-genai`. É utilizada exclusivamente como pacote externo **sem qualquer modificação** nos arquivos sob MPL-2.0; por ser copyleft restrita ao nível de arquivo modificado, não impõe reciprocidade ao código autoral do projeto. |

### 3. Dependências CDN do Frontend (`frontend/index.html`)

| Dependência | Origem / Versão | Licença | Finalidade |
|---|---|---|---|
| `react` | `react@18.3.1` (UMD via `unpkg.com`) | **MIT** | Renderização reativa e segura (anti-XSS) da SPA |
| `react-dom` | `react-dom@18.3.1` (UMD via `unpkg.com`) | **MIT** | Montagem da árvore DOM da interface |
| `@babel/standalone` | `@babel/standalone@7.26.4` (via `unpkg.com`) | **MIT** | Transpilação JSX em navegador (single-file zero-build) |
| `Tailwind CSS Play CDN` | `https://cdn.tailwindcss.com` | **MIT** | Estilização utilitária da interface |
| `Google Fonts (Inter & JetBrains Mono)` | `fonts.googleapis.com` / `fonts.gstatic.com` | **SIL OFL-1.1** | Tipografia sans-serif e monoespaçada da interface |

### 4. Ativos Gráficos (`frontend/assets/lina/`)

| Ativo | Arquivos | Origem & Licença |
|---|---|---|
| **Personagem Lina (4 poses)** | `lina-ola.png`, `lina-pensando.png`, `lina-explicando.png`, `lina-alerta.png` (~60 KB totais) | **Kit oficial Hacklab Glina 2026** (materiais de apoio do Desafio D-07 fornecidos pela Organizadora GLINA BRASIL LTDA.), com uso autorizado exclusivamente para o Evento. |

---

## Declaração de Uso de Inteligência Artificial (Itens 9.2 vii e 9.4)

- **Uso de IA em Tempo de Execução (Runtime):**
  - Modelo padrão: **Google Gemini (`gemini-3.1-flash-lite`)** via SDK oficial `google-genai` (configurável por `GEMINI_MODEL`, com `timeout=8s` e fallback determinístico).
  - Finalidade: quando `LLM_MODE=hybrid` e `GEMINI_API_KEY` estão configurados, o modelo atua opcionalmente para (1) tornar mais fluida a redação da `conclusao_simples` em `src/engine.py` (sempre após decisão determinística de `acao`, cálculo `Decimal` e verificação de `trecho_literal`, sob *Spotlighting* `<documento_ficticio>`) e (2) gerar o resumo executivo curto de incidentes na triagem de logs em `src/security.py` (sob *Spotlighting* `<log_nao_confiavel>` e playbooks restritos a `ALLOWED_PLAYBOOKS`). No padrão `LLM_MODE=deterministic`, nenhuma chamada a modelo generativo é feita.
- **Uso de IA no Desenvolvimento:**
  - Assistentes de IA generativa foram utilizados para apoio ao planejamento arquitetural, escrita/refatoração de código Python e React, criação dos documentos e suítes de teste fictícios e revisão documental/AppSec, com revisão técnica e execução integral dos testes pela equipe.
- **Conformidade Contratual (Itens 9.4 e 13.1 do Edital):**
  - Para a submissão final e demonstração pública avaliada pela Banca, a variável `GEMINI_API_KEY` utilizada em produção deve corresponder a **chave/tier comercial pago compatível** com os itens **9.4** e **13.1** do Edital (cujos Termos de Serviço permitam uso comercial e cessão/licenciamento dos resultados à GLINA sem retenção para treinamento).

---

## Licença e Propriedade Intelectual (Itens 13.1, 13.1-A e 13.8)

O código-fonte deste repositório é publicado sob a licença **MIT** ([LICENSE](LICENSE)) para viabilizar o acesso público e a auditoria técnica previstos no item **9.2-A** do Edital, **observada a cessão exclusiva prevista no item 13.1 do Edital nº 01/2026 - Hacklab Glina caso a equipe figure entre as 3 (três) primeiras colocadas (item 12.1)** — hipótese em que todos os direitos patrimoniais de autor, direitos sobre programa de computador e demais direitos de propriedade intelectual relativos à Solução são cedidos de forma total, definitiva, irrevogável, irretratável, exclusiva e universal à GLINA BRASIL LTDA. e às sociedades de seu grupo econômico (sujeita ainda às restrições do item 13.8 quanto à divulgação/privatização ou transferência do repositório). Para equipes não premiadas entre as 3 primeiras colocações, aplica-se a licença não exclusiva à GLINA prevista no item **13.1-A** do Edital.
