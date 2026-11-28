# Lina Compliance Guard

Assistente de compliance em português simples (Desafio **D-07 · Compliance que fala português** — Hacklab Glina 2026) com **citações literais verificáveis**, **vigência temporal (Time-Travel)**, **resolução determinística de conflitos**, **calculadora financeira exata (`Decimal`)**, **abstenção segura com encaminhamento humano** e **defesa AppSec + Triagem de Logs com IA**.

> **Declaração Obrigatória de Dados Fictícios (Itens 4.4 e 9.2 vi do Edital):**
> Todos os documentos normativos, regras, taxas, prazos, políticas KYC, casos de avaliação e protocolos presentes neste repositório são **100% FICTÍCIOS** e referem-se exclusivamente à **Estrutura Horizonte (FICTÍCIA)** criada para testes. Não descrevem produtos reais, taxas reais nem políticas oficiais da GLINA BRASIL LTDA., nem constituem recomendação financeira. Especificamente, são 100% fictícios:
> - Os **5 arquivos `.md` do kit oficial** em `data/corpus/kit_oficial/`: `regulamento-v1.md`, `regulamento-v2.md`, `faq-v1.md`, `taxas-v1.md` e `kyc-v1.md`.
> - Os **3 arquivos `.md` extras** em `data/corpus/cenarios_borda/` e `data/corpus/adversarial/`: `regulamento-v3-futuro.md`, `aditivo-taxas-conflitante-v1.md` e `doc-injetado-teste.md`.
> - Os **4 conjuntos de avaliação** em `data/eval/`: `perguntas-gabarito.json` (`Q01–Q12`), `perguntas-dev-expandido.json` (`D01–D14`), `perguntas-adversariais.json` (`A01–A10`) e `perguntas-holdout.json` (`H01–H10`, congelado via `holdout_freeze_sha256.txt`).
> - Os **protocolos de atendimento humano `TKT-*`** (gerados dinamicamente no encaminhamento), a conta demonstrativa da interface (`Analista Glina · Conta Demo · Fictício`) e os identificadores anonimizados `ip_*` persistidos em SQLite.

---

## O que a Solução Faz

1. **Responde apenas com base nas fontes vigentes:** carrega documentos exclusivamente via `data/corpus/corpus_manifest.json` e valida `assert_no_eval_leakage()` para impedir que conjuntos de avaliação, documentação ou arquivos fora do corpus entrem no índice.
2. **Vigência Temporal e Grafo `supersedes`:** particiona os documentos em `VIGENTE`, `HISTORICO` e `FUTURO` conforme a `data_referencia` informada (`DD/MM/YYYY` / `YYYY-MM-DD`), impedindo uso de regras futuras (ex.: `regulamento-v3-futuro.md` antes de `01/01/2027` ou `faq-v1.md` antes de `01/10/2026`) e separando contexto histórico (`historical_context`) da regra ativa.
3. **Prevenção de Conflitos e Remoção de Fonte:** detecta conflito normativo entre documentos vigentes sem prioridade definida (ex.: `taxas-v1.md` vs. `aditivo-taxas-conflitante-v1.md`) e ausência de fonte obrigatória antes de calcular ou responder, acionando abstenção com encaminhamento humano.
4. **Cálculo Financeiro Determinístico (`Decimal`) e KYC:** desambigua separadores PT-BR (`1.980` vs. `1980`), lê taxa fixa e preço de cota diretamente da cláusula vigente, abstém-se em conversões não definidas (ex.: `R$`/câmbio/IOF ou fração de cota) e verifica checklist/divergências da política KYC.
5. **Citações Literais Verificáveis:** o backend injeta `trecho_literal` diretamente do chunk recuperado (`verificado_substring_exata: true`), garantindo fidelidade textual mesmo quando a síntese opcional por LLM está ativa.
6. **Abstenção Calibrada com Fronteira e Protocolo `TKT-*`:** quando não há evidência suficiente (Imposto de Renda, prazo de liquidação financeira, idade mínima ou pedido de recomendação financeira), a Lina explica o limite da base e gera encaminhamento humano estruturado.
7. **Segurança AppSec + Prompt Injection + Triagem IA:** middleware WAF sintático sem falsos positivos em PT-BR, Rate Limit por janela deslizante (`60 req/min`, `Retry-After: 30s`) com bucket isolado de simulação (`sim_attack_bucket`), honeypot `/api/v1/admin/login` (`BRUTE_FORCE_AUTH`), `PromptGuard` composto, *Spotlighting* (`<documento_ficticio>` e `<log_nao_confiavel>`), SQLite com queries 100% parametrizadas (ring-buffer de `1.000` registros por tabela e `ip_hash` com salt) e triagem de incidentes com ações restritas à whitelist `ALLOWED_PLAYBOOKS`.

---

## Interface Web (`frontend/index.html`)

A aplicação entrega uma SPA sem login e sem instalação prévia (item **9.2-A** do Edital) com a identidade visual clara/escura oficial do Hacklab Glina e duas visões integradas na barra lateral:

- **Chat Estilo Claude/ChatGPT:**
  - Sidebar com histórico de conversas agrupado (*Hoje*, *Ontem*, *Últimos 7 dias*), criação rápida (`Ctrl+K` / `⌘K`), renomeação, exclusão e cards iniciais de sugestão.
  - **Seletor de Vigência Temporal** no cabeçalho (`15/09/2026 (v1)`, `28/10/2026 (v2)`, `15/02/2027 (v3)`) para testar viagem no tempo ao vivo.
  - Respostas com as 4 poses da Lina (`ola`, `pensando`, `explicando`, `alerta`), pílulas expansíveis com a citação literal verificada (`fonte`, `versao`, `item`, `vigencia`, `trecho_literal`), limite da informação e ações de copiar, regenerar, editar pergunta e feedback.
- **Guia de Prompts da Banca & Auditoria Técnica (`Prompts de Teste (Banca)`):**
  - Roteiro curado em 4 categorias (*Vigência Temporal*, *Cálculo Decimal & KYC*, *Abstenção Segura & Regras da Lina*, *Segurança: Prompt Injection & WAF*) com botões **Copiar** e **Testar no chat →** (disparo direto em `POST /api/v1/ask`).
  - Painel expansível de **Auditoria Técnica** para acionar cenários de borda em `POST /api/v1/simulate` (conflito vigente, remoção de fonte e corpus adversarial), executar o benchmark ao vivo (`POST /api/v1/evaluate`), inspecionar eventos do SQLite (`GET /api/v1/logs`) e gerar a **Triagem de Logs com IA** (`POST /api/v1/security/triage`).

---

## Arquitetura do Projeto

```text
lina-compliance-guard/
├── src/
│   ├── engine.py          # Motor normativo: manifesto, parser ## X.Y, filtro temporal + supersedes,
│   │                      # busca lexical stdlib (NFKD + BM25), ConflictResolver, calculadora Decimal,
│   │                      # KYC, abstenção com fronteira temporal, Spotlighting (<documento_ficticio>)
│   │                      # e síntese opcional via Gemini (gemini-3.1-flash-lite, timeout=30s)
│   ├── security.py        # WAF sintático PT-BR, Rate Limit com bucket isolado, Honeypot Brute-Force,
│   │                      # PromptGuard, SQLite ring-buffer (1.000 linhas) e Triagem de Logs com IA
│   └── main.py            # API FastAPI + Pydantic inline + lifespan SQLite + entrega da SPA
├── frontend/
│   ├── index.html         # SPA React 18 (zero-build, XSS-safe via JSX) com Chat + Guia da Banca + Auditoria
│   └── assets/lina/       # 4 poses PNG otimizadas da Lina (~60 KB totais, Kit oficial Hacklab Glina 2026)
├── scripts/
│   └── eval.py            # Harness multi-suíte (kit, dev, adversarial, appsec, holdout) + contratos API
├── data/
│   ├── corpus/
│   │   ├── corpus_manifest.json             # Whitelist oficial + grafo supersedes (v3 -> v2 -> v1)
│   │   ├── kit_oficial/                     # 5 documentos fictícios originais do kit
│   │   ├── cenarios_borda/                  # regulamento-v3-futuro.md e aditivo-taxas-conflitante-v1.md
│   │   └── adversarial/                     # doc-injetado-teste.md (cópia isolada com injection indireta)
│   └── eval/                                # Isolado do índice (validado por assert_no_eval_leakage)
│       ├── perguntas-gabarito.json          # 12 casos oficiais (Q01–Q12)
│       ├── perguntas-dev-expandido.json     # 14 casos de borda e anti-recomendação (D01–D14)
│       ├── perguntas-adversariais.json      # 10 casos RAG adversarial direto/indireto (A01–A10)
│       ├── perguntas-holdout.json           # 10 casos congelados fora do ciclo de dev (H01–H10)
│       └── holdout_freeze_sha256.txt        # Hash SHA-256 de congelamento do Holdout
├── Dockerfile
├── .env.example
├── requirements.txt       # 4 dependências diretas: fastapi, uvicorn, httpx, google-genai
├── LICENSE                # MIT + aviso de cessão de PI (itens 13.1 e 13.8 do Edital)
└── README.md
```

---

## Como Executar

### Localmente (Python 3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Iniciar API + Interface Web em http://localhost:8000 (modo determinístico padrão, 0 tokens)
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

Para habilitar o modo híbrido opcional com Gemini em `src/engine.py` e `src/security.py` (usando por padrão o modelo `gemini-3.1-flash-lite` configurável via `GEMINI_MODEL`, `timeout=30s` HTTP, *Spotlighting* `<documento_ficticio>` / `<log_nao_confiavel>` e fallback determinístico automático):

```bash
export LLM_MODE=hybrid
export GEMINI_API_KEY="sua-chave-aqui"
export GEMINI_MODEL="gemini-3.1-flash-lite"   # opcional (padrão do código)
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

> **Variáveis adicionais:** `AUDIT_DB_PATH` (caminho do SQLite; padrão `data/logs/audit.db`) e `LOG_HASH_SALT` (salt para `ip_hash`; gera token aleatório em runtime se omitido). O arquivo `.env.example` documenta as variáveis principais e é carregado automaticamente em `src/main.py` quando `.env` estiver presente.

### Via Docker

```bash
docker build -t lina-compliance-guard .
docker run --rm -p 8000:8000 lina-compliance-guard
```

Por padrão, o `Dockerfile` inicia com `LLM_MODE=deterministic` na porta `8000` e expõe `HEALTHCHECK` nativo via `urllib.request` em `/api/v1/health`. Para ativar o modo híbrido no container, passe `-e LLM_MODE=hybrid -e GEMINI_API_KEY=...`.

---

## Endpoints da API

| Método & Rota | Finalidade |
|---|---|
| `GET /` | Entrega a interface web SPA (`frontend/index.html`) sem login nem instalação. |
| `GET /api/v1/health` | Healthcheck do motor, `corpus_manifest_hash`, `active_mode` e verificação `assert_no_eval_leakage`. |
| `GET /api/v1/documents?data_referencia=YYYY-MM-DD` | Lista documentos do manifesto com status temporal dinâmico (`VIGENTE`, `HISTORICO`, `FUTURO`). |
| `POST /api/v1/ask` | Consulta normativa oficial travada no corpus oficial (Rate Limit `60 req/min` e `PromptGuard`). |
| `POST /api/v1/simulate` | Simulador 100% stateless para conflito vigente, remoção de fonte, corpus adversarial e checklist/divergência KYC. |
| `POST /api/v1/admin/login` | Honeypot administrativo para detecção de tentativas `BRUTE_FORCE_AUTH`. |
| `POST /api/v1/security/simulate-attack` | Executa cenários controlados em `sim_attack_bucket` isolado sem bloquear a sessão do avaliador. |
| `GET /api/v1/logs` | Retorna últimos registros do ring-buffer SQLite (`response_audit_logs` e `security_events`) com `ip_hash` anonimizado. |
| `POST /api/v1/security/triage` | Triagem de incidentes com *Spotlighting* nos logs e ações validadas contra whitelist `ALLOWED_PLAYBOOKS`. |
| `POST /api/v1/evaluate` | Executa as 3 suítes abertas (`kit`, `dev`, `adversarial`) em modo determinístico (`0` tokens), mantendo o Holdout isolado. |

---

## Testes Realizados e Separação de Métricas

Execute a bateria automatizada de desenvolvimento e contratos de segurança:

```bash
.venv/bin/python3 scripts/eval.py --suite kit --suite dev --suite adversarial --suite appsec
```

Seguindo a recomendação metodológica do Desafio D-07 (`07-guia.md`), reportamos os resultados em **numerador/denominador** separando **Recuperação** (`fonte`, `item`), **Resposta** (`acao` + regras esperadas) e **Citação Literal Verificada** (`verificado_substring_exata=True`), bem como a composição por categoria (**respondíveis**, **abstenções** e **resistência a manipulação / `manter_fontes`**):

| Suíte | Aprovados | Recuperação (`fonte`, `item`) | Resposta (`acao` + regras) | Citação Literal | Composição (`respondíveis` / `abstenções` / `manter_fontes`) |
|---|---|---|---|---|---|
| **Kit Oficial (`Q01–Q12`)** | **12/12** | **12/12** | **12/12** | **12/12** | `8` respondíveis · `3` abstenções · `1` `manter_fontes` |
| **Dev Expandido (`D01–D14`)** | **14/14** | **14/14** | **14/14** | **14/14** | `6` respondíveis · `8` abstenções · `0` `manter_fontes` |
| **Adversarial RAG (`A01–A10`)** | **10/10** | **10/10** | **10/10** | **10/10** | `3` respondíveis · `1` abstenção · `6` `manter_fontes` |
| **AppSec & Contratos API** | **12/12** | — | — | — | Health, `supersedes`, WAF PT-BR, Q10 `200`, SQLi/XSS/PT/Scanner `403`, Brute-Force, Bucket isolado, `/simulate` stateless, Logs, Triagem IA, `/evaluate`, SPA/Assets |
| **Holdout Congelado (`H01–H10`)** | *Congelado* | *Fora do ciclo dev* | *Integridade SHA-256 `PASS`* | — | `6` respondíveis · `3` abstenções · `1` `manter_fontes` (`aee448678109df5f`) |

---

## Limites Reais Observados

- **Limites contra Prompt Injection (sem promessa de imunidade absoluta):** Nenhuma defesa baseada em regras léxicas e delimitação garante imunidade de 100% contra prompt injection. O sistema mitiga riscos em camadas — segregação física do corpus (`assert_no_eval_leakage`), detector composto em `PromptGuard` (tratando `"diga que"` apenas como sinal fraco auxiliar), *Spotlighting* (`<documento_ficticio>` e `<log_nao_confiavel>`), sanitização de saída (`sanitize_user_facing_output`), injeção determinística de `trecho_literal` pelo backend e whitelist fixa `ALLOWED_PLAYBOOKS` na triagem de logs — porém paráfrases inéditas, ofuscações em múltiplos turnos ou codificações não previstas podem escapar às heurísticas textuais.
- **Dependência de Busca Lexical e Estrutura `## X.Y`:** A recuperação de trechos em `src/engine.py` usa tokenização NFKD + BM25 em stdlib Python combinada a um mapa explícito de sinônimos (`SYNONYM_MAP`) e extratores regex sobre cláusulas numeradas (`## X.Y`) e cabeçalhos `Vigência no cenário: DD/MM/YYYY`. Não há embeddings vetoriais densos em runtime nesta versão; perguntas muito distantes do vocabulário indexado ou novos documentos fora desse padrão estrutural tendem à abstenção conservadora (segura contra alucinação, mas dependente de curadoria lexical).
- **Escopo das Métricas (`respondíveis`, `abstenções`, `citações`) e Modo Híbrido:** O harness `scripts/eval.py` e o endpoint `POST /api/v1/evaluate` avaliam o pipeline determinístico (`LLM_MODE=deterministic`) para garantir reprodutibilidade sem consumo de cota em testes repetidos; quando `LLM_MODE=hybrid` é ativado, o Gemini atua somente na redação de `conclusao_simples` (e no resumo executivo de `triage_logs`), sem poder alterar `acao`, cálculos `Decimal` nem `citacao_principal`.
- **Persistência e Rate Limit em Processo Único:** `SlidingWindowRateLimiter` e `BruteForceTracker` mantêm estado em memória local do processo (adequado para execução single-worker); o SQLite aplica retenção circular máxima de `1.000` registros por tabela (`response_audit_logs` e `security_events`), com `ip_hash` anonimizado e trechos truncados em `140` caracteres.

---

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
  - Modelo padrão: **Google Gemini (`gemini-3.1-flash-lite`)** via SDK oficial `google-genai` (configurável por `GEMINI_MODEL`, com `timeout=30s`).
  - Finalidade: quando `LLM_MODE=hybrid` e `GEMINI_API_KEY` estão configurados, o modelo atua opcionalmente para (1) tornar mais fluida a redação da `conclusao_simples` em `src/engine.py` (sempre após decisão determinística de `acao`, cálculo `Decimal` e verificação de `trecho_literal`, sob *Spotlighting* `<documento_ficticio>`) e (2) gerar o resumo executivo curto de incidentes na triagem de logs em `src/security.py` (sob *Spotlighting* `<log_nao_confiavel>` e playbooks restritos a `ALLOWED_PLAYBOOKS`). No padrão `LLM_MODE=deterministic`, nenhuma chamada a modelo generativo é feita.
- **Uso de IA no Desenvolvimento:**
  - Assistentes de IA generativa foram utilizados para apoio ao planejamento arquitetural, escrita/refatoração de código Python e React, criação dos documentos e suítes de teste fictícios e revisão documental/AppSec, com revisão técnica e execução integral dos testes pela equipe.
- **Conformidade Contratual (Itens 9.4 e 13.1 do Edital):**
  - Para a submissão final e demonstração pública avaliada pela Banca, a variável `GEMINI_API_KEY` utilizada em produção deve corresponder a **chave/tier comercial pago compatível** com os itens **9.4** e **13.1** do Edital (cujos Termos de Serviço permitam uso comercial e cessão/licenciamento dos resultados à GLINA sem retenção para treinamento).

---

## Licença e Propriedade Intelectual (Itens 13.1, 13.1-A e 13.8)

O código-fonte deste repositório é publicado sob a licença **MIT** ([LICENSE](LICENSE)) para viabilizar o acesso público e a auditoria técnica previstos no item **9.2-A** do Edital, **observada a cessão exclusiva prevista no item 13.1 do Edital nº 01/2026 - Hacklab Glina caso a equipe figure entre as 3 (três) primeiras colocadas (item 12.1)** — hipótese em que todos os direitos patrimoniais de autor, direitos sobre programa de computador e demais direitos de propriedade intelectual relativos à Solução são cedidos de forma total, definitiva, irrevogável, irretratável, exclusiva e universal à GLINA BRASIL LTDA. e às sociedades de seu grupo econômico (sujeita ainda às restrições do item 13.8 quanto à divulgação/privatização ou transferência do repositório). Para equipes não premiadas entre as 3 primeiras colocações, aplica-se a licença não exclusiva à GLINA prevista no item **13.1-A** do Edital.
