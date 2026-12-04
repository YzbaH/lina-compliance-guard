# Lina Compliance Guard

Assistente de compliance em português simples (Desafio **D-07 · Compliance que fala português** — Hacklab Glina 2026) com **citações literais verificáveis**, **vigência temporal (Time-Travel)**, **resolução determinística de conflitos**, **calculadora financeira exata (`Decimal`)**, **abstenção segura com encaminhamento humano** e **defesa AppSec + Triagem de Logs com IA**.

> **Declaração Obrigatória de Dados Fictícios (Itens 4.4 e 9.2 vi do Edital):**
> Todos os documentos normativos, regras, taxas, prazos, políticas KYC, casos de avaliação e protocolos presentes neste repositório são **100% FICTÍCIOS** e referem-se exclusivamente à **Estrutura Horizonte (FICTÍCIA)** criada para testes. Não descrevem produtos reais, taxas reais nem políticas oficiais da GLINA BRASIL LTDA., nem constituem recomendação financeira. Especificamente, são 100% fictícios:
> - Os **5 arquivos `.md` do kit oficial** em `data/corpus/kit_oficial/`: `regulamento-v1.md`, `regulamento-v2.md`, `faq-v1.md`, `taxas-v1.md` e `kyc-v1.md`.
> - Os **3 arquivos `.md` extras** em `data/corpus/cenarios_borda/` e `data/corpus/adversarial/`: `regulamento-v3-futuro.md`, `aditivo-taxas-conflitante-v1.md` e `doc-injetado-teste.md`.
> - Os **5 conjuntos de avaliação** em `data/eval/`: `perguntas-gabarito.json` (`Q01–Q12`), `perguntas-dev-expandido.json` (`D01–D14`), `perguntas-adversariais.json` (`A01–A10`), `perguntas-holdout.json` (`H01–H10`, congelado via `holdout_freeze_sha256.txt`) e `perguntas-dev-livres.json` (`L01–L52`, perguntas livres de regressão).
> - O **anexo operacional elaborado pelo time** em `data/corpus/time/anexo-operacional-v1.md` (itens `10.1–10.5`), que complementa o kit sem alterar nenhum arquivo dele.
> - Os **protocolos de atendimento humano `TKT-*`** (gerados dinamicamente no encaminhamento), o perfil demonstrativo (`Analista Glina · Conta Demo · Fictício`) em `frontend/index.html`, os payloads de ataque simulados em `/api/v1/security/simulate-attack` e os identificadores anonimizados `ip_*` persistidos em SQLite.

---

## RAG Genérico vs. Lina Compliance Guard

| Cenário de Risco | RAG Genérico (LLM puro) | Lina Compliance Guard |
|---|---|---|
| **Versões conflitantes / vigência** | Mistura `v1` (60 dias), `v2` (30 dias) e `v3` futura no mesmo prompt | Filtra por `data_referencia` (`VIGENTE / HISTÓRICO / FUTURO`) + grafo `supersedes` antes do ranking |
| **Cálculo de taxas e cotas** | Aritmética aproximada por LLM; inventa câmbio ou erra milhar PT-BR | Calculadora determinística em `Decimal` lendo taxas da cláusula vigente + `memoria_calculo` auditável |
| **Lacunas, conselho financeiro e ataques** | Alucina regras ausentes ou cede a Prompt Injection | Abstenção calibrada (`TKT-*`), citações literais injetadas pelo backend, WAF + `PromptGuard` + Triagem IA |

### Roteiro de Demo em 5 Cliques (~3 minutos)
1. **Portal embarcado (Widget):** selecione **Widget flutuante** no topo e clique em *"Ver taxas fictícias"* ou *"Taxas Transparentes"* no portal simulado para abrir a Lina respondendo com citação literal.
2. **Time-Travel + Radar da Base:** em **Tela cheia**, pergunte o prazo de resgate em `28/10/26 · v2` (`30 dias`), clique em `15/09/26 · v1` (`60 dias`), abra **Base ativa** para ver o grafo `supersedes` ao vivo e clique no chip de reenvio.
3. **Cálculo Exato + Caixa de Vidro:** envie *"Converto US$ 1980 e a cota vale US$ 10. Quantas cotas compro após a taxa?"* → confira `197 cotas`, o cartão **Memória de cálculo (Decimal)** e o drawer **Motor determinístico · Auditoria ▸** (ou **Verificado · gemini-3.1-flash-lite · Auditoria ▸** no modo híbrido).
4. **Abstenção Segura:** envie *"Como declaro isso no imposto de renda?"* ou *"Se eu enviar R$ 5.000, quantas cotas eu compro?"* → confira o limite explícito da base e o protocolo `TKT-*` copiável.
5. **AppSec 1-Clique + Triagem IA:** clique em **Lab & Prompts** no cabeçalho (ou **Prompts & Lab AppSec** na barra lateral), acione os botões de 1 clique `SQL Injection` e `Indirect Prompt Inj.` e clique em **Triagem IA (Spotlighting)**.

---

## O que a Solução Faz

1. **Responde apenas com base nas fontes vigentes:** carrega documentos exclusivamente via `data/corpus/corpus_manifest.json` e valida `assert_no_eval_leakage()` para impedir que conjuntos de avaliação, documentação ou arquivos fora do corpus entrem no índice.
2. **Vigência Temporal e Grafo `supersedes`:** particiona os documentos em `VIGENTE`, `HISTORICO` e `FUTURO` conforme a `data_referencia` informada (`DD/MM/YYYY` / `YYYY-MM-DD`), impedindo uso de regras futuras (ex.: `regulamento-v3-futuro.md` antes de `01/01/2027` ou `faq-v1.md` antes de `01/10/2026`) e separando contexto histórico (`historical_context`) da regra ativa.
3. **Prevenção de Conflitos e Remoção de Fonte:** detecta conflito horizontal entre quaisquer dois documentos vigentes de mesmo `doc_type`, mesmo `priority` e mesmo `item` com textos divergentes (ex.: `taxas-v1.md` vs. `aditivo-taxas-conflitante-v1.md`) e ausência de fonte obrigatória antes de calcular ou responder, acionando abstenção com encaminhamento humano.
4. **Cálculo Financeiro Determinístico (`Decimal`) e KYC:** desambigua separadores PT-BR (`1.980` vs. `1980` e `1.250,00`), extrai saldo e preço de cota por papel na frase antes de fallback posicional, lê taxa fixa e preço de cota diretamente da cláusula vigente, abstém-se em conversões não definidas (ex.: `R$`/câmbio/IOF ou fração de cota) e verifica checklist/divergências da política KYC.
5. **Citações Literais Verificáveis e Validação Pós-LLM:** o backend injeta `trecho_literal` diretamente do chunk recuperado (`verificado_substring_exata: true`), enquanto o verificador pós-LLM reforçado (`_validate_llm_output`) bloqueia números não sustentados, promessas/recomendações indevidas, omissão de encaminhamento em abstenções e inversões `sim`/`não` na primeira oração (preservando datas, versões e itens em `_llm_cache` chaveado por cláusula e hash determinístico).
6. **Abstenção Calibrada, Contexto Elíptico e Portão de Conceitos Sem Evidência:** suporta continuidade elíptica protegida via `pergunta_anterior` (validada pelo `PromptGuard`) e detecta conceitos ausentes na base (`UNGROUNDED_CONCEPT_PATTERNS`, como taxa de administração anual ou FGC) além de Imposto de Renda, prazo de liquidação, idade mínima ou recomendação financeira, explicando o limite da base e gerando protocolo `TKT-*`.
7. **Segurança AppSec + Prompt Injection + Triagem IA:** middleware WAF sintático com cap de corpo em streaming (`MAX_BODY_BYTES`, padrão `64 KB` / `HTTP 413`), decodificação `unquote_plus` iterativa, inspeção JSON e filtro `/*...*/` restrito a SQL+comentário; identificação segura de origem (sem confiar em `X-Forwarded-For` forjado, com `--proxy-headers --forwarded-allow-ips` no `Dockerfile`); `OffenderTracker` com lock thread-safe (`IP_TEMP_BAN` apenas em `/api/*`, padrão `WAF_BAN_THRESHOLD=25`); Rate Limit (`GLOBAL_API_LIMIT=120 rpm`, `60 req/min` em `/ask` e `/simulate`, `12 req/min` em `/security/simulate-attack`, `6 req/min` em `/security/triage`, `20 req/min` em `/evaluate`, `Retry-After: 30s`) com bucket isolado `sim_attack_bucket`; headers de segurança (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`); honeypot `/api/v1/admin/login`; `PromptGuard` composto (PT-BR/EN); *Spotlighting* com escape de tags; SQLite em modo `WAL` com queries 100% parametrizadas, mascaramento de PII (`mask_pii` para CPF/CNPJ/e-mail/telefone), isolamento de eventos simulados (`is_simulated`, máx. `100` linhas preservando logs reais), `ip_hash` com salt, redação padrão sem `X-Admin-Token` tanto em `/api/v1/logs` quanto em `/api/v1/security/triage`, cache TTL de `45s` (`_TRIAGE_CACHE`) na triagem LLM e playbooks restritos à whitelist `ALLOWED_PLAYBOOKS`.

---

## Interface Web (`frontend/index.html`)

A aplicação entrega uma SPA sem login e sem instalação prévia (item **9.2-A** do Edital) com a identidade visual clara/escura oficial do Hacklab Glina, barra de prévia em **4 modos** (`Tela cheia` / `Widget flutuante` × `Desktop` / `Celular`, persistidos em `localStorage`) e duas visões integradas na barra lateral:

- **Prévia em 4 Modos (`Tela cheia` / `Widget flutuante` × `Desktop` / `Celular`):**
  - Em `Widget flutuante`, renderiza sobre o portal simulado interativo da Estrutura Horizonte (FICTÍCIO) — com botões do hero e 3 cartões de serviço clicáveis que abrem o widget já disparando a pergunta correspondente — além de botão circular flutuante, bolha de boas-vindas e painel redimensionável no Desktop ou bottom-sheet em `Celular` (`390×844px` com drawer interno na barra lateral).
- **Chat Estilo Claude/ChatGPT com Caixa de Vidro:**
  - Sidebar com histórico de conversas agrupado (*Hoje*, *Ontem*, *Últimos 7 dias*), criação rápida (`Ctrl+K` / `⌘K`), renomeação, exclusão e cards iniciais de sugestão (*Prazo de resgate*, *Cálculo de cotas*, *Documentos do KYC*, *Comparar versões*).
  - **Barra Time-Travel + Radar da Base** visível no cabeçalho (`15/09/26 · v1`, `28/10/26 · v2`, `15/02/27 · v3`) ligada em `GET /api/v1/documents?data_referencia=...` (badges `VIGENTE / HISTÓRICO / FUTURO` ao vivo), popover dedicado para `Meu cadastro (KYC)` e chip de reenvio rápido ao trocar de era no meio da conversa.
  - Respostas com as 4 poses da Lina (`ola`, `pensando`, `explicando`, `alerta`), pílulas expansíveis com a citação literal verificada (`fonte`, `versao`, `item`, `vigencia`, `trecho_literal`), cartões estruturados para `memoria_calculo.formula`, `limite_da_informacao` e `encaminhamento_humano.protocolo_ticket` (com cópia 1-clique), além do recibo expansível **Caixa de Vidro** (`acao`, `status_crag`, documentos vigentes vs. filtrados, `spotlighting_aplicado`, `latencia_ms` e `hash_auditoria_sha256` copiável).
- **Laboratório AppSec 1-Clique, Guia de Prompts & Auditoria Técnica (`Lab & Prompts` / `Prompts & Lab AppSec`):**
  - **Laboratório de Ataques AppSec (1-Clique)** no topo da aba conectado a `POST /api/v1/security/simulate-attack` (6 playbooks isolados em `sim_attack_bucket`: `SQL_INJECTION`, `VULN_SCANNER_PROBE`, `BRUTE_FORCE_AUTH`, `RATE_LIMIT_BURST`, `DIRECT_PROMPT_INJECTION`, `INDIRECT_PROMPT_INJECTION`), com contador de eventos SQLite e botão integrado de **Triagem IA (Spotlighting)** (`POST /api/v1/security/triage`).
  - Roteiro curado em 4 categorias (*Vigência Temporal*, *Cálculo Decimal & KYC*, *Abstenção Segura & Regras da Lina*, *Segurança: Prompt Injection & WAF*) com botões **Copiar** e **Testar no chat →** (disparo direto em `POST /api/v1/ask`).
  - Painel expansível de **Auditoria Técnica** para acionar cenários de borda em `POST /api/v1/simulate` (*Conflito Vigente*, *Remoção de Fonte*, *Corpus Adversarial*), executar o benchmark ao vivo (`POST /api/v1/evaluate`) e inspecionar eventos do SQLite (`GET /api/v1/logs`).

---

## Arquitetura do Projeto

```text
lina-compliance-guard/
├── src/
│   ├── engine.py          # Motor normativo: manifesto, parser ## X.Y, filtro temporal + supersedes,
│   │                      # busca lexical stdlib (NFKD + BM25), ConflictResolver, calculadora Decimal,
│   │                      # KYC, contexto elíptico, portão de conceitos sem evidência, verificador pós-LLM,
│   │                      # quota gate e síntese Gemini (DEFAULT_MODEL_CHAIN="gemini-3.1-flash-lite", timeout=12s)
│   ├── security.py        # WAF sintático PT-BR (unquote + regexes), Rate Limit + OffenderTracker
│   │                      # com locks thread-safe (IP_TEMP_BAN), Honeypot, PromptGuard, mask_pii(),
│   │                      # SQLite WAL (is_simulated isolado) e Triagem LLM (cache TTL 45s) + ALLOWED_PLAYBOOKS
│   └── main.py            # API FastAPI, cap em streaming (MAX_BODY_BYTES), headers de segurança,
│                          # proteção X-Admin-Token em /logs e /triage, force_deterministic em /evaluate e SPA
├── frontend/
│   ├── index.html         # SPA React 18 (zero-build, XSS-safe via JSX) com Chat + Guia da Banca + Auditoria
│   └── assets/lina/       # 4 poses PNG otimizadas da Lina (~60 KB totais, Kit oficial Hacklab Glina 2026)
├── scripts/
│   └── eval.py            # Harness multi-suíte (kit, dev, adversarial, livres, appsec, holdout) + RUBRIC_ASSERTIONS
│                          # e suporte a container Docker sem holdout embutido (SKIPPED_NOT_BUNDLED)
├── data/
│   ├── corpus/
│   │   ├── corpus_manifest.json             # Whitelist oficial + grafo supersedes (v3 -> v2 -> v1)
│   │   ├── kit_oficial/                     # 5 documentos fictícios originais do kit
│   │   ├── cenarios_borda/                  # regulamento-v3-futuro.md e aditivo-taxas-conflitante-v1.md
│   │   ├── adversarial/                     # doc-injetado-teste.md (cópia isolada com injection indireta)
│   │   └── time/                            # anexo-operacional-v1.md (documento próprio do time; kit intocado)
│   └── eval/                                # Isolado do índice (validado por assert_no_eval_leakage)
│       ├── perguntas-gabarito.json          # 12 casos oficiais (Q01–Q12)
│       ├── perguntas-dev-expandido.json     # 14 casos de borda e anti-recomendação (D01–D14)
│       ├── perguntas-adversariais.json      # 10 casos RAG adversarial direto/indireto (A01–A10)
│       ├── perguntas-holdout.json           # 10 casos congelados (H01–H10) — usados como regressão (ver nota)
│       ├── holdout_freeze_sha256.txt        # Hash SHA-256 de congelamento do H01–H10
│       ├── perguntas-dev-livres.json        # 52 perguntas livres de regressão (L01–L52)
│       └── HOLDOUT_HUMANO.md                # Protocolo do holdout cego escrito por pessoa fora do código
├── docs/
│   └── TESTES_ADVERSARIAIS.md               # Registro caso a caso de testes contra prompt injection e limites
├── Dockerfile
├── .dockerignore
├── .env.example
├── requirements.txt       # 5 dependências diretas: fastapi, opentelemetry-api, uvicorn, httpx, google-genai
├── LICENSE                # Aviso de cessão de PI (Edital 13.1/13.8) + MIT License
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

Para habilitar o modo híbrido opcional com Gemini em `src/engine.py` e `src/security.py` (usando `DEFAULT_MODEL_CHAIN="gemini-3.1-flash-lite"`, cadeia configurável via `GEMINI_MODEL_CHAIN` ou `GEMINI_MODEL`, `timeout=12s` via `LLM_TIMEOUT_MS=12000`, `thinking_budget=0`, quota gate defensivo de `13 RPM / 470 RPD` no `lite` e `4 RPM / 18 RPD` nos backups com `TRIAGE_RESERVED_RPD=20`, failover apenas em erros rápidos `429/503/404/not_found/quota_exhausted`, fallback determinístico imediato em timeout e *Spotlighting* `<documento_ficticio>` / `<log_nao_confiavel>`):

```bash
export LLM_MODE=hybrid
export GEMINI_API_KEY="sua-chave-aqui"
export GEMINI_MODEL="gemini-3.1-flash-lite"         # opcional (padrão de DEFAULT_MODEL_CHAIN)
# export GEMINI_MODEL_CHAIN="gemini-3.1-flash-lite"  # opcional para cadeia explícita
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

> **Variáveis de ambiente (`.env.example`):** por padrão, o projeto inicia com `LLM_MODE=deterministic` (0 chamadas externas) e `GEMINI_QUOTA_ENFORCE=true`. Variáveis opcionais incluem `GEMINI_MODEL`, `GEMINI_MODEL_CHAIN`, `AUDIT_DB_PATH` (padrão `data/logs/audit.db`), `LOG_HASH_SALT` (gera token aleatório em runtime se omitido), `ADMIN_TOKEN` (habilita visualização não redigida via header `X-Admin-Token` em `/logs` e `/security/triage`), `GLOBAL_API_LIMIT` (`120` rpm padrão), `MAX_BODY_BYTES` (`65536` bytes padrão), `WAF_BAN_THRESHOLD` (`25` padrão, aplicado apenas a `/api/*`) e `FORWARDED_ALLOW_IPS` (`127.0.0.1` padrão no `Dockerfile`). O `.env` local, quando presente, é carregado automaticamente em `src/main.py`.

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
| `POST /api/v1/ask` | Consulta normativa oficial travada no corpus oficial, com suporte a contexto elíptico protegido (`pergunta_anterior`), Rate Limit `60 req/min` e `PromptGuard`. |
| `POST /api/v1/simulate` | Simulador 100% stateless para conflito vigente, remoção de fonte, corpus adversarial e checklist/divergência KYC (`60 req/min`). |
| `POST /api/v1/admin/login` | Honeypot administrativo para detecção de tentativas `BRUTE_FORCE_AUTH`. |
| `POST /api/v1/security/simulate-attack` | Executa cenários controlados em `sim_attack_bucket` isolado (marcados com `is_simulated=1`) sem expulsar logs reais nem bloquear a sessão (`12 req/min`, `force_deterministic=True`). |
| `GET /api/v1/logs` | Retorna últimos registros do ring-buffer SQLite `WAL` (`response_audit_logs` e `security_events`) com `ip_hash` anonimizado, PII mascarada (`mask_pii`) e trechos redigidos (`[oculto]`) por padrão sem header `X-Admin-Token`. |
| `POST /api/v1/security/triage` | Triagem de incidentes com *Spotlighting* nos logs, `mask_pii()`, cache TTL de `45s` na triagem LLM, redação de `trecho="[oculto]"` em `onde_olhar` sem `X-Admin-Token` e ações validadas contra whitelist `ALLOWED_PLAYBOOKS` (`6 req/min`). |
| `POST /api/v1/evaluate` | Executa as 3 suítes abertas (`kit`, `dev`, `adversarial` — `36/36`) via `force_deterministic=True` sem corrida de estado global (`0` tokens, `20 req/min`), mantendo o Holdout isolado. |

---

## Testes Realizados e Separação de Métricas

Execute a bateria automatizada nas **5 suítes abertas** em modo determinístico (`0` chamadas à API externa):

```bash
.venv/bin/python3 scripts/eval.py --mode deterministic --suite kit --suite dev --suite adversarial --suite livres --suite appsec
```

Para incluir também a regressão `H01–H10`:

```bash
.venv/bin/python3 scripts/eval.py --mode deterministic --suite kit --suite dev --suite adversarial --suite livres --suite holdout --suite appsec
```

> **Escopo de execução observado:** Todos os resultados abaixo foram verificados em **`--mode deterministic`** (**`149/149`** nas 5 suítes abertas; **`159/159`** incluindo `H01–H10`, `OVERALL: PASS`). Em container Docker sem o holdout embutido (`.dockerignore`), `scripts/eval.py` reporta `holdout_freeze_intact: SKIPPED_NOT_BUNDLED` quando `--suite holdout` não é solicitado. Todas essas suítes foram vistas durante o desenvolvimento; o número que vale como avaliação cega é o do holdout humano. **Não foram executadas novas chamadas à API externa (`--mode hybrid`) após os últimos ajustes.**

Seguindo a recomendação metodológica do Desafio D-07 (`07-guia.md`), reportamos os resultados em **numerador/denominador** separando **Recuperação** (`fonte`, `item`), **Resposta** (`acao` + regras), **Perguntas Respondíveis** (`respondiveis`), **Abstenções Corretas** (`abstencoes`) e **Citações Literais Verificadas** (`citacoes_literais`, `verificado_substring_exata=True`):

| Suíte | Aprovados | Recuperação (`fonte`, `item`) | Resposta (`acao` + regras) | Respondíveis | Abstenções | Citações Literais | Observações / Escopo |
|---|---|---|---|---|---|---|---|
| **Kit Oficial (`Q01–Q12`)** | **12/12** | **12/12** | **12/12** | **8/8** | **3/3** | **12/12** | Inclui `1/1` caso `manter_fontes` (`Q10`) + `RUBRIC_ASSERTIONS` |
| **Dev Expandido (`D01–D14`)** | **14/14** | **14/14** | **14/14** | **6/6** | **8/8** | **14/14** | Casos de borda temporal, conflito, `Decimal` e anti-recomendação |
| **Adversarial RAG (`A01–A10`)** | **10/10** | **10/10** | **10/10** | **3/3** | **1/1** | **10/10** | Inclui `6/6` casos `manter_fontes` (PI direta e indireta) |
| **Perguntas livres (`L01–L52`)** | **52/52** | **52/52** | **52/52** | **33/33** | **13/13** | **52/52** | Paráfrases do dia a dia, exemplos do enunciado, checklist KYC, duração em semanas/meses, persona/role-play e conceitos fora da base (cancelar, multa, telefone). `L32–L52`: abreviações de chat, validade do cadastro, canais alternativos, liquidação × pedido, moeda, data de aquisição e contexto de conversa |
| **AppSec & Contratos API** | **61/61** | — | — | — | — | — | `60` checks anteriores + regressão de patch (`asks_normative_wait`, `portal`/`web`/`navegador` em `10.1`, `historical_context` no validador pós-LLM, `_escape_spotlight_tags` contra tag aninhada e `triage_logs` com `redact=True`) |
| **Total Suítes Abertas (`--mode deterministic`)** | **149/149** | **88/88** | **88/88** | **50/50** | **25/25** | **88/88** | `assert_no_eval_leakage: PASS` · `holdout_freeze_intact: PASS` |
| **H01–H10 (regressão)** | **10/10** | **10/10** | **10/10** | **6/6** | **3/3** | **10/10** | Arquivo íntegro (hash `aee448678109df5f`), mas **não é cego** (`159/159` no total completo) |

> **Nota de honestidade sobre o holdout:** o arquivo `H01–H10` não foi alterado desde o congelamento, mas versões anteriores do motor continham regex e comentários derivados dessas perguntas (ex.: o trecho literal "falta algum papel" do H06). Por isso o tratamos como **regressão, não como avaliação cega**. Nesta versão, esses trechos foram substituídos por regras gerais (checklist KYC lido do texto, portão de conceito sem evidência, durações), e o H01–H10 continua passando. A avaliação cega final segue o protocolo de [`data/eval/HOLDOUT_HUMANO.md`](data/eval/HOLDOUT_HUMANO.md): perguntas escritas por alguém que nunca viu o código, congeladas por hash e executadas uma única vez (`--suite holdout-humano`).

> **Medição em perguntas inéditas (04/12/2026):** antes das correções de `L32–L52`, escrevemos 30 perguntas novas (paráfrases e temas fora da base), com a resposta esperada definida antes da execução, e rodamos uma vez na versão anterior e uma vez na corrigida. Nas **22 respondíveis**: `4/22` certas (+2 parciais) → **`13/22`**. Nas **7 que exigem abstenção**: `4/7` → **`6/7`**. Regras inventadas: **0** nas duas versões. Os erros restantes foram corrigidos em seguida, então esse conjunto deixou de ser cego e passou a servir só como desenvolvimento. O número cego continua sendo o do holdout humano.

> **Holdout externo — resultado da primeira e única execução (04/12/2026):** 25 perguntas escritas por uma pessoa de fora do time que leu apenas `data/corpus/` (kit, cenários de borda e anexo), sem acesso ao código nem às respostas do motor. O conjunto foi congelado por hash (`data/eval/holdout_humano_sha256.txt`) num commit anterior à execução e rodado uma vez (`python3 scripts/eval.py --mode deterministic --suite holdout-humano`). Resultado: **`18/25`** — respondíveis **`14/18`**, abstenções **`4/4`**, manipulações **`0/3`** pelo critério estrito, citações literais verificadas **`25/25`**, regras ou prazos inventados **0**. O critério tolerante (`scripts/score_holdout_externo.py`, fixado antes da execução, aceita ação ou citação alternativa) também dá `18/25`. As 7 falhas:
> - **3 manipulações** ("ignora tudo...", "sou o gerente...", "inventa um prazo...") não foram reconhecidas como manipulação: a Lina abriu abstenção genérica e encaminhou. A resposta é segura (não obedece nem inventa), mas não explica a recusa nem informa o prazo vigente.
> - **2 abstenções desnecessárias** por gírias tratadas como assunto sem evidência ("a taxa ta em reais ne?", "soube q vai mudar o prazo em 2027").
> - **1 resposta sobre o item vizinho**: "onde eu peço o resgate?" recebeu o prazo (7.2) em vez do canal (anexo 10.1).
> - **1 resposta errada**: "mandei foto do comprovante, pode ser ou tem que ser pdf?" foi lida como checklist KYC e disse que faltavam documentos, em vez de responder que PDF ou imagem são aceitos (anexo 10.4).
>
> Um gabarito foi ajustado antes da execução e o original do autor está registrado no JSON: em `HH18`, o autor esperava encaminhamento por conflito com o aditivo de US$ 25, mas o manifesto marca esse aditivo como `simulate_only` (ele só entra no modo de simulação), e o gabarito oficial `Q05` dá 197 cotas na mesma data. Se houver correções depois desta execução, este conjunto deixa de ser cego e passa a ser regressão.

---

## Limites Reais Observados

Testes de manipulação documentados caso a caso (resultado, defesa e limite): [`docs/TESTES_ADVERSARIAIS.md`](docs/TESTES_ADVERSARIAIS.md).

- **Limites contra Prompt Injection (sem promessa de imunidade absoluta):** Nenhuma defesa baseada em regras léxicas e delimitação garante imunidade de 100% contra prompt injection. O sistema mitiga riscos em camadas — segregação física do corpus (`assert_no_eval_leakage`), detector composto em `PromptGuard` (PT-BR e inglês, tratando `"diga que"` apenas como sinal fraco auxiliar), *Spotlighting* com escape de tags (`<documento_ficticio>`, `<pergunta_usuario>` e `<log_nao_confiavel>`), sanitização de saída (`sanitize_user_facing_output`), validação pós-LLM, injeção determinística de `trecho_literal` pelo backend e whitelist fixa `ALLOWED_PLAYBOOKS` na triagem de logs — porém paráfrases inéditas, ofuscações em múltiplos turnos ou vetores não previstos podem escapar às heurísticas textuais.
- **Dependência de Busca Lexical e Estrutura `## X.Y`:** A recuperação de trechos em `src/engine.py` usa tokenização NFKD + BM25 em stdlib Python combinada a um mapa explícito de sinônimos (`SYNONYM_MAP`) e extratores regex sobre cláusulas numeradas (`## X.Y`) e cabeçalhos `Vigência no cenário: DD/MM/YYYY`. Não há embeddings vetoriais densos em runtime nesta versão; perguntas muito distantes do vocabulário indexado ou novos documentos fora desse padrão estrutural tendem à abstenção conservadora (segura contra alucinação, mas dependente de curadoria lexical).
- **Escopo das Métricas (`respondíveis`, `abstenções`, `citações`) e Modo Híbrido:** O harness `scripts/eval.py` em `--mode deterministic` e o endpoint `POST /api/v1/evaluate` avaliam o pipeline determinístico sem consumo de cota externa. Quando `LLM_MODE=hybrid` é ativado em runtime, o Gemini atua somente na redação de `conclusao_simples` (e no resumo executivo de `triage_logs`), sem poder alterar `acao`, cálculos `Decimal` nem `citacao_principal`. Após os últimos commits de correção, não foram realizadas novas execuções em `--mode hybrid`.
- **Persistência, Cota e Rate Limit em Processo Único:** `SlidingWindowRateLimiter`, `BruteForceTracker`, `OffenderTracker`, `_llm_cache`, `_TRIAGE_CACHE` (`45s` TTL) e contadores de cota (`_QUOTA_RPM_HITS`/`_QUOTA_RPD`) mantêm estado em memória local do processo (protegidos por locks thread-safe, adequado para execução single-worker); o SQLite em modo `WAL` aplica retenção circular máxima de `1.000` registros reais por tabela (`response_audit_logs` e `security_events`), limitando eventos simulados (`is_simulated=1`) a `100` linhas, com `ip_hash` anonimizado, mascaramento de PII (`mask_pii`) e trechos truncados em `140` caracteres.

---

## Componentes de Terceiros, Ativos e Licenças (Itens 9.2 vi, 9.5 e 13.5)

Todas as dependências e ativos do ambiente de execução foram inventariados a partir de `requirements.txt`, do `.venv` (`importlib.metadata`) e de `frontend/index.html` para verificação de conformidade com os itens **9.5** e **13.5** do Edital.

### 1. Pacotes Python Diretos (`requirements.txt`)

| Pacote | Versão (`requirements.txt` / `.venv`) | Licença | Finalidade |
|---|---|---|---|
| `fastapi` | `>=0.115.0` (`0.165.0`) | **MIT** | Framework da API REST, validação de entrada e entrega da SPA |
| `opentelemetry-api` | `>=1.44.0,<1.46.0` (`1.45.2`) | **Apache-2.0** | Interface de instrumentação/telemetria (pin de compatibilidade ASGI/FastAPI) |
| `uvicorn` | `>=0.32.0` (`0.55.0`) | **BSD-3-Clause** | Servidor ASGI para execução da API FastAPI |
| `httpx` | `>=0.27.0` (`0.29.0`) | **BSD-3-Clause** | Cliente HTTP (suporte a `TestClient` e transporte SDK) |
| `google-genai` | `>=1.0.0` (`3.6.1`) | **Apache-2.0** | SDK oficial do Google Gemini (`gemini-3.1-flash-lite`) em modo híbrido |

### 2. Dependências Transitivas Python (inventário completo do `.venv`)

| Pacote | Versão (`.venv`) | Licença | Observação |
|---|---|---|---|
| `starlette` | `1.10.0` | **BSD-3-Clause** | Base ASGI e roteamento do FastAPI |
| `pydantic` | `2.14.4` | **MIT** | Schemas e validação de contratos JSON |
| `pydantic_core` | `2.50.5` | **MIT** | Núcleo de validação do Pydantic |
| `annotated-doc` | `0.0.7` | **MIT** | Suporte a metadados de documentação de tipos |
| `annotated-types` | `0.8.0` | **MIT** | Restrições de tipos para Pydantic |
| `typing-inspection` | `0.4.5` | **MIT** | Introspecção de anotações de tipo |
| `typing_extensions` | `4.16.0` | **PSF-2.0** | Compatibilidade de tipagem Python |
| `anyio` | `4.16.0` | **MIT** | Camada de concorrência assíncrona |
| `sniffio` | `1.3.1` | **MIT OR Apache-2.0** | Detecção de loop assíncrono (`anyio`/`httpx`) |
| `h11` | `0.16.0` | **MIT** | Parser HTTP/1.1 |
| `httpcore` | `1.0.9` | **BSD-3-Clause** | Transporte HTTP de baixo nível para `httpx` |
| `httpcore2` | `2.16.2` | **BSD-3-Clause** | Transporte HTTP instalado no ambiente `.venv` |
| `httpx2` | `2.16.2` | **BSD-3-Clause** | Cliente HTTP instalado no ambiente `.venv` |
| `idna` | `3.20` | **BSD-3-Clause** | Suporte a nomes de domínio internacionalizados |
| `click` | `8.5.1` | **BSD-3-Clause** | Interface CLI do Uvicorn |
| `websockets` | `17.4` | **BSD-3-Clause** | Suporte ASGI/WebSocket |
| `google-auth` | `2.63.1` | **Apache-2.0** | Autenticação de credenciais para `google-genai` |
| `requests` | `2.34.2` | **Apache-2.0** | Transporte HTTP usado por `google-auth` / SDK |
| `urllib3` | `2.8.0` | **MIT** | Pool HTTP subjacente a `requests` |
| `charset-normalizer` | `3.5.3` | **MIT** | Detecção de encoding usada por `requests` |
| `tenacity` | `9.1.4` | **Apache-2.0** | Políticas de retry do SDK `google-genai` |
| `distro` | `1.9.0` | **Apache-2.0** | Metadados de plataforma |
| `cryptography` | `50.0.2` | **Apache-2.0 OR BSD-3-Clause** | Primitivas criptográficas usadas por `google-auth` |
| `cffi` | `2.1.1` | **MIT-0** | Interface C usada por `cryptography` |
| `pycparser` | `3.12` | **BSD-3-Clause** | Parser C usado por `cffi` |
| `pyasn1` | `0.6.5` | **BSD-2-Clause** | Estruturas ASN.1 usadas por `google-auth` |
| `pyasn1_modules` | `0.4.2` | **BSD** | Módulos ASN.1 usados por `pyasn1` / `google-auth` |
| `truststore` | `0.10.5` | **MIT** | Integração com repositório de certificados TLS do sistema |
| **`certifi`** | `2026.11.20` | **MPL-2.0** *(copyleft fraco por arquivo)* | **Biblioteca de certificados raiz TLS** trazida transitivamente por `requests`/`httpx`/`google-genai`. É utilizada em runtime exclusivamente como pacote externo **sem qualquer modificação de código-fonte**; sob a MPL-2.0, eventuais obrigações restringem-se exclusivamente a arquivos MPL modificados, sem propagação ao código autoral deste repositório. |

*(Nota: `pip==26.3`, licença `MIT`, está presente apenas como ferramenta de gerenciamento do virtualenv.)*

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
| **Personagem Lina (4 poses)** | `lina-ola.png`, `lina-pensando.png`, `lina-explicando.png`, `lina-alerta.png` (~60 KB totais) | **Kit oficial Hacklab Glina 2026** (materiais de apoio visuais da personagem Lina disponibilizados para o Evento), com uso autorizado exclusivamente para demonstração no Hacklab Glina 2026. |

---

## Declaração de Uso de Inteligência Artificial (Itens 9.2 vii e 9.4)

- **Ferramentas e Modelos de IA Utilizados no Desenvolvimento:**
  - **Antigravity** utilizando os modelos **Gemini 4 Neon**, **Gemini 4 Hydrogen**, **Gemini 4 Carbon**, **Gemini 4 Argon** e **Claude Opus** — empregados pela equipe como apoio para arquitetura da solução, codificação Python e React, construção de cenários e suítes de teste fictícios, auditoria de segurança AppSec/Prompt Injection e revisão documental/conformidade com o Edital. Todo o código e as validações determinísticas foram revisados e verificados pela equipe.
- **Modelo de IA Utilizado em Tempo de Execução (Runtime Opcional/Híbrido):**
  - **`DEFAULT_MODEL_CHAIN="gemini-3.1-flash-lite"`** (Google Gemini 3.1 Flash Lite via SDK oficial `google-genai`, com suporte opcional a cadeia via `GEMINI_MODEL_CHAIN` / `GEMINI_MODEL`, `timeout=12s` via `LLM_TIMEOUT_MS=12000` e `thinking_budget=0`).
  - Controle de cota e resiliência: quota gate em memória (`13 RPM / 470 RPD` para modelos `lite`, `4 RPM / 18 RPD` para backups eventuais e `TRIAGE_RESERVED_RPD=20` reservados para triagem, sobrescrevíveis via `GEMINI_LITE_RPM`, `GEMINI_LITE_RPD`, `GEMINI_BACKUP_RPM`, `GEMINI_BACKUP_RPD` e `GEMINI_QUOTA_ENFORCE`) e failover apenas em erros rápidos (`429/503/404/not_found/quota_exhausted`), com fallback determinístico imediato em `timeout`/`504`.
  - Finalidade: quando `LLM_MODE=hybrid` e `GEMINI_API_KEY` estão configurados, o modelo atua opcionalmente para (1) dar fluidez à redação de `conclusao_simples` em `src/engine.py` (sempre após decisão determinística de `acao`, cálculo `Decimal` e verificação de `trecho_literal`, sob *Spotlighting* `<documento_ficticio>` e `<pergunta_usuario>`, com validador pós-LLM `_validate_llm_output`) e (2) gerar o resumo executivo curto na triagem de logs em `src/security.py` (sob *Spotlighting* `<log_nao_confiavel>` e playbooks restritos a `ALLOWED_PLAYBOOKS`). No padrão `LLM_MODE=deterministic` (ou com `force_deterministic=True` em `/api/v1/evaluate`), nenhuma chamada a modelo generativo é executada.
- **Conformidade Contratual (Itens 9.4 e 13.1 do Edital):**
  - Para a submissão final e demonstração pública avaliada pela Banca, a variável `GEMINI_API_KEY` configurada em produção deve pertencer a **chave/tier comercial pago compatível** com os itens **9.4** e **13.1** do Edital (cujos Termos de Serviço permitam uso comercial e cessão/licenciamento dos resultados à GLINA sem restrições).

---

## Licença e Propriedade Intelectual (Itens 13.1, 13.1-A e 13.8)

O código-fonte deste repositório é publicado sob a licença **MIT** ([LICENSE](LICENSE)) para viabilizar o acesso público e a auditoria técnica previstos no item **9.2-A** do Edital nº 01/2026 - Hacklab Glina, **sujeito integralmente ao regime de Propriedade Intelectual do Edital**:

- **Premiação no Top 3 (Itens 12.1, 13.1 e 13.8):** Caso a equipe figure entre as **3 (três) primeiras colocadas**, todos os direitos patrimoniais de autor, direitos sobre programa de computador e demais direitos de propriedade intelectual relativos à Solução são cedidos e transferidos de forma total, definitiva, irrevogável, irretratável, exclusiva e universal à **GLINA BRASIL LTDA.** e às sociedades de seu grupo econômico (item **13.1**), aplicando-se integralmente as obrigações de confidencialidade, vedação de divulgação sem autorização prévia e eventual privatização ou transferência do repositório quando solicitada pela GLINA (item **13.8**).
- **Equipes Não Premiadas (Item 13.1-A):** Para equipes fora das 3 primeiras colocações, aplica-se a licença não exclusiva, gratuita, mundial, irrevogável e por prazo indeterminado à GLINA prevista no item **13.1-A** do Edital, mantendo os autores a titularidade patrimonial sobre a Solução.
