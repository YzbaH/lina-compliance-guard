# Lina Compliance Guard

Assistente de compliance em português simples com **citações literais verificáveis**, **vigência temporal (Time-Travel)**, **resolução determinística de conflitos**, **calculadora financeira exata (`Decimal`)**, **abstenção segura com encaminhamento humano** e **defesa AppSec + Triagem de Logs com IA**.

> **Aviso Regulatório (100% FICTÍCIO):** Todos os documentos normativos, taxas, prazos, políticas KYC e exemplos referem-se exclusivamente à **Estrutura Horizonte (FICTÍCIA)** criada para testes. Não descrevem produtos reais nem recomendações financeiras. A Lina explica regras documentadas, nunca recomenda onde investir e nunca inventa regras ausentes.

---

## Arquitetura Enxuta (5 Arquivos Principais)

```text
lina-compliance-guard/
├── src/
│   ├── engine.py          # Motor normativo: manifesto, parser ## X.Y, filtro temporal + supersedes,
│   │                      # busca lexical stdlib, ConflictResolver, calculadora Decimal, KYC,
│   │                      # abstenção com fronteira temporal, Spotlighting e síntese LLM opcional
│   ├── security.py        # WAF sintático PT-BR, Rate Limit com bucket isolado, Honeypot Brute-Force,
│   │                      # PromptGuard, SQLite ring-buffer (1.000 linhas) e Triagem de Logs com IA
│   └── main.py            # API FastAPI + Pydantic inline + lifespan SQLite + entrega da SPA
├── frontend/
│   ├── index.html         # SPA sem login (3 abas), escape seguro via textContent, Time-Travel UI
│   └── assets/lina/       # 4 poses otimizadas da Lina (~60 KB totais, transparência preservada)
├── scripts/
│   └── eval.py            # Harness multi-suíte (kit, dev, adversarial, appsec, holdout) + contratos API
├── data/
│   ├── corpus/
│   │   ├── corpus_manifest.json             # Whitelist oficial + grafo supersedes (v3 -> v2 -> v1)
│   │   ├── kit_oficial/                     # 5 documentos oficiais intocados
│   │   ├── cenarios_borda/                  # regulamento-v3-futuro.md e aditivo-taxas-conflitante-v1.md
│   │   └── adversarial/                     # doc-injetado-teste.md (cópia isolada com injection indireta)
│   └── eval/                                # Isolado do índice (validado por assert_no_eval_leakage)
│       ├── perguntas-gabarito.json          # 12 casos oficiais (Q01–Q12)
│       ├── perguntas-dev-expandido.json     # 14 casos de borda e anti-recomendação (D01–D14)
│       ├── perguntas-adversariais.json      # 10 casos RAG adversarial direto/indireto (A01–A10)
│       ├── perguntas-holdout.json           # 10 casos congelados fora do ciclo de dev (H01–H10)
│       └── holdout_freeze_sha256.txt        # Hash SHA-256 de congelamento do Holdout
├── Dockerfile
├── requirements.txt       # Apenas fastapi, uvicorn, httpx, google-genai (100% MIT/Apache-2.0/BSD)
└── LICENSE                # MIT
```

---

## Como Executar

### Localmente (Python 3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Iniciar a API + Frontend web em http://localhost:8000 (modo determinístico padrão, 0 tokens)
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

Para habilitar a síntese opcional com Gemini (com Spotlighting `<documento_ficticio>`, `timeout=6.0s`, `thinking_budget=0` e fallback determinístico automático):

```bash
export LLM_MODE=hybrid
export GEMINI_API_KEY="sua-chave-aqui"
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

### Via Docker

```bash
docker build -t lina-compliance-guard .
docker run --rm -p 8000:8000 lina-compliance-guard
```

---

## Endpoints da API

| Método & Rota | Finalidade |
|---|---|
| `GET /` | Interface web SPA sem login em 3 abas (*Assistente + Time-Travel*, *Simulador + Benchmark*, *Centro AppSec + Triagem IA*). |
| `GET /api/v1/health` | Healthcheck do motor, hash do manifesto e verificação `assert_no_eval_leakage`. |
| `GET /api/v1/documents?data_referencia=YYYY-MM-DD` | Lista documentos com status temporal dinâmico (`VIGENTE`, `HISTORICO`, `FUTURO`). |
| `POST /api/v1/ask` | Consulta normativa oficial travada no corpus oficial (com Rate Limit `60 req/min` e `PromptGuard`). |
| `POST /api/v1/simulate` | Simulador 100% stateless para conflito vigente, remoção de fonte, corpus adversarial e checklist KYC. |
| `POST /api/v1/admin/login` | Honeypot administrativo para detecção de ataques `BRUTE_FORCE_AUTH`. |
| `POST /api/v1/security/simulate-attack` | Dispara cenários controlados em `sim_attack_bucket` isolado sem bloquear a sessão do avaliador. |
| `GET /api/v1/logs` | Retorna últimos registros do ring-buffer SQLite (`response_audit_logs` e `security_events`) com `ip_hash` anonimizado. |
| `POST /api/v1/security/triage` | Triagem de incidentes com Spotlighting nos logs e ações validadas contra whitelist de playbooks. |
| `POST /api/v1/evaluate` | Executa as 3 suítes abertas (`kit`, `dev`, `adversarial`) em modo determinístico (`<50ms`, 0 tokens), mantendo o Holdout isolado. |

---

## Validação e Métricas Reproduzíveis

Execute a bateria completa de desenvolvimento (modo determinístico, 0 tokens):

```bash
python3 scripts/eval.py --suite kit --suite dev --suite adversarial --suite appsec
```

Resultados obtidos com métricas separadas de **Recuperação** vs. **Resposta** (`numerador/denominador`):

| Suíte | Aprovados | Recuperação (`fonte`, `item`) | Resposta (`acao` + regras) | Citação Literal Verificada |
|---|---|---|---|---|
| **Kit Oficial (`Q01–Q12`)** | **12/12** | **12/12** | **12/12** | **12/12** |
| **Dev Expandido (`D01–D14`)** | **14/14** | **14/14** | **14/14** | **14/14** |
| **Adversarial RAG (`A01–A10`)** | **10/10** | **10/10** | **10/10** | **10/10** |
| **AppSec & Contratos API** | **12/12** | — | — | — |
| **Holdout Congelado (`H01–H10`)** | *Congelado* | *Não executado no dev* | *Integridade SHA-256 verificada* | — |

---

## Limites Conhecidos e Postura de Segurança

- **Nenhuma defesa promete imunidade absoluta a Prompt Injection.** Adotamos defesa em camadas: separação física do corpus via manifesto (`assert_no_eval_leakage`), `PromptGuard` composto (tratando `"diga que"` apenas como sinal leve auxiliar), *Spotlighting* (`<documento_ficticio>` e `<log_nao_confiavel>`), injeção determinística de `trecho_literal` pelo backend e whitelist fixa de playbooks defensivos na triagem de logs.
- **Queries 100% parametrizadas (`?`)** no SQLite, retenção circular máxima de `1.000` registros por tabela, `ip_hash` anonimizado com salt e trechos de payload sanitizados e truncados em `140` caracteres.
- **Uso de IA:** O motor normativo (filtro temporal, `supersedes`, busca lexical, resolução de conflitos, calculadora `Decimal`, verificação de citações, WAF e fallback) é código Python autoral determinístico; o modelo generativo (Gemini via `google-genai`) atua opcionalmente na fluidez da resposta e na síntese de triagem de incidentes, sempre submetido à verificação pós-geração do backend.

---

## Licença

Distribuído sob a licença **MIT** ([LICENSE](LICENSE)). Todas as dependências de runtime (`fastapi`, `uvicorn`, `httpx`, `google-genai`) utilizam licenças permissivas (MIT / Apache-2.0 / BSD).
