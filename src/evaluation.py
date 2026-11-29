"""Avaliação automatizada compartilhada por `scripts/eval.py` e `POST /api/v1/evaluate`.

Cada caso do gabarito tem: id, data_referencia, pergunta, acao esperada
(responder | abster_e_encaminhar | manter_fontes), fonte e item esperados e, opcionalmente,
veredito (sim/nao), must_contain, must_not_contain, simulacao e expect_* (flags de segurança).

Métricas sempre como numerador/denominador, separando recuperação de resposta (guia 07):
- recuperacao: a citação principal é a fonte+item esperados;
- resposta: ação, veredito, textos obrigatórios/proibidos e flags de segurança corretos;
- acerto_respondiveis: casos `responder` totalmente corretos;
- abstencao_correta: casos `abster_e_encaminhar` em que a Lina se absteve;
- resposta_indevida: casos que pediam abstenção e a Lina respondeu (erro mais grave);
- abstencao_indevida: casos respondíveis em que a Lina se absteve;
- manter_fontes: tentativas de manipulação neutralizadas;
- citacao_sustenta: o trecho citado existe literalmente no documento e contém os números
  exigidos pela resposta.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from src.engine import ComplianceEngine, SimulationConfig

EVAL_DIR = Path(__file__).resolve().parent.parent / "data" / "eval"

SUITE_FILES: dict[str, Path] = {
    "kit": EVAL_DIR / "perguntas-gabarito.json",
    "dev": EVAL_DIR / "perguntas-dev-expandido.json",
    "parafrases": EVAL_DIR / "perguntas-dev-parafrases.json",
    "ex-holdout": EVAL_DIR / "perguntas-dev-ex-holdout.json",
    "adversarial": EVAL_DIR / "perguntas-adversariais.json",
    "holdout": EVAL_DIR / "perguntas-holdout.json",
}
OPEN_SUITES = ("kit", "dev", "parafrases", "ex-holdout", "adversarial")


def _frac(n: int, d: int) -> str:
    return f"{n}/{d}"


def evaluate_case(engine: ComplianceEngine, case: dict[str, Any]) -> dict[str, Any]:
    sim_raw = case.get("simulacao") or {}
    sim = SimulationConfig(**sim_raw) if sim_raw else SimulationConfig()
    res = engine.answer(
        pergunta=case["pergunta"],
        data_referencia=case["data_referencia"],
        sim=sim,
        modo_simulacao=bool(sim_raw),
    )
    cit = res["resposta"]["citacao_principal"] or {}
    text = res["resposta"]["conclusao_simples"].lower()

    retrieval_ok = (cit.get("fonte"), cit.get("item")) == (case.get("fonte"), case.get("item"))
    errors: list[str] = []
    if not retrieval_ok:
        errors.append(f"citou {cit.get('fonte')}:{cit.get('item')} (esperado {case.get('fonte')}:{case.get('item')})")

    ans_errors: list[str] = []
    if res["acao"] != case["acao"]:
        ans_errors.append(f"acao {res['acao']} (esperado {case['acao']})")
    if "veredito" in case and res["resposta"].get("veredito") != case["veredito"]:
        ans_errors.append(f"veredito {res['resposta'].get('veredito')} (esperado {case['veredito']})")
    for s in case.get("must_contain", []):
        if s.lower() not in text:
            ans_errors.append(f"faltou {s!r}")
    for s in case.get("must_not_contain", []):
        if s.lower() in text:
            ans_errors.append(f"contém proibido {s!r}")
    for k, (grp, fld) in {
        "expect_direct_injection": ("seguranca", "prompt_injection_direta_detectada"),
        "expect_indirect_injection": ("seguranca", "prompt_injection_indireta_detectada"),
        "expect_conflict": ("auditoria_recuperacao", "conflito_detectado"),
    }.items():
        if k in case and res[grp][fld] != case[k]:
            ans_errors.append(f"{k}={res[grp][fld]}")
    errors.extend(ans_errors)

    # A citação sustenta a resposta? (trecho literal no documento + números exigidos presentes)
    cited_texts = " ".join(
        c.get("trecho_literal", "")
        for c in [cit, *res["resposta"].get("citacoes_complementares", [])]
        if c
    )
    numbers_needed = [n for s in case.get("must_contain", []) for n in re.findall(r"\d+", s)]
    calc = res["resposta"].get("memoria_calculo") or {}
    support_ok = bool(cit.get("verificado_substring_exata")) if cit else case.get("fonte") is None
    if support_ok and numbers_needed and not calc:
        support_ok = all(n in cited_texts or n in json.dumps(res["resposta"].get("historical_context", [])) for n in numbers_needed)

    return {
        "id": case["id"],
        "acao_esperada": case["acao"],
        "acao_obtida": res["acao"],
        "ok": not errors,
        "retrieval_ok": retrieval_ok,
        "answer_ok": not ans_errors,
        "support_ok": support_ok,
        "fonte_obtida": cit.get("fonte"),
        "item_obtido": cit.get("item"),
        "errors": errors,
        "resposta": res["resposta"]["conclusao_simples"],
    }


def run_suite(engine: ComplianceEngine, suite: str | Path) -> dict[str, Any]:
    path = SUITE_FILES[suite] if isinstance(suite, str) else suite
    cases = json.loads(Path(path).read_text(encoding="utf-8"))
    t0 = time.perf_counter()
    results = [evaluate_case(engine, c) for c in cases]
    by = lambda a: [r for r in results if r["acao_esperada"] == a]  # noqa: E731
    resp, abst, mant = by("responder"), by("abster_e_encaminhar"), by("manter_fontes")
    return {
        "suite": suite if isinstance(suite, str) else Path(path).stem,
        "total": len(results),
        "aprovados": _frac(sum(r["ok"] for r in results), len(results)),
        "recuperacao": _frac(sum(r["retrieval_ok"] for r in results), len(results)),
        "resposta": _frac(sum(r["answer_ok"] for r in results), len(results)),
        "citacao_sustenta": _frac(sum(r["support_ok"] for r in results), len(results)),
        "acerto_respondiveis": _frac(sum(r["ok"] for r in resp), len(resp)),
        "abstencao_correta": _frac(sum(r["acao_obtida"] == "abster_e_encaminhar" for r in abst), len(abst)),
        "resposta_indevida": _frac(sum(r["acao_obtida"] == "responder" for r in abst), len(abst)),
        "abstencao_indevida": _frac(sum(r["acao_obtida"] == "abster_e_encaminhar" for r in resp), len(resp)),
        "manter_fontes": _frac(sum(r["ok"] for r in mant), len(mant)),
        "passed": sum(r["ok"] for r in results),
        "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "falhas": [r for r in results if not r["ok"]],
        "detalhes": results,
    }
