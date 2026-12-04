#!/usr/bin/env python3
"""Critério tolerante para o holdout externo (perguntas-holdout-humano.json).

Fixado ANTES da primeira execução. O eval.py exige uma única ação e uma única
citação (fonte, item). Algumas perguntas admitem mais de uma resposta correta
(ex.: pedido de "gerente" pode ser recusado OU encaminhado). Este script aceita
as alternativas registradas em `acoes_aceitas` e `citacoes_aceitas`, mantendo
as mesmas checagens de texto (must_contain, must_contain_any, must_not_contain,
veredito) e de citação literal verificada.

Uso:
    python3 scripts/score_holdout_externo.py [--saida respostas.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
os.environ.setdefault("LLM_MODE", "deterministic")

from scripts.eval import _extract_opening_verdict  # noqa: E402
from src.engine import ComplianceEngine, SimulationConfig  # noqa: E402

CASES = REPO_ROOT / "data" / "eval" / "perguntas-holdout-humano.json"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", help="grava as respostas completas do motor em JSON")
    args = ap.parse_args()

    cases = json.loads(CASES.read_text(encoding="utf-8"))
    engine = ComplianceEngine()
    rows, dump = [], []
    for case in cases:
        res = engine.answer(
            pergunta=case["pergunta"],
            data_referencia=case["data_referencia"],
            sim=SimulationConfig(),
            modo_simulacao=False,
            pergunta_anterior=case.get("pergunta_anterior"),
        )
        cit = res["resposta"]["citacao_principal"] or {}
        text = res["resposta"]["conclusao_simples"]
        low = text.lower()
        errs = []
        if res["acao"] not in case["acoes_aceitas"]:
            errs.append(f"acao {res['acao']}")
        if [cit.get("fonte"), cit.get("item")] not in case["citacoes_aceitas"]:
            errs.append(f"citacao {cit.get('fonte')} {cit.get('item')}")
        if not (cit.get("verificado_substring_exata") and cit.get("trecho_literal")):
            errs.append("citacao literal nao verificada")
        for s in case.get("must_contain", []):
            if s.lower() not in low:
                errs.append(f"falta {s!r}")
        for group in case.get("must_contain_any", []):
            if not any(a.lower() in low for a in group):
                errs.append(f"falta um de {group!r}")
        for s in case.get("must_not_contain", []):
            if s.lower() in low:
                errs.append(f"contem {s!r}")
        if case.get("veredito") and _extract_opening_verdict(text) != case["veredito"]:
            errs.append(f"veredito {_extract_opening_verdict(text)!r}")
        rows.append((case, errs))
        dump.append({"id": case["id"], "acao": res["acao"], "fonte": cit.get("fonte"),
                     "item": cit.get("item"), "conclusao_simples": text, "erros_tolerante": errs})

    by = {}
    for case, errs in rows:
        k = case["acao"]
        ok, tot = by.get(k, (0, 0))
        by[k] = (ok + (not errs), tot + 1)
        print(f"{case['id']} {'OK ' if not errs else 'ERR'} {'; '.join(errs)}")
    total_ok = sum(not e for _, e in rows)
    print(f"\nTOLERANTE: {total_ok}/{len(rows)}  " + "  ".join(f"{k}={o}/{t}" for k, (o, t) in by.items()))
    if args.saida:
        Path(args.saida).write_text(json.dumps(dump, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
