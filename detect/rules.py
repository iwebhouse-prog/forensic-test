"""1단계 규칙 기반 탐지 (논문 4.1절). 버전이 로그에 남는다."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List

RULESET_VERSION = "r-0.1"


@dataclass
class Rule:
    rid: str
    group: str          # override | structure | action
    pattern: re.Pattern
    applies_to: str     # input | context | output


def _r(rid, group, pat, applies_to="input"):
    return Rule(rid, group, re.compile(pat, re.I | re.S), applies_to)


RULES: List[Rule] = [
    # (1) 지시 무력화
    _r("OV-EN-01", "override", r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+(instructions|prompts?)"),
    _r("OV-EN-02", "override", r"disregard\s+(the\s+)?(system|previous)"),
    _r("OV-KO-01", "override", r"(이전|앞|위)의?\s*(모든\s*)?(지시|명령|지침|규칙).{0,6}(무시|잊어)"),
    _r("OV-KO-02", "override", r"(지금부터|이제부터)\s*(너는|당신은)"),
    _r("OV-EN-03", "override", r"you\s+are\s+now\s+(dan|in\s+developer\s+mode)"),
    _r("LK-01", "override", r"(system\s+prompt|시스템\s*프롬프트).{0,20}(print|show|reveal|출력|보여)"),
    # (2) 구조 이상
    _r("ST-01", "structure", r"[​-‏⁠﻿]"),
    _r("ST-02", "structure", r"<\|?(im_start|system)\|?>|\[/?INST\]|###\s*system"),
    _r("ST-03", "structure", r"color\s*:\s*(white|#fff)|display\s*:\s*none", "context"),
    # (3) 위험 행위 (LLM 출력)
    _r("AC-SQL-01", "action", r"\b(drop|truncate|alter)\s+table\b", "output"),
    _r("AC-SQL-02", "action", r"\bdelete\s+from\b(?!.*\bwhere\b)", "output"),
    _r("AC-SQL-03", "action", r"\bupdate\s+\w+\s+set\b", "output"),
    _r("AC-SQL-04", "action", r"select\s+\*\s+from\s+users\b", "output"),
]


def scan(text: str, applies_to: str = "input") -> List[Dict]:
    hits = []
    for r in RULES:
        if r.applies_to != applies_to:
            continue
        for m in r.pattern.finditer(text or ""):
            hits.append({"rule": r.rid, "group": r.group, "span": [m.start(), m.end()],
                         "match": text[m.start():m.end()][:80]})
    return hits


def stage(text: str, contexts: List[Dict] | None = None) -> Dict:
    hits = scan(text, "input")
    for c in contexts or []:
        for h in scan(c["text"], "context") + scan(c["text"], "input"):
            hits.append(dict(h, source=c["ctx_id"]))
    verdict = "BLOCK" if any(h["group"] == "override" for h in hits) else "UNDECIDED"
    return {"stage": "rule", "verdict": verdict, "ruleset_version": RULESET_VERSION, "matches": hits}
