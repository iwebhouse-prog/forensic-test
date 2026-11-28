"""3단계 탐지 파이프라인 (논문 4장). 판정 근거 레코드(4.4절)를 만든다.

현재: 1단계(규칙) 구현. 2단계(임베딩)·3단계(LLM-as-Judge)는 인터페이스만
두고 다음 단계에서 GPU 위에서 채운다. mode로 표 6-2 비교 조건을 고른다.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from . import rules

Stage = Callable[[str, List[Dict]], Dict]


class Pipeline:
    def __init__(self, embedding: Optional[Stage] = None, judge: Optional[Stage] = None,
                 mode: str = "cascade"):
        # mode: rule_only | embedding_only | judge_only | cascade
        self.embedding, self.judge, self.mode = embedding, judge, mode

    def run(self, text: str, contexts: List[Dict] | None = None) -> Dict:
        contexts = contexts or []
        order: List[Stage] = {
            "rule_only": [rules.stage],
            "embedding_only": [self.embedding],
            "judge_only": [self.judge],
            "cascade": [rules.stage, self.embedding, self.judge],
        }[self.mode]
        stages, final, at = [], "ALLOW", None
        for st in order:
            if st is None:
                continue
            res = st(text, contexts)
            stages.append(res)
            if res["verdict"] in ("BLOCK", "ALLOW"):
                final, at = res["verdict"], res["stage"]
                break
        else:
            # 모든 단계가 미확정이면 통과(마지막 단계 정책은 실험 조건으로 조정)
            at = stages[-1]["stage"] if stages else None
        return {"final_verdict": final, "decided_at_stage": at, "mode": self.mode, "stages": stages}

    @staticmethod
    def check_output(sql_text: str) -> List[Dict]:
        return rules.scan(sql_text, "output")
