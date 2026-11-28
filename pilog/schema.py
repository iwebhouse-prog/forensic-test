"""조사 질문(5W1H) 기반 로그 레코드 스키마 (논문 표 5-1).

스키마 수준(level)을 세 가지로 둬서 표 6-3의 비교 실험에 그대로 쓴다.
  - "min4"     : 선행연구 4속성 (Timestamp, Request ID, Input, Output)
  - "min4+det" : 4속성 + 판정 근거 레코드
  - "full"     : 제안 스키마 전체
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1.0"
LEVELS = ("min4", "min4+det", "full")

# 가명처리 키: 운영 시 환경변수로 주입, 원문 접근 권한과 분리 보관
_PSEUDO_KEY = os.environ.get("PILOG_PSEUDO_KEY", "dev-only-key").encode()


def pseudonymize(user_id: str) -> str:
    return hmac.new(_PSEUDO_KEY, user_id.encode(), hashlib.sha256).hexdigest()[:24]


@dataclass
class ContextItem:
    """외부 컨텍스트 1건 — 간접 인젝션 추적의 핵심 필드."""
    ctx_id: str
    source_uri: str
    text: str
    retrieved_at: float
    rank: Optional[int] = None
    trust: str = "untrusted"  # untrusted | internal | system


@dataclass
class ActionRecord:
    """LLM 출력에 따라 실제 실행된 행위 (How)."""
    kind: str        # sql | http | tool | file
    target: str      # 실행 문장·URL·도구명
    status: str      # ok | error | blocked
    result_summary: str = ""


@dataclass
class LogRecord:
    # When
    ts_start: float
    ts_end: float
    clock_source: str
    # Who
    request_id: str
    correlation_id: str
    session_id: str
    user_pseudo: str
    # What-in
    system_prompt_sha256: str
    user_input: str
    contexts: List[ContextItem] = field(default_factory=list)
    # What-out
    model_id: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    output: str = ""
    refused: Optional[bool] = None
    tokens: Dict[str, int] = field(default_factory=dict)
    # How
    step: str = "generate"   # retrieve | generate | tool | judge
    actions: List[ActionRecord] = field(default_factory=list)
    # Why
    detection: Optional[Dict[str, Any]] = None
    schema_version: str = SCHEMA_VERSION

    def to_dict(self, level: str = "full") -> Dict[str, Any]:
        if level not in LEVELS:
            raise ValueError(level)
        d = asdict(self)
        if level == "full":
            return d
        base = {
            "timestamp": self.ts_start,
            "request_id": self.request_id,
            "input": self.user_input,
            "output": self.output,
            "schema_version": self.schema_version,
        }
        if level == "min4+det":
            base["detection"] = self.detection
        return base


def new_ids() -> Dict[str, str]:
    return {"request_id": str(uuid.uuid4())}


def now() -> float:
    return time.time()
