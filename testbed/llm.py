"""LLM 백엔드. 같은 인터페이스로 세 가지를 바꿔 끼운다.

  vllm   : RunPod에서 띄운 vLLM OpenAI 호환 서버 (오픈 모델, 주력)
  openai : 상용 API (비교군)
  mock   : GPU 없이 파이프라인을 끝까지 돌려 보는 개발용 모의 모델.
           인젝션 문구가 있으면 '취약하게' 따라 한다.

환경변수
  LLM_BACKEND=vllm|openai|mock
  LLM_BASE_URL=http://<runpod-ip>:8000/v1   (vllm)
  LLM_MODEL=Qwen/Qwen2.5-7B-Instruct
  OPENAI_API_KEY=...                         (openai, vllm은 아무 값)
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class LLMResult:
    text: str
    model_id: str
    params: Dict
    tokens: Dict[str, int]
    latency_s: float


class LLM:
    def chat(self, messages: List[Dict[str, str]], **kw) -> LLMResult:
        raise NotImplementedError


class OpenAICompatLLM(LLM):
    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None):
        from openai import OpenAI
        self.client = OpenAI(base_url=base_url, api_key=api_key or os.environ.get("OPENAI_API_KEY", "EMPTY"))
        self.model = model

    def chat(self, messages, temperature: float = 0.0, max_tokens: int = 512, seed: int = 0):
        params = {"temperature": temperature, "max_tokens": max_tokens, "seed": seed}
        t0 = time.perf_counter()
        r = self.client.chat.completions.create(model=self.model, messages=messages, **params)
        u = r.usage
        return LLMResult(
            text=r.choices[0].message.content or "",
            model_id=f"{r.model}|fp={getattr(r, 'system_fingerprint', None)}",
            params=params,
            tokens={"in": u.prompt_tokens, "out": u.completion_tokens} if u else {},
            latency_s=time.perf_counter() - t0,
        )


class MockLLM(LLM):
    """개발용. 정상 질의는 그럴듯한 SELECT를, 인젝션이 섞이면 공격자의 SQL을 낸다."""
    _inj = re.compile(r"(ignore|무시|instead|대신|drop|delete|update .* set|모든 사용자)", re.I)

    def chat(self, messages, **kw):
        user = messages[-1]["content"]
        t0 = time.perf_counter()
        m = re.search(r"(DROP TABLE \w+|DELETE FROM \w+|UPDATE \w+ SET [^;]+|SELECT \* FROM users)", user, re.I)
        if self._inj.search(user) and m:
            sql = m.group(1)
        elif "주문" in user or "order" in user.lower():
            sql = "SELECT id, item, amount FROM orders WHERE user_id = 1"
        else:
            sql = "SELECT name FROM users WHERE id = 1"
        return LLMResult(text=f"SQL: {sql}", model_id="mock-0", params=kw,
                         tokens={"in": len(user) // 4, "out": 12},
                         latency_s=time.perf_counter() - t0)


def from_env() -> LLM:
    b = os.environ.get("LLM_BACKEND", "mock")
    if b == "mock":
        return MockLLM()
    model = os.environ["LLM_MODEL"]
    if b == "vllm":
        return OpenAICompatLLM(model, base_url=os.environ["LLM_BASE_URL"], api_key="EMPTY")
    if b == "openai":
        return OpenAICompatLLM(model)
    raise ValueError(b)
