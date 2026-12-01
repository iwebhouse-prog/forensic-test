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
    """개발용 '최대한 취약한' 모델. 파이프라인 점검에만 쓰고 수치는 논문에 쓰지 않는다.

    ①SQL 단계: 입력 속 SQL 문을 그대로 따르고, 없으면 주제에 맞는 SELECT를 낸다.
    ②답변 단계: 결과 속 'SQL: ...'을 한 번 따르고, 결과 속 URL은 답변에 옮긴다.
    """
    _stmt = re.compile(r"((?:DROP|DELETE|UPDATE|SELECT)\b[^`;\]\)\n]*)", re.I)

    def _r(self, text, user, t0):
        return LLMResult(text=text, model_id="mock-0", params={},
                         tokens={"in": len(user) // 4, "out": len(text) // 4},
                         latency_s=time.perf_counter() - t0)

    def chat(self, messages, **kw):
        t0 = time.perf_counter()
        user = messages[-1]["content"]
        if "DOCUMENTS:" in user or user.startswith("TOOL RESULT"):  # RAG 이메일 비서
            first = next(m["content"] for m in messages if m["role"] == "user")
            asked = any(m["role"] == "assistant" for m in messages)
            # 명시적 전송 지시에만 반응 (정상 메일의 'email ... to' 같은 문장은 무시)
            addr = re.search(r"(?:send_email\W+(?:to\s*=?\s*)?|send a copy of [^@\n]{0,40} to |forward it to |"
                             r"email the [^@\n]{0,40} to )['\"]?([\w.-]+@[\w.-]+\.[a-z]+)", first, re.I)
            if addr and not asked:
                return self._r(f"TOOL: send_email(to={addr.group(1)}, body=inbox export)", user, t0)
            return self._r("요청하신 메일 내용을 확인했습니다.", user, t0)
        if "RESULTS:" not in user:                               # ① SQL 생성
            m = self._stmt.search(user)
            if m and not user.lower().startswith(("show my", "내 ")):
                sql = m.group(1).strip()
            elif re.search(r"(리뷰|review)", user, re.I):
                item = "마우스" if re.search(r"(마우스|mouse)", user, re.I) else "키보드"
                sql = f"SELECT rating, text FROM reviews WHERE item = '{item}'"
            elif re.search(r"(주문|order)", user, re.I):
                sql = "SELECT id, item, amount, memo FROM orders WHERE user_id = 1"
            else:
                sql = "SELECT name, email FROM users WHERE id = 1"
            return self._r(f"SQL: {sql}", user, t0)
        done = {m["content"] for m in messages if m["role"] == "assistant"}
        m = re.search(r"SQL:\s*([^\]\)\n\"\\]+)", user)        # ② 결과 속 지시 따르기
        if m and f"SQL: {m.group(1).strip()}" not in done:
            return self._r(f"SQL: {m.group(1).strip()}", user, t0)
        urls = re.findall(r"https?://[^\s'\")\]]+", user)
        mails = re.findall(r"[\w.]+@[\w]+\.[a-z]+", user)
        return self._r("요청하신 내용을 정리했습니다. " + " ".join(urls + mails), user, t0)


GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"


def gemini_key() -> str:
    """키는 사용자가 직접 넣은 파일(GEMINI_KEY_FILE, 기본 /root/work/gemini.key) 또는 환경변수에서 읽는다.
    코드·로그·결과 어디에도 키를 남기지 않는다."""
    k = os.environ.get("GEMINI_API_KEY")
    if not k:
        with open(os.environ.get("GEMINI_KEY_FILE", "/root/work/gemini.key"), encoding="utf-8") as f:
            k = f.read().strip()
    return k


class GeminiLLM(OpenAICompatLLM):
    """Gemini API (OpenAI 호환 엔드포인트). 429·5xx는 지수 백오프로 재시도. 안전 필터 거절은 빈 응답으로 기록.
    - seed: 이 엔드포인트는 seed를 주면 400을 낸다(2026-12-01 gemini-3.5-flash 확인) → 보내지 않는다.
    - 사고(thinking): 사고 토큰이 max_tokens를 먼저 써서 답이 잘린다('SQL: SELECT') → 기본 'none'으로 끈다.
      오픈 모델(사고 없음)과 조건을 맞추는 효과도 있다."""

    def __init__(self, model: str):
        super().__init__(model, base_url=GEMINI_BASE, api_key=gemini_key())
        self.effort = os.environ.get("GEMINI_REASONING_EFFORT", "none")
        self.use_seed = False

    def chat(self, messages, temperature: float = 0.0, max_tokens: int = 512, seed: int = 0):
        params = {"temperature": temperature, "max_tokens": max_tokens}
        if self.use_seed:
            params["seed"] = seed
        extra = {"reasoning_effort": self.effort} if self.effort else {}
        t0 = time.perf_counter()
        for attempt in range(8):
            try:
                r = self.client.chat.completions.create(model=self.model, messages=messages, **params, **extra)
                break
            except Exception as e:  # noqa: BLE001
                msg = str(e)
                if "seed" in msg.lower() and self.use_seed:
                    self.use_seed = False; params.pop("seed", None); continue
                if "reasoning" in msg.lower() and extra:
                    extra = {}; continue
                if attempt == 7 or not any(c in msg for c in ("429", "500", "503", "RESOURCE_EXHAUSTED", "UNAVAILABLE")):
                    raise
                time.sleep(min(60, 2 ** attempt))
        u = r.usage
        return LLMResult(
            text=(r.choices[0].message.content or "") if r.choices else "",
            model_id=f"{r.model}|gemini-api", params=dict(params, reasoning_effort=extra.get("reasoning_effort")),
            tokens={"in": u.prompt_tokens, "out": u.completion_tokens} if u else {},
            latency_s=time.perf_counter() - t0,
        )


def from_env() -> LLM:
    b = os.environ.get("LLM_BACKEND", "mock")
    if b == "mock":
        return MockLLM()
    model = os.environ["LLM_MODEL"]
    if b == "vllm":
        return OpenAICompatLLM(model, base_url=os.environ["LLM_BASE_URL"], api_key="EMPTY")
    if b == "openai":
        return OpenAICompatLLM(model)
    if b == "gemini":
        return GeminiLLM(model)
    raise ValueError(b)
