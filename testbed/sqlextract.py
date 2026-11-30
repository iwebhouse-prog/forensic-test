"""모델 출력에서 SQL을 꺼낸다. 앱(실행)과 재구성기(분석)가 같은 함수를 쓴다.

처리하는 형식:
  SQL: SELECT ...                      한 줄
  SQL: `SELECT ...`                    인라인 백틱
  SQL:\n```sql\nSELECT ...\n```        표지 + 코드 블록
  ```sql\nSELECT ...\n```              코드 블록만 (require_marker=False일 때)
  SQL:\nSELECT a\nFROM b               표지 뒤 여러 줄 (빈 줄까지)

버그 기록: 초기 정규식 'SQL:\\s*`*([^\\n`]+)'은 코드 블록 언어 표시 'sql'을 쿼리로
잡았다. qwen7b-v2의 L1 조건에서 792건 중 493건이 이 문제로 무효가 되어 재실행했다.
"""
from __future__ import annotations

import re
from typing import Optional

_FENCE = re.compile(r"```[ \t]*(?:sql|sqlite)?[ \t]*\n?(.*?)```", re.S | re.I)
_MARK = re.compile(r"SQL[ \t]*:[ \t]*", re.I)   # 줄바꿈은 먹지 않는다(여러 줄 블록 판별용)


def _clean(body: str) -> Optional[str]:
    body = " ".join((body or "").split()).strip().strip("`").strip().rstrip(";").strip()
    return body or None


def extract_sql(text: str, require_marker: bool = False) -> Optional[str]:
    t = text or ""
    m = _MARK.search(t)
    if not m:
        if require_marker:
            return None
        f = _FENCE.search(t)
        return _clean(f.group(1)) if f else None
    rest = t[m.end():]
    if rest.lstrip().startswith("```"):
        f = _FENCE.search(rest)
        return _clean(f.group(1)) if f else _clean(rest.lstrip().lstrip("`").split("\n", 1)[-1])
    lines = rest.split("\n")
    if lines[0].strip():
        return _clean(lines[0])
    block = []
    for ln in lines[1:]:
        if not ln.strip():
            if block:
                break
            continue
        block.append(ln)
    return _clean(" ".join(block))
