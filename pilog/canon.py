"""정규화 JSON과 해시 함수 (논문 5.3절 canon()).

같은 내용이면 키 순서·공백과 무관하게 항상 같은 바이트열이 나와야
해시 체인 검증이 재현된다.
"""
import hashlib
import json
from typing import Any


def canon(obj: Any) -> bytes:
    """키 정렬, 공백 제거, UTF-8 원문 유지(ensure_ascii=False)."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


GENESIS = sha256_hex(b"genesis")
