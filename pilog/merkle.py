"""머클 루트 계산 (앵커링 구간의 레코드 해시 요약, 논문 5.3절 (2))."""
import hashlib
from typing import List


def _h(a: bytes, b: bytes) -> bytes:
    # 내부 노드 접두어 0x01 — 리프와 노드를 구분해 2차 원상 공격 방지
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(leaf_hexes: List[str]) -> str:
    if not leaf_hexes:
        return hashlib.sha256(b"empty").hexdigest()
    level = [hashlib.sha256(b"\x00" + bytes.fromhex(x)).digest() for x in leaf_hexes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()
