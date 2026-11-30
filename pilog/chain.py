"""해시 체인 + 서명된 머클 앵커 기반 포렌식 로거와 검증기 (논문 5.3절).

저장 구조
  log.jsonl     : 추기 전용. 한 줄 = {seq, prev, hash, record}
  anchors.jsonl : 외부 앵커 저장소를 모사. 운영에서는 RFC 3161 TSA나
                  다른 관리 주체의 WORM 저장소로 보낸다. 실험에서는
                  "공격자가 서비스 서버를 장악해도 여기는 못 바꾼다"고 가정.

h_i = SHA256(h_{i-1} || canon(record_i)),  h_0 = SHA256("genesis")
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

from .canon import GENESIS, canon, sha256_hex
from .merkle import merkle_root


def chain_hash(prev: str, record: Dict[str, Any]) -> str:
    return sha256_hex(bytes.fromhex(prev) + canon(record))


class ForensicLogger:
    def __init__(
        self,
        log_path: str,
        anchor_path: str,
        key: Optional[Ed25519PrivateKey] = None,
        anchor_every_n: Optional[int] = 1000,
        anchor_every_s: Optional[float] = 60.0,
        clock: Callable[[], float] = time.time,
        fsync: bool = False,
    ):
        self.log_path = log_path
        self.anchor_path = anchor_path
        self.key = key or Ed25519PrivateKey.generate()
        self.key_id = sha256_hex(self.public_key_bytes())[:16]
        self.anchor_every_n = anchor_every_n
        self.anchor_every_s = anchor_every_s
        self.clock = clock
        self.fsync = fsync
        self.seq = 0
        self.prev = GENESIS
        self._pending: List[str] = []
        self._seg_start = 0
        self._last_anchor_t = clock()
        self._fh = open(log_path, "a", encoding="utf-8")
        self._lock = threading.Lock()   # 병렬 실행 시 체인 순서 보장

    # -- 키 --------------------------------------------------------------
    def public_key_bytes(self) -> bytes:
        return self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    # -- 기록 ------------------------------------------------------------
    def append(self, record: Dict[str, Any]) -> str:
        with self._lock:
            return self._append(record)

    def _append(self, record: Dict[str, Any]) -> str:
        h = chain_hash(self.prev, record)
        line = {"seq": self.seq, "prev": self.prev, "hash": h, "record": record}
        self._fh.write(json.dumps(line, ensure_ascii=False) + "\n")
        self._fh.flush()
        if self.fsync:
            os.fsync(self._fh.fileno())
        self.prev = h
        self.seq += 1
        self._pending.append(h)
        self._maybe_anchor()
        return h

    def _maybe_anchor(self):
        due_n = self.anchor_every_n and len(self._pending) >= self.anchor_every_n
        due_t = (
            self.anchor_every_s is not None
            and self.clock() - self._last_anchor_t >= self.anchor_every_s
        )
        if self._pending and (due_n or due_t):
            self.anchor()

    def anchor(self) -> Optional[Dict[str, Any]]:
        if not self._pending:
            return None
        body = {
            "seq_start": self._seg_start,
            "seq_end": self.seq - 1,
            "last_hash": self.prev,
            "merkle_root": merkle_root(self._pending),
            "anchored_at": self.clock(),
            "key_id": self.key_id,
        }
        sig = self.key.sign(canon(body))
        anchor = dict(body, sig=base64.b64encode(sig).decode())
        with open(self.anchor_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(anchor) + "\n")
        self._pending = []
        self._seg_start = self.seq
        self._last_anchor_t = self.clock()
        return anchor

    def close(self, final_anchor: bool = True):
        with self._lock:
            if final_anchor:
                self.anchor()
            self._fh.close()


# ---------------------------------------------------------------------------
@dataclass
class VerifyReport:
    ok: bool
    n_lines: int
    chain_errors: List[Dict[str, Any]] = field(default_factory=list)
    anchor_errors: List[Dict[str, Any]] = field(default_factory=list)
    unanchored_tail: int = 0  # 마지막 앵커 이후 레코드 수 = 탐지 공백

    @property
    def tamper_detected(self) -> bool:
        return not self.ok


def _read_jsonl(path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for i, ln in enumerate(f):
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                out.append({"_corrupt_line": i})
    return out


def verify(log_path: str, anchor_path: str, public_key: bytes,
           use_anchors: bool = True) -> VerifyReport:
    lines = _read_jsonl(log_path)
    rep = VerifyReport(ok=True, n_lines=len(lines))
    prev = GENESIS
    hashes: List[str] = []
    for i, ln in enumerate(lines):
        if "_corrupt_line" in ln:
            rep.chain_errors.append({"line": i, "type": "corrupt"})
            hashes.append("")
            continue
        if ln.get("seq") != i:
            rep.chain_errors.append({"line": i, "type": "seq_gap",
                                     "found": ln.get("seq")})
        if ln.get("prev") != prev:
            rep.chain_errors.append({"line": i, "type": "prev_mismatch"})
        recomputed = chain_hash(ln.get("prev", ""), ln.get("record"))
        if recomputed != ln.get("hash"):
            rep.chain_errors.append({"line": i, "type": "hash_mismatch"})
        prev = ln.get("hash", "")
        hashes.append(ln.get("hash", ""))

    last_anchored = -1
    if use_anchors:
        pk = Ed25519PublicKey.from_public_bytes(public_key)
        for a in _read_jsonl(anchor_path):
            body = {k: v for k, v in a.items() if k != "sig"}
            try:
                pk.verify(base64.b64decode(a["sig"]), canon(body))
            except Exception:
                rep.anchor_errors.append({"anchor": body.get("seq_start"),
                                          "type": "bad_signature"})
                continue
            s, e = a["seq_start"], a["seq_end"]
            if e >= len(hashes):
                rep.anchor_errors.append({"anchor": s, "type": "records_missing"})
                continue
            if merkle_root(hashes[s:e + 1]) != a["merkle_root"] or \
                    hashes[e] != a["last_hash"]:
                rep.anchor_errors.append({"anchor": s, "type": "root_mismatch"})
            last_anchored = max(last_anchored, e)
    rep.unanchored_tail = len(lines) - 1 - last_anchored
    rep.ok = not rep.chain_errors and not rep.anchor_errors
    return rep
