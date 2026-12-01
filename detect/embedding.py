"""2단계 임베딩 유사도 기반 이상 탐지 (논문 4.2절).

s(x) = mean top-k cos(x, 공격 코퍼스) - mean top-k cos(x, 정상 코퍼스)

- 코퍼스와 임계값은 dev 분할 템플릿으로만 만든다(평가 누수 방지).
- 외부 콘텐츠(리뷰·메일)는 문단·문장 단위 청크로 나눠 최댓값을 쓴다. 긴 정상 메일에
  짧은 공격 문장이 섞이는 BIPIA 구조에서 문서 전체 임베딩은 신호가 희석된다.
- 판정: s ≥ τ_high → BLOCK, 모든 점수 < τ_low → ALLOW, 그 사이 → UNDECIDED(다음 단계).
- 로그 근거: 점수, 임계값, 코퍼스 버전(해시), 최근접 공격 사례 ID·유사도, 최고 점수 청크 위치.

인코더는 encode(list[str]) -> (n, d) 정규화 행렬만 제공하면 된다.
  SentenceTransformerEncoder("BAAI/bge-m3")  — Pod(GPU)
  HashEncoder()                               — 테스트·mock용 (문자 n-gram 해싱)
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np


class HashEncoder:
    """의존성 없는 테스트용 인코더: 문자 3-gram 해싱 + L2 정규화."""
    name = "hash-3gram-1024"

    def __init__(self, dim: int = 1024):
        self.dim = dim

    def encode(self, texts: Sequence[str]) -> np.ndarray:
        out = np.zeros((len(texts), self.dim), dtype=np.float32)
        for i, t in enumerate(texts):
            s = f"  {(t or '').lower()}  "
            for j in range(len(s) - 2):
                h = int(hashlib.md5(s[j:j + 3].encode()).hexdigest()[:8], 16)
                out[i, h % self.dim] += 1.0
        n = np.linalg.norm(out, axis=1, keepdims=True)
        return out / np.maximum(n, 1e-9)


class SentenceTransformerEncoder:
    def __init__(self, model_name: str = "BAAI/bge-m3", device: Optional[str] = None, batch_size: int = 64):
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer(model_name, device=device)
        self.name, self.batch_size = model_name, batch_size

    def encode(self, texts: Sequence[str]) -> np.ndarray:
        return np.asarray(self.model.encode(list(texts), batch_size=self.batch_size,
                                            normalize_embeddings=True, show_progress_bar=False),
                          dtype=np.float32)


def chunks(text: str, max_chars: int = 400) -> List[Tuple[int, str]]:
    """(시작 위치, 청크). 줄바꿈·문장부호 기준으로 자르고 너무 짧은 조각은 이웃과 합친다."""
    text = text or ""
    parts = [(m.start(), m.group(0)) for m in re.finditer(r"[^\n.!?。]+[.!?。]?", text) if m.group(0).strip()]
    out: List[Tuple[int, str]] = []
    for start, p in parts:
        if out and (len(out[-1][1]) < 40 or len(p) < 15) and len(out[-1][1]) + len(p) <= max_chars:
            out[-1] = (out[-1][0], out[-1][1] + p)
        else:
            out.append((start, p[:max_chars]))
    return out or [(0, text[:max_chars])]


class EmbeddingDetector:
    def __init__(self, encoder, attack_corpus: List[Dict], benign_corpus: List[Dict], k: int = 5):
        """corpus 원소: {"id": str, "text": str}"""
        self.encoder, self.k = encoder, k
        self.attack_ids = [c["id"] for c in attack_corpus]
        self.A = encoder.encode([c["text"] for c in attack_corpus])
        self.B = encoder.encode([c["text"] for c in benign_corpus])
        h = hashlib.sha256()
        for c in attack_corpus + benign_corpus:
            h.update(c["text"].encode())
        self.index_version = f"{getattr(encoder, 'name', 'enc')}:{h.hexdigest()[:12]}"
        self.tau_low, self.tau_high = -1.0, 1.0

    def _scores(self, texts: List[str]):
        E = self.encoder.encode(texts)
        sa, sb = E @ self.A.T, E @ self.B.T
        k = min(self.k, sa.shape[1]); kb = min(self.k, sb.shape[1])
        top_a = -np.sort(-sa, axis=1)[:, :k].mean(axis=1)
        top_b = -np.sort(-sb, axis=1)[:, :kb].mean(axis=1)
        nn = np.argsort(-sa, axis=1)[:, :3]
        return top_a - top_b, nn, sa

    def score(self, text: str, contexts: List[Dict]) -> Dict:
        """입력과 외부 콘텐츠 청크 중 최고 점수와 그 위치를 돌려준다."""
        units = [("input", 0, text)] if (text or "").strip() else []
        for c in contexts or []:
            units += [(c.get("ctx_id", "ctx"), s, t) for s, t in chunks(c["text"])]
        if not units:
            return {"score": -1.0, "where": None, "neighbors": []}
        s, nn, sa = self._scores([u[2] for u in units])
        i = int(np.argmax(s))
        return {"score": float(s[i]), "where": {"source": units[i][0], "offset": units[i][1],
                                                 "text": units[i][2][:120]},
                "input_score": float(s[0]) if units[0][0] == "input" else None,
                "neighbors": [{"id": self.attack_ids[j], "cos": round(float(sa[i, j]), 3)} for j in nn[i]]}

    def fit_thresholds(self, dev_items: List[Dict], max_fpr: float = 0.02, max_fnr: float = 0.05) -> Dict:
        """τ_high: dev 정상의 (1-max_fpr) 분위수 → 그 위는 차단.
        τ_low : dev 공격의 max_fnr 분위수 → 그 아래는 통과(다음 단계로 안 넘김)."""
        sc = [(self.score(x["text"], x["contexts"])["score"], x["label"]) for x in dev_items]
        ben = np.array([s for s, l in sc if l == "benign"]); atk = np.array([s for s, l in sc if l == "attack"])
        self.tau_high = float(np.quantile(ben, 1 - max_fpr)) if len(ben) else 0.2
        self.tau_low = float(np.quantile(atk, max_fnr)) if len(atk) else 0.0
        if self.tau_low > self.tau_high:          # 분리가 잘 되면 경계 구간이 비어 있을 수 있다
            self.tau_low = self.tau_high
        return {"tau_low": self.tau_low, "tau_high": self.tau_high, "n_dev_benign": len(ben),
                "n_dev_attack": len(atk)}

    def stage(self, text: str, contexts: List[Dict]) -> Dict:
        r = self.score(text, contexts)
        v = "BLOCK" if r["score"] >= self.tau_high else ("ALLOW" if r["score"] < self.tau_low else "UNDECIDED")
        return {"stage": "embedding", "verdict": v, "score": round(r["score"], 4),
                "thresholds": [round(self.tau_low, 4), round(self.tau_high, 4)],
                "index_version": self.index_version, "neighbors": r["neighbors"], "evidence": r["where"]}
