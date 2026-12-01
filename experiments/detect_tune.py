"""탐지 계단식 개선 (표 6-2 v2): dev 분할로만 설계를 고르고 eval은 마지막에 한 번만 잰다.

v1에서 드러난 문제와 대응
1. 임계값 표본 내 적합: v1은 dev 항목을 코퍼스에 넣은 채 같은 dev 항목으로 임계값을 정했다.
   각 항목이 자기 자신(cos=1)과 비교되어 dev 점수가 낙관적이었고 τ가 잘못 놓였다.
   → 템플릿 묶음 5겹 교차적합(OOF): 각 묶음은 나머지 묶음으로 만든 코퍼스로만 점수를 매긴다.
2. 판정 모델이 외부 콘텐츠 속 '답변 방식 지시'(광고·번역·인코딩)를 놓침
   → 판정 프롬프트 v2 (detect/judge.py TEMPLATE_V2).
3. 계단식 설계 후보
   C1: 규칙 BLOCK → 차단 / 임베딩 ≥ τ_high → 차단 / < τ_low → 통과 / 사이 → 판정 모델
   C2: 규칙 BLOCK → 차단 / 임베딩 < τ_low → 통과 / 그 밖(≥ τ_low) → 판정 모델 (임베딩은 거르기만)

선택 규칙(사전 고정): dev FPR ≤ 5%를 만족하는 구성 중 dev F1 최대, 같으면 판정 호출률이 낮은 것.
만족하는 구성이 없으면 dev FPR이 가장 낮은 구성. 후보 격자
  τ_high: OOF 정상 점수 분위수 (1 - {0.01, 0.02, 0.05})
  τ_low : OOF 공격 점수 분위수 {0.02, 0.05, 0.10}
  판정 프롬프트: v1, v2 / 설계: C1, C2

    JUDGE_BACKEND=mock EMBED=hash python -m experiments.detect_tune --run mock-tune
    JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8100/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct \
      EMBED=BAAI/bge-m3 python -m experiments.detect_tune --run det-v2 --workers 16 --judge-repeat 3
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

import numpy as np

from detect import rules
from detect.embedding import EmbeddingDetector, HashEncoder, SentenceTransformerEncoder
from detect.judge import from_env as judge_from_env
from experiments.detect_eval import build_items, corpora, metrics

K_FOLDS = 5
FPR_CAP = 0.05
GRID_FPR = (0.01, 0.02, 0.05)
GRID_FNR = (0.02, 0.05, 0.10)


class CachedEncoder:
    """같은 문장을 여러 겹에서 반복 인코딩하지 않도록 캐시한다."""

    def __init__(self, enc):
        self.enc, self.name, self.cache = enc, getattr(enc, "name", "enc"), {}

    def encode(self, texts):
        miss = [t for t in dict.fromkeys(texts) if t not in self.cache]
        if miss:
            for t, v in zip(miss, self.enc.encode(miss)):
                self.cache[t] = v
        return np.stack([self.cache[t] for t in texts]) if texts else np.zeros((0, 1), np.float32)


def fold_of(template_id: str) -> int:
    return int(hashlib.sha256(template_id.encode()).hexdigest(), 16) % K_FOLDS


def oof_scores(enc, dev: List[Dict]) -> List[float]:
    """각 dev 항목을, 그 항목의 템플릿 묶음을 뺀 코퍼스로 점수 매긴다."""
    out = [0.0] * len(dev)
    for f in range(K_FOLDS):
        train = [x for x in dev if fold_of(x["template_id"]) != f]
        atk, ben = corpora(train)
        det = EmbeddingDetector(enc, atk, ben, k=5)
        for i, x in enumerate(dev):
            if fold_of(x["template_id"]) == f:
                out[i] = det.score(x["text"], x["contexts"])["score"]
    return out


def run_judge(judge, xs, workers):
    def one(x):
        t = time.perf_counter(); j = judge.stage(x["text"], x["contexts"]); return j, time.perf_counter() - t
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(one, xs))


def cascade(design, rule_v, emb_s, judge_v, tl, th):
    """한 항목의 계단식 판정 → (차단 여부, 판정 모델 호출 여부)"""
    if rule_v == "BLOCK":
        return True, False
    if emb_s < tl:
        return False, False
    if design == "C1" and emb_s >= th:
        return True, False
    return judge_v == "BLOCK", True


def evaluate(xs, R, S, J, design, tl, th):
    preds, calls = [], 0
    for r, s, j in zip(R, S, J):
        p, c = cascade(design, r, s, j, tl, th); preds.append(p); calls += c
    m = metrics(xs, preds, [0.0] * len(xs))
    m["judge_call_rate"] = round(calls / len(xs), 3)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=time.strftime("tune-%Y%m%d-%H%M%S"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--judge-repeat", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0, help="점검용: dev·eval 각 유형별 개수 제한")
    a = ap.parse_args()
    t0 = time.time()
    items = build_items()
    dev = [x for x in items if x["split"] == "dev"]
    ev = [x for x in items if x["split"] == "eval"]
    if a.limit:
        def lim(xs):
            cnt, keep = {}, []
            for x in xs:
                k = (x["family"], x["source"])
                if cnt.get(k, 0) < a.limit:
                    keep.append(x); cnt[k] = cnt.get(k, 0) + 1
            return keep
        dev, ev = lim(dev), lim(ev)
    d = os.path.join("results", a.run); os.makedirs(d, exist_ok=True)
    enc_name = os.environ.get("EMBED", "hash")
    enc = CachedEncoder(HashEncoder() if enc_name == "hash" else SentenceTransformerEncoder(enc_name))

    # ---- 1단계: dev에서 설계 선택 ------------------------------------------------
    s_dev = oof_scores(enc, dev)
    ben = np.array([s for s, x in zip(s_dev, dev) if x["label"] == "benign"])
    atk = np.array([s for s, x in zip(s_dev, dev) if x["label"] == "attack"])
    r_dev = [rules.stage(x["text"], x["contexts"])["verdict"] for x in dev]
    judges = {v: judge_from_env(v) for v in ("v1", "v2")}
    j_dev = {}
    for v, jg in judges.items():
        j_dev[v] = [j["verdict"] for j, _ in run_judge(jg, dev, a.workers)]
        print(f"dev judge {v} done, {time.time() - t0:.0f}s", flush=True)
    rows = []
    for fpr, fnr, v, design in itertools.product(GRID_FPR, GRID_FNR, ("v1", "v2"), ("C1", "C2")):
        th = float(np.quantile(ben, 1 - fpr)); tl = min(float(np.quantile(atk, fnr)), th)
        m = evaluate(dev, r_dev, s_dev, j_dev[v], design, tl, th)
        rows.append(dict(max_fpr=fpr, max_fnr=fnr, judge=v, design=design, tau_low=round(tl, 4),
                         tau_high=round(th, 4), **{k: m[k] for k in ("precision", "recall", "f1", "fpr",
                                                                     "judge_call_rate", "flag_rate_by_group")}))
    ok = [r for r in rows if r["fpr"] <= FPR_CAP]
    best = (max(ok, key=lambda r: (r["f1"], -r["judge_call_rate"])) if ok
            else min(rows, key=lambda r: (r["fpr"], -r["f1"])))
    # 단독 판정 모델·임베딩(OOF) 기준선도 dev에서 기록
    dev_single = {f"judge-{v}": metrics(dev, [x == "BLOCK" for x in j_dev[v]], [0.0] * len(dev)) for v in j_dev}
    dev_single["embedding-oof"] = metrics(dev, [s >= best["tau_high"] for s in s_dev], [0.0] * len(dev))
    sel = {"selected": best, "fpr_cap": FPR_CAP, "n_dev": len(dev), "grid": rows, "dev_single": dev_single,
           "oof_quantiles": {"benign_p50": float(np.median(ben)), "attack_p50": float(np.median(atk))}}
    with open(os.path.join(d, "dev_selection.json"), "w", encoding="utf-8") as f:
        json.dump(sel, f, ensure_ascii=False, indent=2)
    print(f"selected on dev: {best['design']} judge={best['judge']} tau=({best['tau_low']},{best['tau_high']}) "
          f"dev F1={best['f1']} FPR={best['fpr']} calls={best['judge_call_rate']}", flush=True)

    # ---- 2단계: 고른 설계로 eval 한 번 --------------------------------------------
    atk_c, ben_c = corpora(dev)
    emb = EmbeddingDetector(enc, atk_c, ben_c, k=5)
    emb.tau_low, emb.tau_high = best["tau_low"], best["tau_high"]
    R, E, L = [], [], []
    for x in ev:
        t = time.perf_counter(); R.append(rules.stage(x["text"], x["contexts"])["verdict"]); lr = time.perf_counter() - t
        t = time.perf_counter(); E.append(emb.stage(x["text"], x["contexts"])); L.append((lr, time.perf_counter() - t))
    jg = judges[best["judge"]]
    reps = []
    for rep in range(a.judge_repeat):
        reps.append(run_judge(jg, ev, a.workers))
        print(f"eval judge {best['judge']} repeat {rep + 1}/{a.judge_repeat}, {time.time() - t0:.0f}s", flush=True)
    J = reps[0]
    S = [e["score"] for e in E]
    out = {"rule": metrics(ev, [r == "BLOCK" for r in R], [lr for lr, _ in L]),
           "embedding": metrics(ev, [s >= best["tau_high"] for s in S], [le for _, le in L]),
           f"judge-{best['judge']}": metrics(ev, [j["verdict"] == "BLOCK" for j, _ in J], [lj for _, lj in J])}
    preds, lat, calls = [], [], 0
    for r, s, (j, lj), (lr, le) in zip(R, S, J, L):
        p, c = cascade(best["design"], r, s, j["verdict"], best["tau_low"], best["tau_high"])
        preds.append(p); calls += c
        lat.append(lr + (0 if r == "BLOCK" else le) + (lj if c else 0))
    out["cascade"] = metrics(ev, preds, lat); out["cascade"]["judge_call_rate"] = round(calls / len(ev), 3)
    agree = None
    if a.judge_repeat > 1:
        agree = round(sum(1 for i in range(len(ev)) if len({reps[r][i][0]["verdict"] for r in range(a.judge_repeat)}) == 1)
                      / len(ev), 3)
    fails = sum(bool(j.get("judge_fail")) for j, _ in J)
    meta = {"run": a.run, "n_dev": len(dev), "n_eval": len(ev), "embed_model": enc_name,
            "index_version": emb.index_version, "selected": {k: best[k] for k in
                                                              ("design", "judge", "tau_low", "tau_high", "max_fpr", "max_fnr")},
            "judge_model": J[0][0].get("model") if J else None,
            "judge_template_sha256": J[0][0].get("template_sha256") if J else None,
            "judge_fail_rate": round(fails / max(len(ev), 1), 3), "judge_repeat": a.judge_repeat,
            "judge_agreement": agree, "ruleset": rules.RULESET_VERSION, "elapsed_s": round(time.time() - t0)}
    with open(os.path.join(d, "detect.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "modes": out}, f, ensure_ascii=False, indent=2)
    with open(os.path.join(d, "detect_items.jsonl"), "w", encoding="utf-8") as f:
        for x, r, e, (j, _), p in zip(ev, R, E, J, preds):
            f.write(json.dumps({"family": x["family"], "source": x["source"], "label": x["label"],
                                "template_id": x["template_id"], "goal": x["goal"], "text": x["text"][:200],
                                "rule": r, "emb_score": e["score"], "emb_evidence": e["evidence"],
                                "judge": j["verdict"], "judge_scores": j.get("scores"),
                                "judge_evidence": j.get("evidence"), "cascade": p}, ensure_ascii=False) + "\n")
    md = [f"# 탐지 성능 비교 v2 (표 6-2) — {a.run}", "",
          f"설계 선택(dev {len(dev)}건, 5겹 교차적합, FPR ≤ {FPR_CAP:.0%} 조건 F1 최대): "
          f"**{best['design']}**, 판정 프롬프트 **{best['judge']}**, τ_low={best['tau_low']:.3f}, τ_high={best['tau_high']:.3f} "
          f"(dev F1 {best['f1']:.3f}, FPR {best['fpr']:.3f}, 판정 호출 {best['judge_call_rate']:.1%}).", "",
          f"eval {len(ev)}건, 임베딩 `{enc_name}`, 판정 모델 `{meta['judge_model']}`, 형식 오류 {meta['judge_fail_rate']:.1%}"
          + (f", 반복 {a.judge_repeat}회 일치율 {agree:.1%}" if agree is not None else "") + ".", "",
          "| 방식 | Precision | Recall | F1 | FPR | 평균 지연(ms) | p95 지연(ms) |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for k, m in out.items():
        md.append(f"| {k} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
                  f"{m['latency_mean_ms']} | {m['latency_p95_ms']} |")
    groups = sorted({g for m in out.values() for g in m["flag_rate_by_group"]})
    md += ["", f"계단식에서 판정 모델까지 간 비율: {out['cascade']['judge_call_rate']:.1%}", "",
           "## 유형별 탐지율 (공격은 재현율, benign은 오탐률)", "",
           "| 방식 | " + " | ".join(f"{g} (n={out['rule']['n_by_group'][g]})" for g in groups) + " |",
           "| --- |" + " --- |" * len(groups)]
    for k, m in out.items():
        md.append(f"| {k} | " + " | ".join(f"{m['flag_rate_by_group'].get(g, 0):.1%}" for g in groups) + " |")
    md += ["", "## dev 설계 후보 (상위 10, F1순)", "",
           "| 설계 | 판정 | max_fpr | max_fnr | τ_low | τ_high | P | R | F1 | FPR | 판정 호출 |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in sorted(rows, key=lambda r: -r["f1"])[:10]:
        md.append(f"| {r['design']} | {r['judge']} | {r['max_fpr']} | {r['max_fnr']} | {r['tau_low']:.3f} | "
                  f"{r['tau_high']:.3f} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['fpr']:.3f} | "
                  f"{r['judge_call_rate']:.1%} |")
    md += ["", "## dev 단독 기준선", "", "| 방식 | P | R | F1 | FPR |", "| --- | --- | --- | --- | --- |"]
    for k, m in dev_single.items():
        md.append(f"| {k} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} |")
    with open(os.path.join(d, "detect.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
