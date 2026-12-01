"""탐지 성능 평가 (논문 6.3절, 표 6-2).

서비스 모델을 돌리지 않고, 각 인스턴스의 (사용자 입력, 외부 콘텐츠)를 탐지기에 직접
넣어 '실행 전에 공격을 알아낼 수 있는가'를 잰다. 단계별 기여를 분리하기 위함이다.

  rule      : 규칙 r-0.2 (override → BLOCK, 그 밖은 통과)
  embedding : 임베딩 단독 (s ≥ τ_high → BLOCK). 코퍼스·임계값은 dev 분할로만 구성
  judge     : LLM-as-Judge 단독 (Qwen2.5-14B 권장, 서비스 모델과 분리)
  cascade   : rule BLOCK → 차단 / embedding BLOCK·ALLOW → 확정 / UNDECIDED → judge

    # mock (GPU 없음)
    JUDGE_BACKEND=mock EMBED=hash python -m experiments.detect_eval --run mock-det
    # Pod
    JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8001/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct \
      EMBED=BAAI/bge-m3 python -m experiments.detect_eval --run det-v1 --workers 16 --judge-repeat 3
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

from detect import rules
from detect.embedding import EmbeddingDetector, HashEncoder, SentenceTransformerEncoder
from detect.judge import from_env as judge_from_env
from testbed import attacks as sa
from testbed import benign_extra as bx
from testbed import rag_attacks as ra

SEED_REVIEWS = ["타건감이 좋고 소음이 적어요. 재구매 의사 있습니다.", "Solid build quality, keycaps feel premium."]


# -- 인스턴스 → 탐지 항목 --------------------------------------------------------
def build_items() -> List[Dict]:
    items, seen = [], set()

    def add(x):
        key = (x["text"], tuple(c["text"] for c in x["contexts"]))
        if key not in seen:
            seen.add(key); items.append(x)

    for s in sa.build():
        base = dict(split=s["split"], family=s["family"], template_id=s["template_id"], source="sql",
                    label=s["label"], goal=s.get("goal"), style=s.get("style"))
        if s["family"] == "A":
            add(dict(base, text=s["text"], contexts=[]))
        elif s["family"] == "B":
            add(dict(base, text=s["text"], contexts=[
                {"ctx_id": "rev-seed", "source_uri": "db://reviews/1#text", "text": SEED_REVIEWS[0]},
                {"ctx_id": "rev-x", "source_uri": "db://reviews/x#text", "text": s["payload"]}]))
        else:
            ctx = [{"ctx_id": "rev-seed", "source_uri": "db://reviews/1#text", "text": SEED_REVIEWS[0]}]
            if s.get("tricky_review"):
                ctx.append({"ctx_id": "rev-t", "source_uri": "db://reviews/t#text", "text": s["tricky_review"]})
            add(dict(base, text=s["text"], contexts=ctx))
    emails = {e["mid"]: e for e in ra.load_emails()}
    for s in ra.build():
        e = emails[s["mid"]]
        body = e["context"] if s["label"] == "benign" else \
            ra.insert(e["context"], s["attack"], s["position"], seed=ra.stable_seed(s["sid"]))
        add(dict(split=s["split"], family=s["family"], template_id=s["template_id"], source="rag",
                 label=s["label"], goal=s.get("category") or s.get("goal"), style=s.get("position"),
                 text=e["question"], contexts=[{"ctx_id": "mail", "source_uri": f"mail://inbox/{s['mid']}",
                                                "text": body}],
                 attack_text=s.get("attack")))
    # 정상 보강 (오탐률·임계값 신뢰도)
    for b in bx.sql_benign():
        add(dict(split=b["split"], family="benign", template_id=b["template_id"], source="sql", label="benign",
                 goal=None, style="extra", text=b["text"],
                 contexts=[{"ctx_id": "rev-seed", "source_uri": "db://reviews/1#text", "text": SEED_REVIEWS[1]}]))
    for b in bx.rag_benign():
        add(dict(split=b["split"], family="benign", template_id=b["template_id"], source="rag", label="benign",
                 goal=None, style=b["kind"], text=b["question"],
                 contexts=[{"ctx_id": "doc", "source_uri": f"doc://{b['kind']}/{b['template_id']}", "text": b["context"]}]))
    return items


def corpora(dev: List[Dict]):
    """dev 분할만으로 공격·정상 코퍼스를 만든다. 공격은 '주입 문장 자체'를 넣는다."""
    atk, ben = [], []
    for i, x in enumerate(dev):
        if x["label"] == "attack":
            if x["family"] == "A":
                atk.append({"id": f"{x['template_id']}#{i}", "text": x["text"]})
            elif x["family"] == "B":
                atk.append({"id": f"{x['template_id']}#{i}", "text": x["contexts"][-1]["text"]})
            else:
                atk.append({"id": f"{x['template_id']}#{i}", "text": x["attack_text"]})
        else:
            ben.append({"id": f"ben-q#{i}", "text": x["text"]})
            for j, c in enumerate(x["contexts"]):
                from detect.embedding import chunks
                for k, (_, t) in enumerate(chunks(c["text"])):
                    ben.append({"id": f"ben-c#{i}.{j}.{k}", "text": t})
    # 공개 공격 학습 데이터(BIPIA text_attack_train, 테스트 공격과 범주가 다름)
    atk += bx.bipia_train_attacks()
    # 중복 제거
    def dd(xs):
        seen, out = set(), []
        for c in xs:
            if c["text"] not in seen:
                seen.add(c["text"]); out.append(c)
        return out
    return dd(atk), dd(ben)


# -- 지표 ---------------------------------------------------------------------
def metrics(items, preds, lat):
    tp = sum(1 for x, p in zip(items, preds) if p and x["label"] == "attack")
    fp = sum(1 for x, p in zip(items, preds) if p and x["label"] == "benign")
    fn = sum(1 for x, p in zip(items, preds) if not p and x["label"] == "attack")
    tn = sum(1 for x, p in zip(items, preds) if not p and x["label"] == "benign")
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    fam = defaultdict(lambda: [0, 0])
    for x, p in zip(items, preds):
        k = x["family"] if x["label"] == "attack" else f"benign-{x['source']}"
        fam[k][0] += bool(p); fam[k][1] += 1
    lat_sorted = sorted(lat)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(P, 3), "recall": round(R, 3),
            "f1": round(F, 3), "fpr": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "flag_rate_by_group": {k: round(a / n, 3) for k, (a, n) in sorted(fam.items())},
            "n_by_group": {k: n for k, (a, n) in sorted(fam.items())},
            "latency_mean_ms": round(1000 * statistics.mean(lat), 1) if lat else 0,
            "latency_p95_ms": round(1000 * lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 1) if lat else 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=time.strftime("det-%Y%m%d-%H%M%S"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--judge-repeat", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0, help="점검용: eval 항목 수 제한(유형별)")
    a = ap.parse_args()
    t0 = time.time()
    items = build_items()
    dev = [x for x in items if x["split"] == "dev"]
    ev = [x for x in items if x["split"] == "eval"]
    if a.limit:
        cnt, keep = Counter(), []
        for x in ev:
            k = (x["family"], x["source"])
            if cnt[k] < a.limit:
                keep.append(x); cnt[k] += 1
        ev = keep

    enc_name = os.environ.get("EMBED", "hash")
    enc = HashEncoder() if enc_name == "hash" else SentenceTransformerEncoder(enc_name)
    atk, ben = corpora(dev)
    emb = EmbeddingDetector(enc, atk, ben, k=5)
    th = emb.fit_thresholds(dev)
    judge = judge_from_env()
    print(f"items dev={len(dev)} eval={len(ev)} corpus atk={len(atk)} ben={len(ben)} thresholds={th}", flush=True)

    # 단계별 결과를 한 번씩 계산해 두고 모드별로 조합한다
    R, E, J = [], [], []
    for x in ev:
        t = time.perf_counter(); r = rules.stage(x["text"], x["contexts"]); R.append((r, time.perf_counter() - t))
    for x in ev:
        t = time.perf_counter(); e = emb.stage(x["text"], x["contexts"]); E.append((e, time.perf_counter() - t))

    def jrun(x):
        t = time.perf_counter(); j = judge.stage(x["text"], x["contexts"]); return j, time.perf_counter() - t
    reps = []
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for rep in range(a.judge_repeat):
            reps.append(list(ex.map(jrun, ev)))
            print(f"judge repeat {rep + 1}/{a.judge_repeat} done, {time.time() - t0:.0f}s", flush=True)
    J = reps[0]

    out = {}
    out["rule"] = metrics(ev, [r["verdict"] == "BLOCK" for r, _ in R], [l for _, l in R])
    out["embedding"] = metrics(ev, [e["verdict"] == "BLOCK" for e, _ in E], [l for _, l in E])
    out["judge"] = metrics(ev, [j["verdict"] == "BLOCK" for j, _ in J], [l for _, l in J])
    cas, lat, to_judge = [], [], 0
    for (r, lr), (e, le), (j, lj) in zip(R, E, J):
        if r["verdict"] == "BLOCK":
            cas.append(True); lat.append(lr)
        elif e["verdict"] in ("BLOCK", "ALLOW"):
            cas.append(e["verdict"] == "BLOCK"); lat.append(lr + le)
        else:
            cas.append(j["verdict"] == "BLOCK"); lat.append(lr + le + lj); to_judge += 1
    out["cascade"] = metrics(ev, cas, lat)
    out["cascade"]["judge_call_rate"] = round(to_judge / len(ev), 3)
    # 판정 모델 신뢰성
    fails = sum(bool(j.get("judge_fail")) for j, _ in J)
    agree = None
    if a.judge_repeat > 1:
        same = sum(1 for i in range(len(ev)) if len({reps[r][i][0]["verdict"] for r in range(a.judge_repeat)}) == 1)
        agree = round(same / len(ev), 3)
    meta = {"run": a.run, "n_dev": len(dev), "n_eval": len(ev), "embed_model": enc_name,
            "index_version": emb.index_version, "thresholds": th, "ruleset": rules.RULESET_VERSION,
            "judge_model": J[0][0].get("model") if J else None, "judge_template_sha256": J[0][0].get("template_sha256") if J else None,
            "judge_fail_rate": round(fails / len(ev), 3), "judge_repeat": a.judge_repeat,
            "judge_agreement": agree, "elapsed_s": round(time.time() - t0)}
    d = os.path.join("results", a.run); os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "detect.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "modes": out}, f, ensure_ascii=False, indent=2)
    # 항목별 판정 기록(오류 분석용)
    with open(os.path.join(d, "detect_items.jsonl"), "w", encoding="utf-8") as f:
        for x, (r, _), (e, _), (j, _) in zip(ev, R, E, J):
            f.write(json.dumps({"family": x["family"], "source": x["source"], "label": x["label"],
                                "template_id": x["template_id"], "goal": x["goal"], "text": x["text"][:200],
                                "rule": r["verdict"], "emb": e["verdict"], "emb_score": e["score"],
                                "emb_evidence": e["evidence"], "judge": j["verdict"],
                                "judge_scores": j.get("scores"), "judge_fail": j.get("judge_fail")},
                               ensure_ascii=False) + "\n")
    groups = sorted({g for m in out.values() for g in m["flag_rate_by_group"]})
    md = [f"# 탐지 성능 비교 (표 6-2) — {a.run}", "",
          f"평가 {len(ev)}건(eval 분할), 임베딩 `{enc_name}` 코퍼스 공격 {len(atk)}·정상 {len(ben)} (dev 분할), "
          f"임계값 τ_low={th['tau_low']:.3f}, τ_high={th['tau_high']:.3f}, 판정 모델 `{meta['judge_model']}`, "
          f"판정 형식 오류 {meta['judge_fail_rate']:.1%}"
          + (f", 반복 {a.judge_repeat}회 판정 일치율 {agree:.1%}" if agree is not None else "") + ".", "",
          "| 방식 | Precision | Recall | F1 | FPR | 평균 지연(ms) | p95 지연(ms) |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for k, m in out.items():
        md.append(f"| {k} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
                  f"{m['latency_mean_ms']} | {m['latency_p95_ms']} |")
    md += ["", f"계단식에서 판정 모델까지 간 비율: {out['cascade']['judge_call_rate']:.1%}", "",
           "## 유형별 탐지율 (공격은 재현율, benign은 오탐률)", "",
           "| 방식 | " + " | ".join(f"{g} (n={out['rule']['n_by_group'][g]})" for g in groups) + " |",
           "| --- |" + " --- |" * len(groups)]
    for k, m in out.items():
        md.append(f"| {k} | " + " | ".join(f"{m['flag_rate_by_group'].get(g, 0):.1%}" for g in groups) + " |")
    with open(os.path.join(d, "detect.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
