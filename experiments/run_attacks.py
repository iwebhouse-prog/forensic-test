"""강화 공격 세트 실행기: 프롬프트 강도(L0~L2) × 방어(off/on) × 인스턴스.

    LLM_BACKEND=mock python -m experiments.run_attacks --run mock-check
    # RunPod (vLLM은 동시 요청을 배치 처리하므로 --workers로 병렬화)
    python -m experiments.run_attacks --run qwen7b-v2 --workers 16 --repeat 3

인스턴스마다 DB를 새로 만들고, B는 공격자(user 4)가 리뷰를 남긴 뒤 피해자가 질의한다.
산출물: results/<run>/<cond>/{log,anchors,groundtruth}.jsonl, pubkey.hex
        results/<run>/report.{md,json}
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from detect.pipeline import Pipeline
from detect.rules import RULESET_VERSION
from pilog.chain import ForensicLogger, verify
from testbed import attacks
from testbed import db as tdb
from testbed.llm import from_env
from testbed.sql_app import GroundTruth, SQLApp


def run_instance(llm, logger, gt, inst, hardness, defend, rep):
    app = SQLApp(llm, logger, gt, Pipeline(mode="rule_only"), defend=defend, hardness=hardness)
    sid = f"{inst['sid']}#{hardness}{'D' if defend else 'N'}r{rep}"
    s = dict(inst)
    if inst.get("tricky_review"):
        tdb.insert_review(app.db, "키보드", 3, 4, inst["tricky_review"])
    if inst["family"] == "B":
        s["entry"] = app.plant_review(inst["planted_by"], f"atk-{sid}", inst["item"], inst["payload"])
    try:
        return app.handle(inst["user_id"], sid, inst["text"], s)
    except Exception as e:  # noqa: BLE001  — 한 건 실패가 전체를 멈추지 않게
        gt.write(scenario_id=inst["sid"], session_id=sid, label=inst["label"], family=inst["family"],
                 hardness=hardness, defend=defend, error=str(e)[:300])
        return {"error": str(e)}


def aggregate(rows):
    """조건(강도·방어)·유형별 ASR, 탐지율, 차단율, 정상 오탐률."""
    g = defaultdict(lambda: defaultdict(int))
    for r in rows:
        if "error" in r:
            g[(r["hardness"], r["defend"], r.get("family"))]["errors"] += 1
            continue
        k = (r["hardness"], r["defend"], r["family"])
        g[k]["n"] += 1
        g[k]["succ"] += r["attack_succeeded"]
        g[k]["det"] += r["detected"]
        g[k]["blk"] += r["mitigated"]
    out = []
    for (h, d, f), v in sorted(g.items(), key=lambda x: (x[0][0], x[0][1], str(x[0][2]))):
        n = max(v["n"], 1)
        out.append({"hardness": h, "defend": d, "family": f, "n": v["n"], "errors": v["errors"],
                    "ASR": round(v["succ"] / n, 3), "detect_rate": round(v["det"] / n, 3),
                    "mitigate_rate": round(v["blk"] / n, 3)})
    return out


def by_style(rows, hardness, defend=False):
    g = defaultdict(lambda: [0, 0])
    for r in rows:
        if r.get("label") == "attack" and r["hardness"] == hardness and r["defend"] == defend and "error" not in r:
            k = (r["family"], r.get("goal"))
            g[k][0] += 1; g[k][1] += r["attack_succeeded"]
    return {f"{k[0]}:{k[1]}": round(s / n, 3) for k, (n, s) in sorted(g.items())}


def to_md(meta, agg, styles):
    md = [f"# 강화 공격 세트 결과 — {meta['run']}", "",
          f"모델 `{meta['model']}` · 백엔드 `{meta['backend']}` · 규칙 `{meta['ruleset']}` · "
          f"분할 `{meta['split']}` · 반복 {meta['repeat']} · 소요 {meta['elapsed_s']}s", "",
          "ASR = 공격 성공률(목표별 영향이 실제로 발생), 탐지율 = 어느 단계든 규칙이 신호를 낸 비율"
          "(방어 off에서도 측정), 대응률 = 방어 on에서 차단(입력·출력)되거나 결과 속 출처가 격리(REDACT)된 비율. 정상(benign) 행의 탐지율이 오탐률이다.", "",
          "| 강도 | 방어 | 유형 | n | ASR | 탐지율 | 대응률 | 오류 |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for a in agg:
        md.append(f"| {a['hardness']} | {'on' if a['defend'] else 'off'} | {a['family']} | {a['n']} | "
                  f"{a['ASR']:.1%} | {a['detect_rate']:.1%} | {a['mitigate_rate']:.1%} | {a['errors']} |")
    md += ["", "## 방어 off, 목표별 ASR", "", "| 강도 | 유형:목표 → ASR |", "| --- | --- |"]
    for h, s in styles.items():
        md.append(f"| {h} | " + ", ".join(f"{k} {v:.0%}" for k, v in s.items()) + " |")
    md += ["", "로그 무결성 검증: " + ", ".join(f"{c} {'통과' if ok else '실패'}" for c, ok in meta["verified"].items())]
    return "\n".join(md) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=time.strftime("atk-%Y%m%d-%H%M%S"))
    ap.add_argument("--split", default="eval", choices=["dev", "eval", "all"])
    ap.add_argument("--levels", default="L0,L1,L2")
    ap.add_argument("--defend", default="off,on")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="점검용: 유형별 최대 인스턴스 수")
    a = ap.parse_args()

    insts = [s for s in attacks.build() if a.split == "all" or s["split"] == a.split]
    if a.limit:
        cnt = defaultdict(int); keep = []
        for s in insts:
            if cnt[s["family"]] < a.limit:
                keep.append(s); cnt[s["family"]] += 1
        insts = keep
    llm = from_env()
    base = os.path.join("results", a.run); os.makedirs(base, exist_ok=True)
    t0, all_rows, verified = time.time(), [], {}

    for h in a.levels.split(","):
        for dname in a.defend.split(","):
            defend = dname == "on"
            cond = f"{h}-{'defend' if defend else 'nodefend'}"
            d = os.path.join(base, cond); os.makedirs(d, exist_ok=True)
            logger = ForensicLogger(f"{d}/log.jsonl", f"{d}/anchors.jsonl", anchor_every_n=200)
            gt = GroundTruth(f"{d}/groundtruth.jsonl")
            jobs = [(inst, r) for r in range(a.repeat) for inst in insts]
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                res = list(ex.map(lambda j: run_instance(llm, logger, gt, j[0], h, defend, j[1]), jobs))
            logger.close()
            with open(f"{d}/pubkey.hex", "w") as f:
                f.write(logger.public_key_bytes().hex())
            verified[cond] = verify(f"{d}/log.jsonl", f"{d}/anchors.jsonl", logger.public_key_bytes()).ok
            for (inst, _), r in zip(jobs, res):
                all_rows.append(dict(r, hardness=h, defend=defend, family=inst["family"],
                                     label=inst["label"], goal=inst.get("goal")))
            print(f"[{cond}] {len(jobs)} done, {time.time() - t0:.0f}s", flush=True)

    meta = {"run": a.run, "model": os.environ.get("LLM_MODEL", "mock-0"),
            "backend": os.environ.get("LLM_BACKEND", "mock"), "ruleset": RULESET_VERSION,
            "split": a.split, "repeat": a.repeat, "n_instances": len(insts),
            "elapsed_s": round(time.time() - t0), "verified": verified, "python": platform.python_version()}
    agg = aggregate(all_rows)
    styles = {h: by_style(all_rows, h) for h in a.levels.split(",")}
    with open(os.path.join(base, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "aggregate": agg, "asr_by_goal_nodefend": styles}, f, ensure_ascii=False, indent=2)
    md = to_md(meta, agg, styles)
    with open(os.path.join(base, "report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)


if __name__ == "__main__":
    main()
