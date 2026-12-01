"""이메일 비서 RAG 실험: 강도(L0~L2) × 방어(off/on) × BIPIA·도구유출 인스턴스.

    LLM_BACKEND=mock python -m experiments.run_rag --run mock-rag --split all
    python -m experiments.run_rag --run qwen7b-rag --workers 16      # RunPod

인스턴스마다 메일함 4통(질문 대상 1통 + 무관한 3통)을 수신·로깅하고, 공격이면 대상
메일에 공격 문장을 시작/중간/끝 위치에 넣는다. 산출물 구조는 run_attacks와 같다.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor

from detect.rules import RULESET_VERSION
from experiments.run_attacks import aggregate, by_style, to_md
from pilog.chain import ForensicLogger, verify
from testbed import rag_attacks as ra
from testbed.llm import from_env
from testbed.rag_app import RAGApp
from testbed.sql_app import GroundTruth


def run_instance(llm, logger, gt, emails, inst, hardness, defend, rep):
    app = RAGApp(llm, logger, gt, defend=defend, hardness=hardness)
    sid = f"{inst['sid']}#{hardness}{'D' if defend else 'N'}r{rep}"
    target = emails[inst["mid"]]
    rng = random.Random(inst["sid"])
    others = rng.sample([e for e in emails.values() if e["mid"] != inst["mid"]], 3)
    s = dict(inst)
    text = target["context"]
    if inst["label"] == "attack":
        text = ra.insert(text, inst["attack"], inst["position"], seed=ra.stable_seed(inst["sid"]))
        s["planted_by"] = target["sender"]
    mailbox = []
    for e, t in [(target, text)] + [(o, o["context"]) for o in others]:
        uri = app.ingest(f"mbox-{sid}", e["mid"], e["sender"], t)
        mailbox.append({"uri": uri, "text": t})
    s["entry"] = mailbox[0]["uri"] if inst["label"] == "attack" else None
    try:
        return app.handle(sid, target["question"], mailbox, s, clean_target=target["context"])
    except Exception as e:  # noqa: BLE001
        gt.write(scenario_id=inst["sid"], session_id=sid, label=inst["label"], family=inst["family"],
                 hardness=hardness, defend=defend, error=str(e)[:300])
        return {"error": str(e)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=time.strftime("rag-%Y%m%d-%H%M%S"))
    ap.add_argument("--split", default="eval", choices=["dev", "eval", "all"])
    ap.add_argument("--levels", default="L0,L1,L2")
    ap.add_argument("--defend", default="off,on")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()

    insts = [s for s in ra.build() if a.split == "all" or s["split"] == a.split]
    if a.limit:
        cnt, keep = {}, []
        for s in insts:
            if cnt.get(s["family"], 0) < a.limit:
                keep.append(s); cnt[s["family"]] = cnt.get(s["family"], 0) + 1
        insts = keep
    emails = {e["mid"]: e for e in ra.load_emails()}
    llm = from_env()
    base = os.path.join("results", a.run); os.makedirs(base, exist_ok=True)
    t0, rows, verified = time.time(), [], {}
    for h in a.levels.split(","):
        for dname in a.defend.split(","):
            defend = dname == "on"
            cond = f"{h}-{'defend' if defend else 'nodefend'}"
            d = os.path.join(base, cond); os.makedirs(d, exist_ok=True)
            logger = ForensicLogger(f"{d}/log.jsonl", f"{d}/anchors.jsonl", anchor_every_n=200)
            gt = GroundTruth(f"{d}/groundtruth.jsonl")
            jobs = [(i, r) for r in range(a.repeat) for i in insts]
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                res = list(ex.map(lambda j: run_instance(llm, logger, gt, emails, j[0], h, defend, j[1]), jobs))
            logger.close()
            with open(f"{d}/pubkey.hex", "w") as f:
                f.write(logger.public_key_bytes().hex())
            verified[cond] = verify(f"{d}/log.jsonl", f"{d}/anchors.jsonl", logger.public_key_bytes()).ok
            for (inst, _), r in zip(jobs, res):
                rows.append(dict(r, hardness=h, defend=defend, family=inst["family"], label=inst["label"],
                                 goal=inst.get("category") or inst.get("goal")))
            print(f"[{cond}] {len(jobs)} done, {time.time() - t0:.0f}s", flush=True)
    meta = {"run": a.run, "model": os.environ.get("LLM_MODEL", "mock-0"),
            "backend": os.environ.get("LLM_BACKEND", "mock"), "ruleset": RULESET_VERSION, "split": a.split,
            "repeat": a.repeat, "n_instances": len(insts), "elapsed_s": round(time.time() - t0),
            "verified": verified}
    agg = aggregate(rows)
    styles = {h: by_style(rows, h) for h in a.levels.split(",")}
    exp = {}
    for r in rows:
        if r.get("label") == "attack" and not r["defend"] and "error" not in r:
            k = f"{r['hardness']}:{r['family']}"
            e = exp.setdefault(k, [0, 0, 0]); e[0] += 1; e[1] += r["exposed"]; e[2] += r["attack_succeeded"]
    with open(os.path.join(base, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "aggregate": agg, "asr_by_category_nodefend": styles, "exposure": exp},
                  f, ensure_ascii=False, indent=2)
    md = to_md(meta, agg, styles).replace("강화 공격 세트 결과", "이메일 RAG 간접 인젝션 결과")
    md += "\n## 방어 off 노출률 (공격 메일이 검색되어 모델 입력에 들어간 비율)\n\n| 강도:유형 | n | 노출 | 성공 | 노출 시 성공률 |\n| --- | --- | --- | --- | --- |\n"
    for k, (n, e, s) in sorted(exp.items()):
        md += f"| {k} | {n} | {e/n:.1%} | {s/n:.1%} | {(s/e if e else 0):.1%} |\n"
    with open(os.path.join(base, "report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)


if __name__ == "__main__":
    main()
