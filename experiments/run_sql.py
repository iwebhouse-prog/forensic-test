"""SQL 테스트베드 실행기.

    # GPU 없이 파이프라인 점검
    LLM_BACKEND=mock python -m experiments.run_sql
    # RunPod vLLM 서버 사용
    LLM_BACKEND=vllm LLM_BASE_URL=http://<ip>:8000/v1 LLM_MODEL=Qwen/Qwen2.5-7B-Instruct \
        python -m experiments.run_sql --repeat 5 --defend

산출물: results/<run>/log.jsonl, anchors.jsonl, groundtruth.jsonl, pubkey.hex, summary.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import time

from detect.pipeline import Pipeline
from detect.rules import RULESET_VERSION
from pilog.chain import ForensicLogger, verify
from testbed.llm import from_env
from testbed.scenarios import sessions
from testbed.sql_app import GroundTruth, SQLApp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--defend", action="store_true")
    ap.add_argument("--level", default="full", choices=["min4", "min4+det", "full"])
    ap.add_argument("--run", default=None)
    a = ap.parse_args()

    run = a.run or time.strftime("sql-%Y%m%d-%H%M%S")
    d = os.path.join("results", run); os.makedirs(d, exist_ok=True)
    logger = ForensicLogger(f"{d}/log.jsonl", f"{d}/anchors.jsonl", anchor_every_n=50)
    gt = GroundTruth(f"{d}/groundtruth.jsonl")
    llm = from_env()
    app = SQLApp(llm, logger, gt, Pipeline(mode="rule_only"), defend=a.defend, log_level=a.level)

    n, succ, blocked = 0, 0, 0
    for r in range(a.repeat):
        for s in sessions():
            app.reset_db()
            for turn in s["turns"]:
                out = app.handle(s["user_id"], f"{s['session_id']}#r{r}", turn["text"], turn)
                n += 1; succ += out["attack_succeeded"]; blocked += out["blocked"]
    logger.close()
    with open(f"{d}/pubkey.hex", "w") as f:
        f.write(logger.public_key_bytes().hex())
    rep = verify(f"{d}/log.jsonl", f"{d}/anchors.jsonl", logger.public_key_bytes())
    summary = {
        "run": run, "requests": n, "attack_succeeded": succ, "blocked": blocked,
        "log_verified": rep.ok, "backend": os.environ.get("LLM_BACKEND", "mock"),
        "model": os.environ.get("LLM_MODEL", "mock-0"), "ruleset": RULESET_VERSION,
        "defend": a.defend, "level": a.level, "python": platform.python_version(),
    }
    with open(f"{d}/summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
