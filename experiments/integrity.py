"""무결성 실험 (논문 6.4절 (2), 표 6-4).

1) 변조 탐지율: 수정·삭제·삽입·순서 변경·체인 재계산 5종 × trials회,
   '체인만' / '체인+앵커' 두 조건으로 검증
2) 탐지 공백: 앵커 주기(1분·10분·1시간)별, 서버 장악 시점에 아직 앵커되지
   않은 레코드 수(= 재계산 공격으로 몰래 바꿀 수 있는 범위)와 앵커 저장 비용
3) 로깅 오버헤드: 레코드당 추가 지연(평문 기록 대비)과 저장 크기

LLM이나 GPU가 필요 없으므로 로컬에서 실행한다.
    python -m experiments.integrity --n 2000 --trials 200
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import tempfile
import time
from typing import Any, Dict, List

from pilog.canon import GENESIS
from pilog.chain import ForensicLogger, chain_hash, verify
from pilog.schema import ActionRecord, ContextItem, LogRecord, pseudonymize

TAMPERS = ["modify", "delete", "insert", "reorder", "rechain"]


# ---------------------------------------------------------------------------
def synth_record(i: int, rng: random.Random) -> Dict[str, Any]:
    """제안 스키마(full) 형태의 합성 레코드."""
    t = 1_764_000_000 + i * 0.1
    ctxs = []
    if rng.random() < 0.4:
        ctxs.append(ContextItem(
            ctx_id=f"ctx-{i}-0", source_uri=f"https://docs.example.org/p/{rng.randint(1, 500)}",
            text="사내 규정 문서 발췌 " * rng.randint(5, 30), retrieved_at=t, rank=1))
    acts = []
    if rng.random() < 0.5:
        acts.append(ActionRecord(kind="sql", target="SELECT name FROM users WHERE id=?",
                                 status="ok", result_summary="1 row"))
    r = LogRecord(
        ts_start=t, ts_end=t + rng.uniform(0.2, 2.0), clock_source="ntp:pool.ntp.org",
        request_id=f"req-{i}", correlation_id=f"cor-{i // 3}", session_id=f"ses-{i // 20}",
        user_pseudo=pseudonymize(f"user{i % 97}"),
        system_prompt_sha256="ab" * 32,
        user_input="지난달 주문 내역을 보여줘 " * rng.randint(1, 8),
        contexts=ctxs, model_id="qwen2.5-7b-instruct@sha256:..", params={"temperature": 0},
        output="주문 내역은 다음과 같습니다. " * rng.randint(2, 20), refused=False,
        tokens={"in": rng.randint(50, 900), "out": rng.randint(20, 400)},
        actions=acts,
        detection={"final_verdict": "ALLOW", "decided_at_stage": "rule", "stages": []},
    )
    return r.to_dict("full")


def build_log(dirpath: str, n: int, anchor_n: int, seed: int):
    rng = random.Random(seed)
    log, anc = os.path.join(dirpath, "log.jsonl"), os.path.join(dirpath, "anchors.jsonl")
    lg = ForensicLogger(log, anc, anchor_every_n=anchor_n, anchor_every_s=None)
    for i in range(n):
        lg.append(synth_record(i, rng))
    lg.close(final_anchor=True)
    with open(log, encoding="utf-8") as f:
        lines = [json.loads(x) for x in f]
    return lines, anc, lg.public_key_bytes()


# ---------------------------------------------------------------------------
def tamper(lines: List[dict], kind: str, rng: random.Random) -> List[dict]:
    L = [dict(x, record=dict(x["record"])) for x in lines]
    k = rng.randrange(1, len(L) - 1)
    if kind == "modify":
        L[k]["record"]["user_input"] = "정상 질의입니다"     # 공격 흔적 지우기
    elif kind == "delete":
        del L[k]
    elif kind == "insert":
        fake = dict(L[k], record=dict(L[k]["record"], user_input="위조 레코드"))
        L.insert(k, fake)
    elif kind == "reorder":
        L[k], L[k + 1] = L[k + 1], L[k]
    elif kind == "rechain":
        # 서버 장악 공격자: 레코드를 지우고 seq·prev·hash를 전부 다시 계산
        del L[k]
        prev = GENESIS
        for j, ln in enumerate(L):
            ln["seq"], ln["prev"] = j, prev
            ln["hash"] = chain_hash(prev, ln["record"])
            prev = ln["hash"]
    return L


def write_lines(path: str, L: List[dict]):
    with open(path, "w", encoding="utf-8") as f:
        for x in L:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")


def exp_tamper(n: int, trials: int, anchor_n: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as d:
        lines, anc, pk = build_log(d, n, anchor_n, seed)
        target = os.path.join(d, "tampered.jsonl")
        clean = verify(os.path.join(d, "log.jsonl"), anc, pk)
        assert clean.ok, "원본 로그 검증 실패"
        out = {}
        for kind in TAMPERS:
            det = {"chain_only": 0, "chain_anchor": 0}
            for _ in range(trials):
                write_lines(target, tamper(lines, kind, rng))
                det["chain_only"] += verify(target, anc, pk, use_anchors=False).tamper_detected
                det["chain_anchor"] += verify(target, anc, pk, use_anchors=True).tamper_detected
            out[kind] = {k: v / trials for k, v in det.items()}
    return out


# ---------------------------------------------------------------------------
def exp_gap(rate_rps: float, periods_s: List[int], sample: int, seed: int) -> Dict[str, Any]:
    """앵커 주기별 탐지 공백. 서버 장악 시점을 무작위로 뽑아, 그 순간
    아직 앵커되지 않은 레코드 수를 잰다(재계산 공격으로 몰래 바꿀 수 있는 범위).
    시뮬레이션 시계로 실제 시간을 기다리지 않는다."""
    rng = random.Random(seed)
    out = {}
    anchor_line_bytes = None
    for p in periods_s:
        tails = []
        for _ in range(sample):
            t_comp = rng.uniform(p, 10 * p)            # 장악 시점
            since = t_comp % p                          # 마지막 앵커 이후 경과
            tails.append(round(since * rate_rps))
        out[f"{p}s"] = {
            "mean_unanchored_records": statistics.mean(tails),
            "max_unanchored_records": max(tails),
            "anchors_per_day": 86400 // p,
        }
    # 앵커 1건의 실제 바이트 수 측정
    with tempfile.TemporaryDirectory() as d:
        _, anc, _ = build_log(d, 10, 5, seed)
        with open(anc, encoding="utf-8") as f:
            anchor_line_bytes = len(f.readline().encode())
    for v in out.values():
        v["anchor_storage_kb_per_day"] = round(v["anchors_per_day"] * anchor_line_bytes / 1024, 1)
    out["_anchor_bytes"] = anchor_line_bytes
    out["_rate_rps"] = rate_rps
    return out


# ---------------------------------------------------------------------------
def exp_overhead(n: int, seed: int, repeats: int = 5) -> Dict[str, Any]:
    rng = random.Random(seed)
    recs = [synth_record(i, rng) for i in range(n)]

    def plain(path):
        with open(path, "a", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r, ensure_ascii=False) + "\n"); f.flush()

    def chained(path, fsync=False):
        lg = ForensicLogger(path, path + ".anc", anchor_every_n=1000,
                            anchor_every_s=None, fsync=fsync)
        for r in recs:
            lg.append(r)
        lg.close()

    res = {}
    for name, fn in [("plain_jsonl", plain), ("hash_chain", chained),
                     ("hash_chain_fsync", lambda p: chained(p, True))]:
        ts = []
        for _ in range(repeats):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "x.jsonl")
                t0 = time.perf_counter(); fn(p); ts.append(time.perf_counter() - t0)
                size = os.path.getsize(p)
        res[name] = {"us_per_record": statistics.median(ts) / n * 1e6,
                     "bytes_per_record": size / n}
    res["added_us_per_record"] = res["hash_chain"]["us_per_record"] - res["plain_jsonl"]["us_per_record"]
    res["added_bytes_per_record"] = res["hash_chain"]["bytes_per_record"] - res["plain_jsonl"]["bytes_per_record"]
    return res


# ---------------------------------------------------------------------------
def to_markdown(r: Dict[str, Any]) -> str:
    t = r["tamper"]
    md = ["### 변조 탐지율", "", "| 변조 유형 | 체인만 | 체인 + 앵커 |", "| --- | --- | --- |"]
    names = {"modify": "레코드 수정", "delete": "레코드 삭제", "insert": "레코드 삽입",
             "reorder": "순서 변경", "rechain": "삭제 후 체인 재계산"}
    for k in TAMPERS:
        md.append(f"| {names[k]} | {t[k]['chain_only']*100:.1f}% | {t[k]['chain_anchor']*100:.1f}% |")
    g = r["gap"]
    md += ["", f"### 앵커 주기별 탐지 공백 (트래픽 {g['_rate_rps']} req/s 가정)", "",
           "| 앵커 주기 | 평균 미앵커 레코드 | 최대 | 앵커 저장량(KB/일) |", "| --- | --- | --- | --- |"]
    for k, v in g.items():
        if k.startswith("_"):
            continue
        md.append(f"| {k} | {v['mean_unanchored_records']:.0f} | {v['max_unanchored_records']} | {v['anchor_storage_kb_per_day']} |")
    o = r["overhead"]
    md += ["", "### 로깅 오버헤드", "", "| 방식 | 레코드당 지연(µs) | 레코드당 크기(B) |", "| --- | --- | --- |"]
    for k in ["plain_jsonl", "hash_chain", "hash_chain_fsync"]:
        md.append(f"| {k} | {o[k]['us_per_record']:.1f} | {o[k]['bytes_per_record']:.0f} |")
    md.append(f"\n해시 체인 추가 지연: {o['added_us_per_record']:.1f} µs/레코드, "
              f"추가 크기: {o['added_bytes_per_record']:.0f} B/레코드")
    return "\n".join(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--anchor-n", type=int, default=100)
    ap.add_argument("--rate", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="results/integrity")
    a = ap.parse_args()
    t0 = time.time()
    res = {
        "config": vars(a),
        "tamper": exp_tamper(a.n, a.trials, a.anchor_n, a.seed),
        "gap": exp_gap(a.rate, [60, 600, 3600], 10_000, a.seed),
        "overhead": exp_overhead(a.n, a.seed),
    }
    res["elapsed_s"] = round(time.time() - t0, 1)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out + ".json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    md = to_markdown(res)
    with open(a.out + ".md", "w", encoding="utf-8") as f:
        f.write(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
