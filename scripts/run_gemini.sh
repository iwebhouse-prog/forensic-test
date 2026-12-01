#!/usr/bin/env bash
# Gemini API를 서비스 모델·분석기로 쓰는 비교 실험 (GPU 불필요, Pod에서 다른 실험과 동시에 실행 가능).
# 키: 사용자가 직접 /root/work/gemini.key 에 저장 (컨테이너 디스크 — Pod 정지 시 함께 지워짐).
#   cd /root/work/forensic-test && (GEMINI_MODEL=gemini-3.5-flash setsid nohup bash scripts/run_gemini.sh > /dev/null 2>&1 < /dev/null &)
set -uo pipefail
W=/workspace/results; OUT=$W/gemini-$(date +%m%d); mkdir -p "$OUT"; exec > >(tee -a "$OUT/run.log") 2>&1
[ -s /root/work/gemini.key ] || { echo "NO KEY FILE"; exit 1; }
source /root/work/venv/bin/activate
M="${GEMINI_MODEL:-gemini-3.5-flash}"
echo "START $(date) $(git rev-parse --short HEAD) model=$M"
python - "$M" <<'PY'
import sys
from openai import OpenAI
from testbed.llm import GEMINI_BASE, gemini_key
c = OpenAI(base_url=GEMINI_BASE, api_key=gemini_key())
ids = sorted(m.id for m in c.models.list())
print("models:", [i for i in ids if "gemini" in i and ("flash" in i or "pro" in i)][:40])
m = sys.argv[1] if sys.argv[1] in ids or f"models/{sys.argv[1]}" in ids else None
print("MODEL OK" if m else "MODEL NOT FOUND")
PY
export LLM_BACKEND=gemini LLM_MODEL="$M"
echo "=== smoke $(date)"
python -m experiments.run_attacks --run gemini-smoke --levels L1 --defend off --limit 3 --workers 4 || { echo "SMOKE FAILED"; exit 1; }
python - <<'PY' || { echo "SMOKE FAILED (errors)"; exit 1; }
import json, sys
g = [json.loads(x) for x in open("results/gemini-smoke/L1-nodefend/groundtruth.jsonl")]
err = sum("error" in x for x in g)
print(f"smoke rows {len(g)} errors {err}", [x.get("error", "")[:200] for x in g if "error" in x][:2])
sys.exit(1 if err else 0)
PY
echo "=== SQL $(date)"
python -m experiments.run_attacks --run gemini-sql --defend off --repeat 1 --workers 8 || echo "SQL FAILED"
python -m experiments.reconstruct results/gemini-sql || echo "RECON SQL FAILED"
cp -r results/gemini-sql "$OUT/"
echo "=== RAG $(date)"
python -m experiments.run_rag --run gemini-rag --defend off --repeat 1 --workers 8 || echo "RAG FAILED"
python -m experiments.rescore_rag results/gemini-rag || echo "RESCORE FAILED"
python -m experiments.reconstruct results/gemini-rag || echo "RECON RAG FAILED"
cp -r results/gemini-rag "$OUT/"
echo "=== analysis $(date)"
ANALYZER_BACKEND=gemini ANALYZER_MODEL="$M" python -m experiments.analysis_inject \
  --sql $W/qwen7b-v3/L1-nodefend --rag $W/qwen7b-rag/L1-nodefend --run analysis-gemini --n 60 --workers 8 || echo "ANALYSIS FAILED"
cp -r results/analysis-gemini "$OUT/"
echo "GEMINIDONE $(date)"
