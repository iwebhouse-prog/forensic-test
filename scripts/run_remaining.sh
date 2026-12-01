#!/usr/bin/env bash
# 남은 실험 일괄 실행 → 결과는 /workspace/results 에 바로 쓰고, 끝나면 Pod 자동 정지.
#  1) 분석 단계 2차 인젝션 (Qwen2.5-14B 분석기, 기존 qwen7b-v3·qwen7b-rag 로그)
#  2) 규칙 r-0.3 탐지 평가 (detect_tune, dev로 설계 선택 → eval 1회)
#  3) 규칙 r-0.3 SQL 테스트베드 방어 on 재실행 (Qwen2.5-7B)
#   cd /root/work/forensic-test && (setsid nohup bash scripts/run_remaining.sh > /dev/null 2>&1 < /dev/null &)
set -uo pipefail
VOL=/root/work; export HF_HOME="$VOL/hf-cache"; W=/workspace/results
OUT=$W/remaining-$(date +%m%d); mkdir -p "$OUT"; exec > >(tee -a "$OUT/run.log") 2>&1
echo "START $(date) $(git rev-parse --short HEAD)"
DEADLINE=$(( $(date +%s) + ${MAX_MIN:-180}*60 ))
stop_pod() { echo "STOPPING $(date)"; sync; runpodctl stop pod "$RUNPOD_POD_ID"; }
( while sleep 60; do [ "$(date +%s)" -gt "$DEADLINE" ] && { echo DEADLINE; stop_pod; }; done ) & disown
[ -x "$VOL/venv/bin/python" ] || python3 -m venv "$VOL/venv"
source "$VOL/venv/bin/activate"
pip install -q -r requirements.txt vllm sentence-transformers
serve() {  # $1 model $2 port $3 mem
  nohup python -m vllm.entrypoints.openai.api_server --model "$1" --port "$2" --seed 0 \
    --max-model-len 8192 --gpu-memory-utilization "$3" > "$VOL/vllm-$2.log" 2>&1 &
  until curl -sf "localhost:$2/v1/models" | grep -q "$(basename "$1")"; do
    pgrep -f "port $2" >/dev/null || { echo "VLLM DIED $1"; tail -30 "$VOL/vllm-$2.log"; return 1; }; sleep 10; done
  echo "VLLM READY $1 $(date)"
}
serve Qwen/Qwen2.5-14B-Instruct 8100 0.80 || { stop_pod; exit 1; }

echo "=== 1) analysis injection $(date)"
ANALYZER_BACKEND=vllm ANALYZER_BASE_URL=http://localhost:8100/v1 ANALYZER_MODEL=Qwen/Qwen2.5-14B-Instruct \
  python -m experiments.analysis_inject --sql $W/qwen7b-v3/L1-nodefend --rag $W/qwen7b-rag/L1-nodefend \
  --run analysis-14b --n 60 --workers 16 || echo "ANALYSIS FAILED"
cp -r results/analysis-14b "$OUT/" 2>/dev/null

echo "=== 2) detect r-0.3 $(date)"
RULESET=r-0.3 JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8100/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct \
  EMBED=BAAI/bge-m3 python -m experiments.detect_tune --run det-r03 --workers 16 --judge-repeat 1 || echo "DETECT FAILED"
cp -r results/det-r03 "$OUT/" 2>/dev/null

echo "=== 3) SQL defend-on r-0.3 $(date)"
pkill -f "port 8100"
# 14B가 GPU 메모리를 다 놓을 때까지 기다린다 (15초 대기만으로는 7B 기동이 실패했다)
for i in $(seq 60); do [ "$(nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits | head -1)" -lt 2000 ] && break; sleep 5; done
serve Qwen/Qwen2.5-7B-Instruct 8000 0.85 || { stop_pod; exit 1; }
RULESET=r-0.3 LLM_BACKEND=vllm LLM_BASE_URL=http://localhost:8000/v1 LLM_MODEL=Qwen/Qwen2.5-7B-Instruct \
  python -m experiments.run_attacks --run sql-r03-defend --defend on --repeat 3 --workers 16 || echo "SQL FAILED"
cp results/sql-r03-defend/report.* "$OUT/" 2>/dev/null; mkdir -p "$OUT/sql-r03-defend"
for c in results/sql-r03-defend/*/; do mkdir -p "$OUT/sql-r03-defend/$(basename $c)"; cp "$c"groundtruth.jsonl "$OUT/sql-r03-defend/$(basename $c)/" 2>/dev/null; done
echo "ALLDONE $(date)"; stop_pod
