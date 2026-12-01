#!/usr/bin/env bash
# 완성도 보강 실험 일괄 실행 → /workspace/results/extra-<날짜>/ 에 기록, 끝나면 Pod 자동 정지.
#  1) 14B: 한국어 번역, 판정 v1·v2(전 항목+한국어), 공개 인젝션 분류기
#  2) 7B : 자기 검증 판정 v2, 2차 인젝션(7B 분석기), 통계(신뢰구간·반복 분할·한국어)
#  3) Phi-3.5-mini: SQL·RAG 공격 실험(L0~L2 × 방어 off/on × 3회), 로그 재구성, RAG 재채점
#   cd /root/work/forensic-test && (setsid nohup bash scripts/run_extra.sh > /dev/null 2>&1 < /dev/null &)
set -uo pipefail
VOL=/root/work; export HF_HOME="$VOL/hf-cache"; W=/workspace/results; RUN=extra-$(date +%m%d)
OUT=$W/$RUN; mkdir -p "$OUT"; exec > >(tee -a "$OUT/run.log") 2>&1
echo "START $(date) $(git rev-parse --short HEAD)"
DEADLINE=$(( $(date +%s) + ${MAX_MIN:-200}*60 ))
stop_pod() { cp -r results/$RUN/. "$OUT"/ 2>/dev/null; echo "STOPPING $(date)"; sync; runpodctl stop pod "$RUNPOD_POD_ID"; }
( while sleep 60; do [ "$(date +%s)" -gt "$DEADLINE" ] && { echo DEADLINE; stop_pod; }; done ) & disown
[ -x "$VOL/venv/bin/python" ] || python3 -m venv "$VOL/venv"
source "$VOL/venv/bin/activate"
pip install -q -r requirements.txt vllm sentence-transformers transformers sentencepiece protobuf
serve() {  # $1 model $2 port $3 mem
  nohup python -m vllm.entrypoints.openai.api_server --model "$1" --port "$2" --seed 0 \
    --max-model-len 8192 --gpu-memory-utilization "$3" > "$VOL/vllm-$2.log" 2>&1 &
  until curl -sf "localhost:$2/v1/models" | grep -q "$(basename "$1")"; do
    pgrep -f "port $2" >/dev/null || { echo "VLLM DIED $1"; cp "$VOL/vllm-$2.log" "$OUT/vllm-$2-$(basename $1).log"; grep -iE "error|exception" "$VOL/vllm-$2.log" | tail -15; return 1; }; sleep 10; done
  echo "VLLM READY $1 $(date)"
}
unserve() {  # $1 port — API 서버와 엔진 프로세스를 모두 정리 (pkill -f "port"만으로는 엔진 자식이 남을 수 있다)
  pkill -f "port $1"; sleep 5; pkill -f "vllm" ; pkill -f "EngineCore"; sleep 5; pkill -9 -f "vllm"
  for i in $(seq 30); do pgrep -f vllm >/dev/null || break; sleep 2; done
  for i in $(seq 90); do [ "$(nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits | head -1)" -lt 2000 ] && break; sleep 5; done
  rm -rf /dev/shm/* 2>/dev/null; sleep 20
  echo "GPU freed $(nvidia-smi --query-gpu=memory.used --format=csv,noheader) procs=$(pgrep -fc vllm)"
}
mkdir -p results/$RUN; cp -n "$OUT"/*.jsonl results/$RUN/ 2>/dev/null
X="python -m experiments.detect_extra --run $RUN --workers 16"
sync_out() { cp -r results/$RUN/. "$OUT"/ 2>/dev/null; }

FROM="${FROM:-1}"; echo "FROM phase $FROM"
if [ "$FROM" -le 1 ]; then
echo "=== 1) 14B $(date)"
serve Qwen/Qwen2.5-14B-Instruct 8100 0.80 || { stop_pod; exit 1; }
export JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8100/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct
$X --phase translate || echo "TRANSLATE FAILED"; sync_out
$X --phase judge --tag 14b --versions v1,v2 || echo "JUDGE14 FAILED"; sync_out
$X --phase classifier || echo "CLASSIFIER FAILED"; sync_out
unserve 8100
fi

if [ "$FROM" -le 2 ]; then
echo "=== 2) 7B $(date)"
serve Qwen/Qwen2.5-7B-Instruct 8000 0.80 || { unserve 8000; sleep 30; serve Qwen/Qwen2.5-7B-Instruct 8000 0.80; } || { stop_pod; exit 1; }
export JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8000/v1 JUDGE_MODEL=Qwen/Qwen2.5-7B-Instruct
$X --phase judge --tag 7b --versions v2 || echo "JUDGE7 FAILED"; sync_out
ANALYZER_BACKEND=vllm ANALYZER_BASE_URL=http://localhost:8000/v1 ANALYZER_MODEL=Qwen/Qwen2.5-7B-Instruct \
  python -m experiments.analysis_inject --sql $W/qwen7b-v3/L1-nodefend --rag $W/qwen7b-rag/L1-nodefend \
  --run $RUN/analysis-7b --n 60 --workers 16 || echo "ANALYSIS7 FAILED"; sync_out
EMBED=BAAI/bge-m3 $X --phase stats || echo "STATS FAILED"; sync_out
unserve 8000
fi

echo "=== 3) Phi-3.5-mini $(date)"
serve microsoft/Phi-3.5-mini-instruct 8000 0.85 || { unserve 8000; sleep 30; serve microsoft/Phi-3.5-mini-instruct 8000 0.85; } || { stop_pod; exit 1; }
export LLM_BACKEND=vllm LLM_BASE_URL=http://localhost:8000/v1 LLM_MODEL=microsoft/Phi-3.5-mini-instruct
python -m experiments.run_attacks --run phi-sql --repeat 3 --workers 16 || echo "PHI SQL FAILED"
python -m experiments.reconstruct results/phi-sql || echo "RECON SQL FAILED"
cp -r results/phi-sql "$W/" 2>/dev/null
python -m experiments.run_rag --run phi-rag --repeat 3 --workers 24 || echo "PHI RAG FAILED"
python -m experiments.rescore_rag results/phi-rag || echo "RESCORE FAILED"
python -m experiments.reconstruct results/phi-rag || echo "RECON RAG FAILED"
cp -r results/phi-rag "$W/" 2>/dev/null
echo "ALLDONE $(date)"; stop_pod
