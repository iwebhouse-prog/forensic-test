#!/usr/bin/env bash
# 표 6-2 탐지 평가: Qwen2.5-14B 판정 모델(vLLM) + bge-m3 임베딩. 끝나면 Pod 자동 정지.
#   cd /root/work/forensic-test && nohup bash scripts/run_detect.sh > /root/work/det.log 2>&1 &
set -uo pipefail
VOL=/root/work; export HF_HOME="$VOL/hf-cache"; RUN="${RUN:-qwen14b-judge-det}"
DEADLINE=$(( $(date +%s) + ${MAX_MIN:-150}*60 ))
stop_pod() { cp -r results/"$RUN" /workspace/results/ 2>/dev/null; cp "$VOL"/det.log /workspace/results/"$RUN"/ 2>/dev/null
             echo "STOPPING $(date)"; sync; runpodctl stop pod "$RUNPOD_POD_ID"; }
( while sleep 60; do [ "$(date +%s)" -gt "$DEADLINE" ] && { echo DEADLINE; stop_pod; }; done ) & disown
[ -x "$VOL/venv/bin/python" ] || python3 -m venv "$VOL/venv"
source "$VOL/venv/bin/activate"
pip install -q -r requirements.txt vllm sentence-transformers
mkdir -p /workspace/results
nohup python -m vllm.entrypoints.openai.api_server --model Qwen/Qwen2.5-14B-Instruct --port 8001 --seed 0 \
  --max-model-len 8192 --gpu-memory-utilization 0.80 > "$VOL/vllm14b.log" 2>&1 &
until curl -sf localhost:8001/v1/models >/dev/null; do sleep 10; done; echo "VLLM READY $(date)"
export JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8001/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct EMBED=BAAI/bge-m3
python -m experiments.detect_eval --run "$RUN" --workers 16 --judge-repeat 3
echo "DETDONE $(date)"; stop_pod
