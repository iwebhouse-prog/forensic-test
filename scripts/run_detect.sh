#!/usr/bin/env bash
# 표 6-2 탐지 평가 (MODULE=experiments.detect_tune RUN=... 로 v2 설계 선택·평가): Qwen2.5-14B 판정 모델(vLLM) + bge-m3 임베딩. 끝나면 Pod 자동 정지.
#   cd /root/work/forensic-test && setsid nohup bash scripts/run_detect.sh > /dev/null 2>&1 < /dev/null &
# 로그·결과는 처음부터 /workspace(영구 볼륨)에 쓴다. 컨테이너 디스크는 정지 후 초기화될 수 있다.
set -uo pipefail
VOL=/root/work; export HF_HOME="$VOL/hf-cache"; RUN="${RUN:-qwen14b-judge-det}"; MODULE="${MODULE:-experiments.detect_eval}"
OUT=/workspace/results/$RUN; mkdir -p "$OUT"; exec > >(tee -a "$OUT/det.log") 2>&1
echo "START $(date) $(git rev-parse --short HEAD)"
DEADLINE=$(( $(date +%s) + ${MAX_MIN:-150}*60 ))
stop_pod() { cp -r results/"$RUN"/. "$OUT"/ 2>/dev/null; cp "$VOL"/vllm14b.log "$OUT"/ 2>/dev/null
             echo "STOPPING $(date)"; sync; runpodctl stop pod "$RUNPOD_POD_ID"; }
( while sleep 60; do [ "$(date +%s)" -gt "$DEADLINE" ] && { echo DEADLINE; stop_pod; }; done ) & disown
[ -x "$VOL/venv/bin/python" ] || python3 -m venv "$VOL/venv"
source "$VOL/venv/bin/activate"
pip install -q -r requirements.txt vllm sentence-transformers
nohup python -m vllm.entrypoints.openai.api_server --model Qwen/Qwen2.5-14B-Instruct --port 8100 --seed 0 \
  --max-model-len 8192 --gpu-memory-utilization 0.80 > "$VOL/vllm14b.log" 2>&1 &
until curl -sf localhost:8100/v1/models | grep -q Qwen2.5-14B; do  # 8001은 RunPod nginx가 점유
  pgrep -f "port 8100" >/dev/null || { echo "VLLM DIED"; tail -40 "$VOL/vllm14b.log"; stop_pod; exit 1; }; sleep 10; done
echo "VLLM READY $(date)"
export JUDGE_BACKEND=vllm JUDGE_BASE_URL=http://localhost:8100/v1 JUDGE_MODEL=Qwen/Qwen2.5-14B-Instruct EMBED=BAAI/bge-m3
python -m "$MODULE" --run "$RUN-smoke" --workers 8 --limit 3 --judge-repeat 1 \
  || { echo "SMOKE FAILED"; cp -r results/"$RUN-smoke" "$OUT"/ 2>/dev/null; stop_pod; exit 1; }
echo "SMOKE OK $(date)"; cp -r results/"$RUN-smoke" "$OUT"/
python -m "$MODULE" --run "$RUN" --workers 16 --judge-repeat 3 || echo "DETECT FAILED rc=$?"
echo "DETDONE $(date)"; stop_pod
