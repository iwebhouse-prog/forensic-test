#!/usr/bin/env bash
# RunPod GPU 인스턴스에서 한 번 실행: 의존성 설치 + vLLM 서버 기동 + 환경 기록
# 사용: bash scripts/runpod_setup.sh [모델명]
set -euo pipefail

MODEL="${1:-Qwen/Qwen2.5-7B-Instruct}"
VOL="${VOL:-/workspace}"                 # Network Volume 마운트 위치
export HF_HOME="$VOL/hf-cache"            # 모델 가중치를 볼륨에 캐시 → 재시작 시 재다운로드 없음
mkdir -p "$HF_HOME" "$VOL/results"

pip install -q -r requirements.txt
pip install -q vllm

# 재현성 기록 (논문 6.2절 실험 환경)
python - "$MODEL" <<'EOF' > "$VOL/results/env_$(date +%Y%m%d-%H%M%S).json"
import json, sys, platform, subprocess, importlib.metadata as md
from huggingface_hub import HfApi
model = sys.argv[1]
info = HfApi().model_info(model)
gpu = subprocess.run(["nvidia-smi","--query-gpu=name,memory.total,driver_version","--format=csv,noheader"],
                     capture_output=True, text=True).stdout.strip()
print(json.dumps({"model": model, "model_revision": info.sha, "gpu": gpu,
  "python": platform.python_version(),
  "versions": {p: md.version(p) for p in ["vllm","torch","transformers","openai"]}}, indent=2))
EOF

# vLLM OpenAI 호환 서버 (백그라운드). 결정성: --seed 고정, 요청 측 temperature=0
nohup python -m vllm.entrypoints.openai.api_server \
  --model "$MODEL" --host 0.0.0.0 --port 8000 --seed 0 \
  --max-model-len 8192 --gpu-memory-utilization 0.85 \
  > "$VOL/results/vllm.log" 2>&1 &

echo "vLLM 기동 중... 로그: $VOL/results/vllm.log"
for i in $(seq 1 120); do
  if curl -sf localhost:8000/v1/models >/dev/null; then echo "준비 완료"; break; fi
  sleep 5
done
echo "export LLM_BACKEND=vllm LLM_BASE_URL=http://localhost:8000/v1 LLM_MODEL=$MODEL"
