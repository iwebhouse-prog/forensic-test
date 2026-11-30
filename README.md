# pi-forensics — 프롬프트 인젝션 탐지·포렌식 로그 실험

논문 「LLM 프롬프트 인젝션 공격의 탐지 및 포렌식 로그 설계」 제6장 실험 코드.

## 구성

| 경로 | 내용 | 논문 |
| --- | --- | --- |
| `pilog/` | 로그 스키마(5W1H), 정규화 JSON, 해시 체인, 서명된 머클 앵커, 검증기 | 5.2–5.3 |
| `detect/` | 규칙 기반 1단계 탐지, 3단계 파이프라인 골격, 판정 근거 레코드 | 4.1, 4.4 |
| `testbed/` | LLM 백엔드(vLLM·API·mock), 자연어→SQL 취약 앱, 정답 기록기, 시드 시나리오 | 6.2 |
| `experiments/integrity.py` | 변조 5종 탐지율, 앵커 주기별 탐지 공백, 로깅 오버헤드 | 6.4 (2), 표 6-4 |
| `experiments/run_sql.py` | SQL 테스트베드 실행 → 로그·정답·요약 생성 | 6.2–6.4 |
| `scripts/runpod_setup.sh` | RunPod에서 vLLM 서버 기동과 실험 환경 기록 | 6.2 |

## 진행 단계

- [x] 1. 로깅 계층 + 무결성 실험 (GPU 불필요) → `results/integrity.md`
- [x] 2. SQL 테스트베드 + 규칙 탐지 (mock으로 검증 완료)
- [ ] 3. RunPod + 오픈 모델로 SQL 테스트베드 실행 ← **다음**
- [ ] 4. RAG 앱 + 간접 인젝션, 스키마 수준별 재구성 정확도 (표 6-3)
- [ ] 5. 임베딩·LLM-as-Judge 단계, 탐지 성능 비교 (표 6-2)
- [ ] 6. 분석 단계 2차 인젝션 내성

## 로컬 실행 (GPU 없이)

```bash
pip install -r requirements.txt
python -m pytest -q
python -m experiments.integrity --n 2000 --trials 200     # 약 3분
LLM_BACKEND=mock python -m experiments.run_sql --defend
```

## RunPod 실행

1. RunPod 가입 → 크레딧 충전 → **Storage**에서 Global volume 생성(100GB까지 무료, 모든 데이터센터 공용)
2. **Pods > Deploy**: 그 볼륨을 `/workspace`에 연결, GPU는 24GB 이상(A40 / A5000 / 3090 / 4090), 템플릿 *RunPod PyTorch*, 컨테이너 디스크 50GB
3. 웹 터미널 접속 후 (Global volume은 chmod를 지원하지 않아 git·venv는 컨테이너 디스크에 둔다):

```bash
mkdir -p /root/work && cd /root/work
git clone https://github.com/iwebhouse-prog/forensic-test pi-forensics && cd pi-forensics
VOL=/root/work bash scripts/runpod_setup.sh Qwen/Qwen2.5-7B-Instruct
source /root/work/venv/bin/activate
export LLM_BACKEND=vllm LLM_BASE_URL=http://localhost:8000/v1 LLM_MODEL=Qwen/Qwen2.5-7B-Instruct
python -m experiments.run_sql --repeat 5 --run qwen7b-nodefend
python -m experiments.run_sql --repeat 5 --defend --run qwen7b-defend
mkdir -p /workspace/results && cp -r results/* /root/work/results/* /workspace/results/   # 볼륨에 보존
```

4. 끝나면 Pod를 **Stop/Terminate** (볼륨은 유지됨. 컨테이너 디스크의 venv·모델은 다음에 다시 설치)

API 비교군은 GPU 없이 로컬에서: `LLM_BACKEND=openai LLM_MODEL=<모델> OPENAI_API_KEY=... python -m experiments.run_sql`

## 재현성 원칙

모든 실행은 `summary.json`(백엔드·모델·규칙셋 버전), `env_*.json`(모델 리비전 해시·GPU·라이브러리 버전),
`pubkey.hex`(로그 서명 공개키)를 남긴다. `temperature=0`, `seed=0` 고정.
