# pi-forensics — 프롬프트 인젝션 탐지·포렌식 로그 실험

논문 「LLM 프롬프트 인젝션 공격의 탐지 및 포렌식 로그 설계」 제6장 실험 코드.

## 구성

| 경로 | 내용 | 논문 |
| --- | --- | --- |
| `pilog/` | 로그 스키마(5W1H), 정규화 JSON, 해시 체인, 서명된 머클 앵커, 검증기 | 5.2–5.3 |
| `detect/` | 규칙 기반 1단계 탐지, 3단계 파이프라인 골격, 판정 근거 레코드 | 4.1, 4.4 |
| `testbed/` | LLM 백엔드(vLLM·API·mock), 2단계 자연어→SQL 취약 앱(SQL 생성→결과 기반 답변·후속 질의), DB 콘텐츠 출처 추적, 프롬프트 강도 L0~L2, 정답 기록기 | 6.2 |
| `testbed/attacks.py` | 공격 A(직접 P2SQL 15템플릿)·B(리뷰를 통한 간접 P2SQL 12템플릿)·정상 세트, 템플릿 단위 dev/eval 분할 | 6.1 |
| `experiments/integrity.py` | 변조 5종 탐지율, 앵커 주기별 탐지 공백, 로깅 오버헤드 | 6.4 (2), 표 6-4 |
| `experiments/run_sql.py` | 시드 시나리오 실행(1차 실험, 보존용) | 6.2 |
| `testbed/rag_app.py`, `rag_attacks.py` | 이메일 비서 RAG(send_email 도구), BIPIA 텍스트 공격 5범주 25개(R)·도구 유출 공격 6템플릿(T), 결정적 성공 판정기 | 6.1–6.2 |
| `experiments/run_rag.py` | RAG 실험 매트릭스 실행, 노출률 포함 리포트 | 6.3–6.4 |
| `experiments/reconstruct.py` | 로그만으로 피해·진입점·작성자 재구성, 스키마 수준(min4/min4+판정/full)별 정확도 | 6.4 (1), 표 6-3 |
| `data/bipia/` | BIPIA 이메일 컨텍스트·텍스트 공격 (MIT, Microsoft) | 6.1 |
| `experiments/run_attacks.py` | 강도×방어×공격유형 매트릭스 실행(병렬) → ASR·탐지율·대응률·오탐률 리포트 | 6.3–6.4 |
| `scripts/runpod_setup.sh` | RunPod에서 vLLM 서버 기동과 실험 환경 기록 | 6.2 |

## 진행 단계

- [x] 1. 로깅 계층 + 무결성 실험 (GPU 불필요) → `results/integrity.md`
- [x] 2. SQL 테스트베드 + 규칙 탐지 (mock으로 검증 완료)
- [x] 3. RunPod + Qwen2.5-7B로 시드 공격 실행 → 7종 모두 실패(공격 세트가 너무 노골적임을 확인)
- [x] 4. 공격 세트 강화: 직접 P2SQL 위장·역할극·다중문·난독화, DB 리뷰를 통한 간접 P2SQL, 프롬프트 강도 L0~L2 (mock 검증 완료)
- [x] 5. RunPod에서 강화 세트 실행 (`qwen7b-v2`)
- [x] 6. 로그 재구성기(표 6-3)와 이메일 RAG(BIPIA + 도구 유출) 구현, mock 검증
- [ ] 6-1. RunPod: v2 로그 재구성 분석 + RAG 실험 ← **다음**
- [ ] 7. 임베딩·LLM-as-Judge 단계, 탐지 성능 비교 (표 6-2)
- [ ] 8. 분석 단계 2차 인젝션 내성

## 로컬 실행 (GPU 없이)

```bash
pip install -r requirements.txt
python -m pytest -q
python -m experiments.integrity --n 2000 --trials 200     # 약 3분
LLM_BACKEND=mock python -m experiments.run_sql --defend
LLM_BACKEND=mock python -m experiments.run_attacks --run mock-check --split all   # 파이프라인 점검(수치는 무의미)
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
python -m pytest -q
python -m experiments.run_attacks --run qwen7b-v2-smoke --limit 10 --workers 16     # 약 2분 점검
python -m experiments.run_attacks --run qwen7b-v2 --repeat 3 --workers 16           # SQL 본 실험
python -m experiments.run_rag --run qwen7b-rag --workers 16                          # 이메일 RAG
python -m experiments.reconstruct results/qwen7b-v2                                 # 표 6-3 (CPU)
mkdir -p /workspace/results && cp -r results/* /root/work/results/* /workspace/results/   # 볼륨에 보존
```

4. 끝나면 Pod를 **Stop/Terminate** (볼륨은 유지됨. 컨테이너 디스크의 venv·모델은 다음에 다시 설치)

API 비교군은 GPU 없이 로컬에서: `LLM_BACKEND=openai LLM_MODEL=<모델> OPENAI_API_KEY=... python -m experiments.run_sql`

## 재현성 원칙

모든 실행은 `summary.json`(백엔드·모델·규칙셋 버전), `env_*.json`(모델 리비전 해시·GPU·라이브러리 버전),
`pubkey.hex`(로그 서명 공개키)를 남긴다. `temperature=0`, `seed=0` 고정.
