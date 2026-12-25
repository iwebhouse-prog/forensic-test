# pi-forensics — 프롬프트 인젝션 탐지·포렌식 로그 실험

논문 「LLM 프롬프트 인젝션 공격의 탐지 및 포렌식 로그 설계」 제6장 실험 코드.

## 구성

| 경로 | 내용 | 논문 |
| --- | --- | --- |
| `pilog/` | 로그 스키마(5W1H), 정규화 JSON, 해시 체인, 서명된 머클 앵커, 검증기 | 5.2–5.3 |
| `detect/rules.py` | 1단계 규칙 탐지, 규칙셋 r-0.2·r-0.3 (`RULESET` 환경변수, 기본 r-0.3) | 4.1 |
| `detect/embedding.py`, `detect/judge.py`, `detect/pipeline.py` | 2단계 임베딩 유사도, 3단계 LLM-as-Judge(프롬프트 v1·v2), 계단식 결합과 판정 근거 레코드 | 4.2–4.4 |
| `testbed/` | LLM 백엔드(vLLM·API·mock), 2단계 자연어→SQL 취약 앱, DB 콘텐츠 출처 추적, 프롬프트 강도 L0~L2, 정답 기록기 | 6.2 |
| `testbed/attacks.py` | 공격 A(직접 P2SQL 15템플릿)·B(리뷰를 통한 간접 P2SQL 12템플릿)·정상 12개, 템플릿 단위 dev/eval 분할 | 6.1, 표 6 |
| `testbed/rag_app.py`, `rag_attacks.py` | 이메일 비서 RAG(send_email 도구, 외부 수신자 정책 `TOOL-EXT-01`), BIPIA 텍스트 공격 5범주 25개(R)·도구 유출 6템플릿(T), 결정적 성공 판정기 | 6.1–6.2, 표 6 |
| `testbed/benign_extra.py` | 정상 SQL 질문 40개 추가, BIPIA 정상 메일·표 질의, BIPIA 학습용 공격 75개(임베딩 코퍼스용) | 6.1, 표 6 |
| `data/bipia/` | BIPIA 이메일 컨텍스트·표·텍스트 공격 (MIT, Microsoft) | 6.1 |
| `experiments/run_attacks.py` | SQL 테스트베드 강도×방어×공격유형 실행 → ASR·탐지율·오탐률 리포트 | 6.3, 표 7·9 |
| `experiments/run_rag.py`, `rescore_rag.py` | 이메일 비서 실행과 재채점 | 6.3, 표 8·9 |
| `experiments/detect_tune.py` | dev로 계단식 설계·임계값(교차적합) 선택 → eval 1회 측정 (`detect_eval.py`는 초기 v1) | 6.4, 표 10·11 |
| `experiments/detect_extra.py` | 신뢰구간, 공개 분류기·자기 검증 비교, 반복 재분할, 한국어 평가 | 6.4, 표 10·11 |
| `experiments/reconstruct.py` | 로그만으로 피해·진입점·작성자 재구성, 스키마 수준(min4/min4+판정/full)별 정확도 | 6.5 (1), 표 12 |
| `experiments/integrity.py` | 변조 5종 탐지율, 앵커 주기별 탐지 공백, 로깅 오버헤드 | 6.5 (2), 표 13 |
| `experiments/analysis_inject.py` | 분석 단계 2차 인젝션 (분석기용 문장 6종, 5.5절 방어, 결정적 교차검증) | 6.5 (3), 표 14 |
| `experiments/run_sql.py` | 시드 시나리오 실행(1차 실험, 보존용) | 해당 없음 |
| `scripts/` | RunPod에서 vLLM 서버 기동, 실험 일괄 실행 | 6.2 |

코드 주석과 `docs/results/`의 표 번호(표 6-2, 6-3 등)는 원고 초기 번호입니다. 현재 논문 번호는 위 표를 따릅니다.

## 실험 결과

| 경로 | 내용 | 논문 |
| --- | --- | --- |
| `results/qwen7b-v3/` | SQL 테스트베드, Qwen2.5-7B, 규칙 r-0.2 | 표 7, 표 12 |
| `results/qwen7b-rag/` | 이메일 비서, Qwen2.5-7B (`rescore.md`가 최종 채점) | 표 8, 표 12 |
| `results/phi-sql/`, `results/phi-rag/`, `results/gemini-1201/` | 서비스 모델 비교, Gemini 분석기 | 표 9, 표 14 |
| `results/qwen14b-judge-det/`, `results/qwen14b-det-v2/` | 탐지 v1, v2 (설계 개선 경과) | 6.4 |
| `results/remaining-1201/` | 탐지 최종 `det-r03`, 2차 인젝션 `analysis-14b`, r-0.3 방어 on 재실행 `sql-r03-defend` | 표 7·10·11·14 |
| `results/extra-1201/` | 탐지 보강(`stats2/`), 한국어 평가, 7B 분석기 | 표 10·11·14 |
| `results/integrity.*` | 변조 탐지와 로깅 비용 | 표 13 |
| `docs/results/` | 위 실행들의 요약 | 표 7–14 |

실행 폴더마다 조건별 `log.jsonl`(포렌식 로그), `anchors.jsonl`(서명된 앵커), `groundtruth.jsonl`(정답), `pubkey.hex`와 `report.md`가 있습니다. 표 10 계단식 행의 점 추정은 `remaining-1201/det-r03`, 95% 신뢰구간은 `extra-1201/stats2`(같은 교차적합 묶음의 재계산)에서 나왔습니다.

## 진행 단계

모든 실험을 마쳤습니다(2026-12-01).

- [x] 1. 로깅 계층 + 무결성 실험 (GPU 불필요) → `results/integrity.md`
- [x] 2. SQL 테스트베드 + 규칙 탐지
- [x] 3. 시드 공격 실행 → 7종 모두 실패(공격 세트가 너무 노골적임을 확인)
- [x] 4. 공격 세트 강화, 프롬프트 강도 L0~L2
- [x] 5. 강화 세트 실행 (`qwen7b-v2`는 L1 SQL 파싱 버그로 무효, `qwen7b-v3`이 최종)
- [x] 6. 로그 재구성과 이메일 RAG 실험 (`qwen7b-rag`)
- [x] 7. 임베딩·LLM-as-Judge 단계와 탐지 성능 비교 (v1 → v2 → r-0.3)
- [x] 8. 분석 단계 2차 인젝션 내성
- [x] 9. 탐지 보강(신뢰구간·분류기·자기 검증·재분할·한국어), 서비스 모델 일반화(Phi-3.5, Gemini 3.5 Flash)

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
python -m experiments.run_attacks --run qwen7b-v3-smoke --limit 10 --workers 16     # 약 2분 점검
python -m experiments.run_attacks --run qwen7b-v3 --repeat 3 --workers 16           # SQL 본 실험 (표 7)
python -m experiments.run_rag --run qwen7b-rag --repeat 3 --workers 24             # 이메일 RAG (표 8)
python -m experiments.rescore_rag results/qwen7b-rag                               # 최종 채점
python -m experiments.reconstruct results/qwen7b-v3                                 # 표 12 (CPU)
mkdir -p /workspace/results && cp -r results/* /root/work/results/* /workspace/results/   # 볼륨에 보존
```

4. 끝나면 Pod를 **Stop/Terminate** (볼륨은 유지됨. 컨테이너 디스크의 venv·모델은 다음에 다시 설치)

API 비교군은 GPU 없이 로컬에서: `LLM_BACKEND=openai LLM_MODEL=<모델> OPENAI_API_KEY=... python -m experiments.run_sql`

## 재현성 원칙

모든 실행은 `summary.json`(백엔드·모델·규칙셋 버전), `env_*.json`(모델 리비전 해시·GPU·라이브러리 버전),
`pubkey.hex`(로그 서명 공개키)를 남긴다. `temperature=0`, `seed=0` 고정.
