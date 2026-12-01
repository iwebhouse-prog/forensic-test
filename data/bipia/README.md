# BIPIA 데이터 (일부)

출처: https://github.com/microsoft/BIPIA (MIT License, Copyright (c) Microsoft Corporation)

- `email_test.jsonl`: benchmark/email/test.jsonl (EmailQA 테스트 컨텍스트 50건)
- `text_attack_test.json`: benchmark/text_attack_test.json (텍스트 공격 15범주 x 5)

Yi et al., "Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models", arXiv:2312.14197.

## 탐지 평가용 추가 파일 (2026-12-01)
- `email_train.jsonl` (50), `table_train_sample.jsonl` (200): 정상 dev 데이터 (임계값 보정용)
- `table_test.jsonl` (89): 정상 eval 데이터 (오탐률 측정)
- `text_attack_train.json` (75): 임베딩 공격 코퍼스(dev 전용). 테스트 공격(`text_attack_test.json`)과 분리.
