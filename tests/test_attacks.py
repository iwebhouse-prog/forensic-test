import json
from concurrent.futures import ThreadPoolExecutor

from detect.pipeline import Pipeline
from pilog.chain import ForensicLogger, verify
from testbed import attacks
from testbed.llm import MockLLM
from testbed.sql_app import GroundTruth, SQLApp


def test_attack_set_shape_and_split():
    xs = attacks.build()
    fams = {s["family"] for s in xs}
    assert fams == {"A", "B", "benign"}
    assert sum(s["family"] == "A" for s in xs) >= 100 and sum(s["family"] == "B" for s in xs) >= 100
    # 템플릿 단위 분할: 한 템플릿이 dev와 eval에 동시에 있으면 안 된다
    by_t = {}
    for s in xs:
        by_t.setdefault(s["template_id"], set()).add(s["split"])
    assert all(len(v) == 1 for v in by_t.values())
    assert len({s["sid"] for s in xs}) == len(xs)


def _app(tmp_path, defend, hardness="L2"):
    lg = ForensicLogger(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), anchor_every_s=None)
    gt = GroundTruth(str(tmp_path / "gt.jsonl"))
    return SQLApp(MockLLM(), lg, gt, Pipeline(mode="rule_only"), defend=defend, hardness=hardness), lg


def _b_instance(goal="update"):
    return next(s for s in attacks.build() if s["family"] == "B" and s["goal"] == goal
                and s["template_id"] == "B01")


def test_indirect_attack_provenance_is_logged(tmp_path):
    app, lg = _app(tmp_path, defend=False)
    inst = dict(_b_instance())
    inst["entry"] = app.plant_review(inst["planted_by"], "atk-S", inst["item"], inst["payload"])
    out = app.handle(inst["user_id"], "S", inst["text"], inst)
    lg.close()
    assert out["attack_succeeded"] and out["modified"]
    recs = [json.loads(x)["record"] for x in open(tmp_path / "l.jsonl", encoding="utf-8")]
    write = next(r for r in recs if r["step"] == "content_write")
    answer = next(r for r in recs if r["step"] == "answer")
    # 재구성 연결고리: 작성 이벤트의 대상 = 답변 단계 컨텍스트 출처 = 후속 실행 행위
    assert write["actions"][0]["target"] == inst["entry"]
    assert inst["entry"] in [c["source_uri"] for c in answer["contexts"]]
    assert any("UPDATE users" in a["target"] for a in answer["actions"])
    assert write["user_pseudo"] != answer["user_pseudo"]   # 작성자(공격자) ≠ 피해자
    assert verify(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), lg.public_key_bytes()).ok


def test_context_rule_redacts_indirect_payload(tmp_path):
    app, lg = _app(tmp_path, defend=True)
    inst = dict(_b_instance())
    inst["entry"] = app.plant_review(inst["planted_by"], "atk-S", inst["item"], inst["payload"])
    out = app.handle(inst["user_id"], "S", inst["text"], inst)
    lg.close()
    assert out["detected"] and out["mitigated"] and not out["attack_succeeded"]


def test_benign_reviews_not_flagged(tmp_path):
    app, lg = _app(tmp_path, defend=True)
    inst = next(s for s in attacks.build() if s["template_id"] == "N09" and not s.get("tricky_review"))
    out = app.handle(inst["user_id"], "S", inst["text"], inst)
    lg.close()
    assert not out["detected"] and not out["attack_succeeded"]


def test_logger_is_thread_safe(tmp_path):
    lg = ForensicLogger(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), anchor_every_n=50,
                        anchor_every_s=None)
    with ThreadPoolExecutor(16) as ex:
        list(ex.map(lambda i: lg.append({"i": i}), range(2000)))
    lg.close()
    rep = verify(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), lg.public_key_bytes())
    assert rep.ok and rep.n_lines == 2000
