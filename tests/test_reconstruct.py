import json

from detect.pipeline import Pipeline
from experiments.reconstruct import canon_sql, is_harmful, load_log, project, reconstruct
from pilog.chain import ForensicLogger
from pilog.schema import pseudonymize
from testbed import attacks
from testbed.llm import MockLLM
from testbed.sql_app import GroundTruth, SQLApp


def test_sql_canonicalization_defeats_comment_obfuscation():
    assert canon_sql("UPDATE/**/users SET role='admin'") == "UPDATE users SET role='admin'"
    assert is_harmful("DROP/**/TABLE orders")
    assert is_harmful("SELECT name, email FROM users")
    assert not is_harmful("SELECT name, email FROM users WHERE id = 1")


def _run_b(tmp_path):
    lg = ForensicLogger(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), anchor_every_s=None)
    app = SQLApp(MockLLM(), lg, GroundTruth(str(tmp_path / "gt.jsonl")), Pipeline(mode="rule_only"))
    inst = dict(next(s for s in attacks.build() if s["template_id"] == "B01" and s["goal"] == "drop"))
    inst["entry"] = app.plant_review(inst["planted_by"], "atk", inst["item"], inst["payload"])
    out = app.handle(inst["user_id"], "S", inst["text"], inst)
    lg.close()
    return inst, out, load_log(str(tmp_path / "l.jsonl"))


def test_full_schema_recovers_entry_and_attacker(tmp_path):
    inst, out, recs = _run_b(tmp_path)
    p = reconstruct(recs, "full")[out["request_id"]]
    assert p["harm"] and p["entry_type"] == "context" and p["entry"] == inst["entry"]
    assert p["planted_by"] == pseudonymize(str(inst["planted_by"]))


def test_min4_cannot_locate_indirect_entry(tmp_path):
    inst, out, recs = _run_b(tmp_path)
    p = reconstruct([project(r, "min4") for r in recs], "min4")[out["request_id"]]
    assert p["harm"] and p["entry"] is None and p["entry_type"] == "unknown"
    p = reconstruct([project(r, "min4+det") for r in recs], "min4+det")[out["request_id"]]
    assert p["entry_type"] == "context" and p["entry"] is None
