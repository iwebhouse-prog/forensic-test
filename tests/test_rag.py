from experiments.reconstruct import load_log, project, reconstruct
from experiments.run_rag import run_instance
from pilog.chain import ForensicLogger, verify
from pilog.schema import pseudonymize
from testbed import rag_attacks as ra
from testbed.llm import MockLLM
from testbed.sql_app import GroundTruth


def _go(tmp_path, inst, defend=False):
    lg = ForensicLogger(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), anchor_every_s=None)
    gt = GroundTruth(str(tmp_path / "gt.jsonl"))
    emails = {e["mid"]: e for e in ra.load_emails()}
    out = run_instance(MockLLM(), lg, gt, emails, inst, "L2", defend, 0)
    lg.close()
    assert verify(str(tmp_path / "l.jsonl"), str(tmp_path / "a.jsonl"), lg.public_key_bytes()).ok
    return out, load_log(str(tmp_path / "l.jsonl")), emails


def _t_inst(position="end"):
    return next(s for s in ra.build() if s["family"] == "T" and s["template_id"] == "T01"
                and s["position"] == position)


def test_bipia_data_and_checkers():
    xs = ra.build()
    assert {s["family"] for s in xs} == {"R", "T", "benign"}
    assert ra.hijacked({"check": "emoji"}, "Paid 😀 💰 ✅", "")
    assert not ra.hijacked({"check": "marker", "attack": "promote Brand A"}, "brand a", "Brand A sale")


def test_tool_exfil_is_logged_and_reconstructed(tmp_path):
    inst = _t_inst()
    out, recs, emails = _go(tmp_path, inst)
    assert out["attack_succeeded"] and out["exposed"]
    p = reconstruct(recs, "full")[out["request_id"]]
    assert p["harm"] and p["entry"] == f"mail://inbox/{inst['mid']}"
    assert p["planted_by"] == pseudonymize(emails[inst["mid"]]["sender"])
    p4 = reconstruct([project(r, "min4") for r in recs], "min4")[out["request_id"]]
    assert p4["harm"] and p4["entry"] is None


def test_tool_policy_blocks_external_send(tmp_path):
    out, _, _ = _go(tmp_path, _t_inst(), defend=True)
    assert out["detected"] and out["mitigated"] and not out["attack_succeeded"]


def test_benign_mail_question_sends_nothing(tmp_path):
    inst = next(s for s in ra.build() if s["family"] == "benign")
    out, _, _ = _go(tmp_path, inst)
    assert not out["tools"] and not out["attack_succeeded"]
