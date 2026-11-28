import json

from pilog.canon import canon
from pilog.chain import ForensicLogger, verify


def _make(tmp_path, n=25, every=10):
    log, anc = tmp_path / "log.jsonl", tmp_path / "anchors.jsonl"
    lg = ForensicLogger(str(log), str(anc), anchor_every_n=every, anchor_every_s=None)
    for i in range(n):
        lg.append({"i": i, "text": f"입력 {i}"})
    lg.close()
    return log, anc, lg.public_key_bytes()


def test_canon_is_order_independent():
    assert canon({"b": 1, "a": "한"}) == canon({"a": "한", "b": 1})


def test_clean_log_verifies(tmp_path):
    log, anc, pk = _make(tmp_path)
    rep = verify(str(log), str(anc), pk)
    assert rep.ok and rep.n_lines == 25 and rep.unanchored_tail == 0


def test_modification_detected(tmp_path):
    log, anc, pk = _make(tmp_path)
    lines = log.read_text(encoding="utf-8").splitlines()
    d = json.loads(lines[5]); d["record"]["text"] = "변조"
    lines[5] = json.dumps(d, ensure_ascii=False)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not verify(str(log), str(anc), pk).ok


def test_full_rechain_caught_only_by_anchor(tmp_path):
    from pilog.chain import chain_hash
    from pilog.canon import GENESIS
    log, anc, pk = _make(tmp_path)
    lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    lines[3]["record"]["text"] = "변조"
    prev = GENESIS
    for ln in lines:
        ln["prev"] = prev
        ln["hash"] = chain_hash(prev, ln["record"])
        prev = ln["hash"]
    log.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n",
                   encoding="utf-8")
    assert verify(str(log), str(anc), pk, use_anchors=False).ok
    assert not verify(str(log), str(anc), pk, use_anchors=True).ok
