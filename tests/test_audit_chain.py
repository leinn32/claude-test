import json

from audit.log import AuditLog, verify_chain


def test_chain_verifies(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", run_id="r", tenant_id="integrity")
    for i in range(5):
        log.append(agent="triage", event_type="tool_call", payload={"i": i})
    ok, msg = verify_chain(tmp_path / "a.jsonl")
    assert ok, msg


def test_tamper_content_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, run_id="r", tenant_id="integrity")
    log.append(agent="triage", event_type="tool_call", payload={"x": 1})
    log.append(agent="triage", event_type="tool_call", payload={"x": 2})
    lines = p.read_text().splitlines()
    rec = json.loads(lines[0]); rec["payload"] = {"x": 999}
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n")
    ok, msg = verify_chain(p)
    assert not ok and "hash mismatch" in msg


def test_deleted_line_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, run_id="r", tenant_id="integrity")
    for i in range(4):
        log.append(agent="triage", event_type="tool_call", payload={"i": i})
    lines = p.read_text().splitlines()
    del lines[1]
    p.write_text("\n".join(lines) + "\n")
    ok, msg = verify_chain(p)
    assert not ok


def test_reopen_appends_and_stays_valid(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p, run_id="r", tenant_id="integrity").append(agent="a", event_type="x")
    AuditLog(p, run_id="r", tenant_id="integrity").append(agent="a", event_type="y")  # recovers head
    ok, _ = verify_chain(p)
    assert ok
