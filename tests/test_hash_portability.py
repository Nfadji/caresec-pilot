"""Hash comparisons must tolerate line endings and reject changed code."""
import hashlib
import pytest
from controller.decide import apply_hook_result
from scanners import verify_hooks
from scanners.run import compute_sha256


@pytest.mark.parametrize("old_crlf,new_crlf", [(False, True), (True, False)])
def test_controller_accepts_line_ending_only_change(tmp_path, monkeypatch, old_crlf, new_crlf):
    monkeypatch.setattr(verify_hooks, "REPO_ROOT", tmp_path)
    cases = tmp_path / "cases"
    cases.mkdir()
    lf = b"class A {\n  int value = 1;\n}\n"
    old = lf.replace(b"\n", b"\r\n") if old_crlf else lf
    current = lf.replace(b"\n", b"\r\n") if new_crlf else lf
    source = cases / "CASE_01.java"
    source.write_bytes(current)
    rec = {"case_id": "CASE_01", "source_hash": hashlib.sha256(old).hexdigest(),
           "source_available": False, "manifest_hash_match": "exact"}
    result = {"ok": True, "source_hash": compute_sha256(source), "line_range": "1-3"}
    updated, _ = apply_hook_result(rec, "fetch_code_slice", result)
    assert updated["source_available"] is True
    assert updated["manifest_hash_match"] != "mismatch"
    assert rec["source_available"] is False


@pytest.mark.parametrize("forged", [False, True])
def test_controller_rejects_changed_code_or_unbound_hook_hash(tmp_path, monkeypatch, forged):
    monkeypatch.setattr(verify_hooks, "REPO_ROOT", tmp_path)
    cases = tmp_path / "cases"
    cases.mkdir()
    original = b"class A {\n  int value = 1;\n}\n"
    source = cases / "CASE_01.java"
    source.write_bytes(original.replace(b"value = 1", b"value = 2"))
    rec = {"case_id": "CASE_01", "source_hash": hashlib.sha256(original).hexdigest(),
           "source_available": False, "manifest_hash_match": "exact"}
    reported = hashlib.sha256(original.replace(b"\n", b"\r\n")).hexdigest() if forged else compute_sha256(source)
    result = {"ok": True, "source_hash": reported, "line_range": "1-3"}
    updated, _ = apply_hook_result(rec, "fetch_code_slice", result)
    assert updated["manifest_hash_match"] == "mismatch"
    assert updated["source_available"] is False
