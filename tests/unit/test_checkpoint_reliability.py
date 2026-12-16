from unittest.mock import MagicMock

import pytest

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import CollectionResult, EvaluationIssue, EvaluationReason
from cloudsentinel.scan_runner import (
    ScanCheckpoint,
    _hash_account,
    _save_checkpoint,
    _scope_fingerprint,
    run_aws_scan,
)


def test_checkpoint_scope_includes_account_and_endpoint():
    a = ScanScope(account_ids=("111111111111",))
    b = ScanScope(account_ids=("222222222222",))
    c = ScanScope(account_ids=("111111111111",), endpoint_url="http://localhost:9999")
    assert len({_scope_fingerprint(a), _scope_fingerprint(b), _scope_fingerprint(c)}) == 3
    assert _scope_fingerprint(a, ["222222222222"]) == _scope_fingerprint(b)


def test_failed_collection_is_retried_on_resume(tmp_path, monkeypatch):
    path = tmp_path / "checkpoint.json"
    scope = ScanScope(account_ids=("111111111111",), checkpoint_path=path)
    issue = EvaluationIssue(
        collector="aws.s3", reason=EvaluationReason.ACCESS_DENIED, message="denied"
    )
    collect = MagicMock(
        side_effect=[CollectionResult(evaluation_issues=(issue,)), CollectionResult()]
    )
    monkeypatch.setattr("cloudsentinel.scan_runner._collect_for_session", collect)
    factory = MagicMock(return_value=MagicMock())
    for _ in range(2):
        run_aws_scan(
            scope, session_manager=MagicMock(), account_session_factory=factory, checks_override=()
        )
    assert factory.call_count == 2
    saved = ScanCheckpoint.model_validate_json(path.read_text())
    assert saved.completed_account_hashes == (_hash_account("111111111111"),)


def test_checkpoint_replace_failure_preserves_existing_file(tmp_path, monkeypatch):
    path = tmp_path / "checkpoint.json"
    path.write_text("previous")
    checkpoint = ScanCheckpoint(scope_fingerprint="test")

    def fail_replace(*args):
        raise OSError("simulated failure")

    monkeypatch.setattr("cloudsentinel.scan_runner.os.replace", fail_replace)
    with pytest.raises(OSError):
        _save_checkpoint(path, checkpoint)
    assert path.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [path]


def test_empty_regions_rejected():
    with pytest.raises(ValueError):
        ScanScope(regions=())
