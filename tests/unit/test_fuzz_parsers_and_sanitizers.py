"""Property-based fuzzing for policy analyzer, HCL2 parser, and sanitizers."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cloudsentinel.core.models import Confidence
from cloudsentinel.core.sanitizers import (
    redact_sensitive_text,
    sanitize_hcl_string,
    sanitize_terminal_text,
    sanitize_tf_identifier,
)
from cloudsentinel.iac.models import IacIndexResult
from cloudsentinel.iac.parser import TerraformRepoParser
from cloudsentinel.providers.aws.policy_analyzer import PolicyAnalysisResult, analyze_bucket_policy

_JSON_VALUE: st.SearchStrategy[Any] = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=40),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=20), children, max_size=4)
    ),
    max_leaves=15,
)


@given(raw=st.text(max_size=300))
@settings(max_examples=75, deadline=None)
def test_fuzz_policy_analyzer_arbitrary_strings(raw: str) -> None:
    res = analyze_bucket_policy(raw)
    assert isinstance(res, PolicyAnalysisResult)
    assert res.confidence in {None, Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW}


@given(doc=_JSON_VALUE)
@settings(max_examples=75, deadline=None)
def test_fuzz_policy_analyzer_arbitrary_json_structures(doc: Any) -> None:
    res = analyze_bucket_policy(json.dumps(doc))
    assert isinstance(res, PolicyAnalysisResult)
    assert res.confidence in {None, Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW}


@given(
    hcl_body=st.text(
        alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters=("\x00",)),
        max_size=300,
    )
)
@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_fuzz_terraform_repo_parser_never_crashes(hcl_body: str) -> None:
    parser = TerraformRepoParser()
    with tempfile.TemporaryDirectory() as tmp:
        tf_file = Path(tmp) / "fuzz.tf"
        tf_file.write_text(hcl_body, encoding="utf-8")
        res = parser.parse_repo(Path(tmp))
        assert isinstance(res, IacIndexResult)
        assert res.files_scanned == 1


@given(text=st.text(max_size=200))
@settings(max_examples=100, deadline=None)
def test_fuzz_sanitizers_preserve_security_invariants(text: str) -> None:
    hcl_safe = sanitize_hcl_string(text)
    assert "\r" not in hcl_safe
    assert "\n" not in hcl_safe
    assert "\x00" not in hcl_safe
    # Every ${ or %{ must be escaped as $${ or %%{
    idx = 0
    while True:
        pos = hcl_safe.find("${", idx)
        if pos == -1:
            break
        assert pos > 0 and hcl_safe[pos - 1] == "$"
        idx = pos + 2

    ident = sanitize_tf_identifier(text)
    assert 1 <= len(ident) <= 64
    assert not ident[0].isdigit()

    term = sanitize_terminal_text(text)
    assert "\r" not in term
    assert "\n" not in term
    assert "\x1b[" not in term


@given(
    acct=st.from_regex(r"[0-9]{12}", fullmatch=True),
    key_suffix=st.from_regex(r"[A-Z0-9]{16}", fullmatch=True),
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz _=", max_size=15),
)
@settings(max_examples=60, deadline=None)
def test_fuzz_redact_sensitive_text_masks_accounts_and_keys(
    acct: str,
    key_suffix: str,
    prefix: str,
) -> None:
    raw = f"{prefix}{acct} AKIA{key_suffix}"
    redacted = redact_sensitive_text(raw)
    assert acct not in redacted
    assert f"AKIA{key_suffix}" not in redacted
    assert f"********{acct[-4:]}" in redacted
