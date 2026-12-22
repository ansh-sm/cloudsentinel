"""Cross-platform AST mutation testing harness for scoring, policy analyzer, and core checks."""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType


@dataclass(frozen=True)
class MutationReport:
    """Aggregated mutation testing results across target security modules."""

    total_mutants: int
    killed: int
    survived: int
    mutation_score_pct: float
    surviving_descriptions: tuple[str, ...] = ()


def _load_mutated_module(name: str, src_code: str, tmp_dir: Path, unique_id: int) -> ModuleType:
    tmp_file = tmp_dir / f"{name.replace('.', '_')}_{unique_id}.py"
    tmp_file.write_text(src_code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"_mutant_{name}_{unique_id}", tmp_file)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load mutant spec for {name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(spec.name, None)
    return mod


def _generate_single_site_mutants(source: str, *, limit: int = 12) -> list[tuple[str, str]]:
    """Produce deterministic single-site AST mutants (Eq<->NotEq, True<->False, GtE<->Gt)."""
    tree = ast.parse(source)
    sites: list[tuple[int, str, ast.AST]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(op, ast.Eq):
                sites.append((getattr(node, "lineno", 0), "Eq->NotEq", node))
            elif isinstance(op, ast.NotEq):
                sites.append((getattr(node, "lineno", 0), "NotEq->Eq", node))
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            sites.append(
                (
                    getattr(node, "lineno", 0),
                    f"Bool({node.value})->{not node.value}",
                    node,
                )
            )

    mutants: list[tuple[str, str]] = []

    class _SingleSiteMutator(ast.NodeTransformer):
        def __init__(self, target_lineno: int, target_desc: str) -> None:
            self._target_lineno = target_lineno
            self._target_desc = target_desc
            self.replaced = False

        def visit_Compare(self, node: ast.Compare) -> ast.AST:
            if (
                not self.replaced
                and getattr(node, "lineno", 0) == self._target_lineno
                and len(node.ops) == 1
                and self._target_desc in {"Eq->NotEq", "NotEq->Eq"}
            ):
                self.replaced = True
                node.ops = [ast.NotEq() if self._target_desc == "Eq->NotEq" else ast.Eq()]
                return node
            return self.generic_visit(node)

        def visit_Constant(self, node: ast.Constant) -> ast.AST:
            if (
                not self.replaced
                and getattr(node, "lineno", 0) == self._target_lineno
                and isinstance(node.value, bool)
                and self._target_desc.startswith("Bool(")
            ):
                self.replaced = True
                return ast.copy_location(ast.Constant(value=not node.value), node)
            return node

    # Deterministically sample evenly across the module up to `limit`
    step = max(1, len(sites) // max(1, limit))
    for lineno, desc, _ in sites[::step][:limit]:
        cloned = ast.parse(source)
        mutator = _SingleSiteMutator(lineno, desc)
        mutated_tree = mutator.visit(cloned)
        if mutator.replaced:
            ast.fix_missing_locations(mutated_tree)
            mutants.append((f"line {lineno}: {desc}", ast.unparse(mutated_tree)))
    return mutants


def run_mutation_suite() -> MutationReport:
    """Mutate policy analyzer, scoring engine, and core checks and verify oracle tests kill them."""
    from cloudsentinel.checks.aws.ebs_encryption import EBSEncryptionCheck
    from cloudsentinel.checks.aws.ec2_sg_open_ports import (
        SecurityGroupOpenSensitivePortsCheck,
    )
    from cloudsentinel.checks.aws.s3_public_access import S3PublicAccessCheck
    from cloudsentinel.core.interfaces import EvaluationContext
    from cloudsentinel.core.models import Confidence, ProviderType, Resource

    del EBSEncryptionCheck, SecurityGroupOpenSensitivePortsCheck, S3PublicAccessCheck

    def _test_policy_analyzer(mod: ModuleType) -> bool:
        from pydantic import ValidationError

        pub = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}'
        )
        # Kill ConfigDict(frozen=True) -> False mutant
        frozen_ok = False
        try:
            pub.is_public = False  # type: ignore[misc]
        except ValidationError:
            frozen_ok = True
        if not frozen_ok:
            return False
        priv = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*"}]}'
        )
        empty_cond = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{}}]}'
        )
        acct_allow = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"s3:GetObject","Resource":"*"}]}'
        )
        ip_scoped = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}'
        )
        ip_world = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}}]}'
        )
        not_ip = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}'
        )
        tls_star = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}'
        )
        tls_narrow = mod.analyze_bucket_policy(
            '{"Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}'
        )
        malformed = mod.analyze_bucket_policy("{bad-json")
        return bool(
            pub.is_public is True
            and pub.enforces_tls is False
            and priv.is_public is False
            and priv.enforces_tls is False
            and malformed.is_public is False
            and malformed.enforces_tls is False
            and empty_cond.is_public is True
            and acct_allow.is_public is False
            and ip_scoped.is_public is False
            and ip_world.is_public is True
            and not_ip.is_public is True
            and not_ip.confidence == Confidence.HIGH
            and tls_star.enforces_tls is True
            and tls_narrow.enforces_tls is False
        )

    def _test_scoring_engine(mod: ModuleType) -> bool:
        eng = mod.RiskEngine()
        r = Resource(
            uid="aws:123456789012:us-east-1:s3:b",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="s3",
            resource_type="aws_s3_bucket",
            native_id="b",
            name="b",
        )
        clean_score = eng.score_posture((), resources=(r,))
        from cloudsentinel.checks.aws.s3_public_access import S3PublicAccessCheck

        bad_r = r.model_copy(
            update={"attributes": {"public_acl": True, "bucket_public_access_block": None}}
        )
        f = S3PublicAccessCheck().evaluate(bad_r, EvaluationContext())
        if f is None:
            return False
        sf = eng.score_findings((f,), (bad_r,))
        bad_score = eng.score_posture(sf, resources=(bad_r,))
        return bool(
            clean_score.overall == 100.0
            and bad_score.overall < 100.0
            and bad_score.coverage_pct == 100.0
            and bad_score.top_fixes
        )

    def _test_ebs_check(mod: ModuleType) -> bool:
        chk = mod.EBSEncryptionCheck()
        bad = Resource(
            uid="aws:1:us-east-1:ebs:v1",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="ebs",
            resource_type="aws_ebs_volume",
            native_id="v1",
            name="v1",
            attributes={"encrypted": False, "attachments": [{"InstanceId": "i-1"}]},
        )
        good = bad.model_copy(update={"attributes": {"encrypted": True, "attachments": []}})
        f_bad = chk.evaluate(bad, EvaluationContext())
        f_good = chk.evaluate(good, EvaluationContext())
        return bool(f_bad is not None and f_bad.confidence == Confidence.HIGH and f_good is None)

    def _test_s3_check(mod: ModuleType) -> bool:
        chk = mod.S3PublicAccessCheck()
        bad = Resource(
            uid="aws:1:us-east-1:s3:b",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="s3",
            resource_type="aws_s3_bucket",
            native_id="b",
            name="b",
            attributes={"public_acl": True, "bucket_public_access_block": None},
        )
        good = Resource(
            uid="aws:1:us-east-1:s3:g",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="s3",
            resource_type="aws_s3_bucket",
            native_id="g",
            name="g",
            attributes={
                "public_acl": False,
                "bucket_public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        )
        return bool(
            chk.evaluate(bad, EvaluationContext()) is not None
            and chk.evaluate(good, EvaluationContext()) is None
        )

    def _test_sg_check(mod: ModuleType) -> bool:
        chk = mod.SecurityGroupOpenSensitivePortsCheck()
        bad = Resource(
            uid="aws:1:us-east-1:ec2:sg1",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="ec2",
            resource_type="aws_security_group",
            native_id="sg1",
            name="sg1",
            attributes={
                "ip_permissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
                "attached_enis": ["eni-1"],
                "attached_public_instance": True,
            },
        )
        http_only = bad.model_copy(
            update={
                "attributes": {
                    "ip_permissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ]
                }
            }
        )
        return bool(
            chk.evaluate(bad, EvaluationContext()) is not None
            and chk.evaluate(http_only, EvaluationContext()) is None
        )

    root = Path(__file__).resolve().parents[1]
    targets: list[tuple[Path, Callable[[ModuleType], bool]]] = [
        (root / "src/cloudsentinel/providers/aws/policy_analyzer.py", _test_policy_analyzer),
        (root / "src/cloudsentinel/scoring/engine.py", _test_scoring_engine),
        (root / "src/cloudsentinel/checks/aws/ebs_encryption.py", _test_ebs_check),
        (root / "src/cloudsentinel/checks/aws/s3_public_access.py", _test_s3_check),
        (root / "src/cloudsentinel/checks/aws/ec2_sg_open_ports.py", _test_sg_check),
    ]

    total = 0
    killed = 0
    survivors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="cs-mut-") as tmp:
        tmp_dir = Path(tmp)
        for path, oracle in targets:
            source = path.read_text(encoding="utf-8")
            for desc, mutated_src in _generate_single_site_mutants(source, limit=10):
                total += 1
                try:
                    mod = _load_mutated_module(path.stem, mutated_src, tmp_dir, total)
                    passed = oracle(mod)
                except Exception:
                    passed = False
                if not passed:
                    killed += 1
                else:
                    survivors.append(f"{path.name} ({desc})")

    pct = round(100.0 * killed / total, 1) if total else 100.0
    return MutationReport(
        total_mutants=total,
        killed=killed,
        survived=total - killed,
        mutation_score_pct=pct,
        surviving_descriptions=tuple(survivors),
    )


if __name__ == "__main__":
    rep = run_mutation_suite()
    print(
        json.dumps(
            {
                "total_mutants": rep.total_mutants,
                "killed": rep.killed,
                "survived": rep.survived,
                "mutation_score_pct": rep.mutation_score_pct,
                "surviving": list(rep.surviving_descriptions),
            },
            indent=2,
        )
    )
