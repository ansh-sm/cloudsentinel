"""Offline Helm and Kustomize local manifest renderers (zero network calls)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from cloudsentinel.core.models import EvaluationIssue, EvaluationReason
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

_MAX_RENDERED_BYTES = 4 * 1024 * 1024  # 4 MiB rendered YAML cap
_DEFAULT_TIMEOUT_S = 30
_KUSTOMIZE_FILES = frozenset({"kustomization.yaml", "kustomization.yml", "Kustomization"})
_REMOTE_REF_RE = re.compile(r"(?:^https?://|^oci://|^git::|^ssh://|^github\.com/|\?ref=)", re.I)
_KUSTOMIZE_PATH_KEYS = (
    "resources",
    "bases",
    "components",
    "patches",
    "patchesStrategicMerge",
    "patchesJson6902",
    "crds",
    "configurations",
)
_KUSTOMIZE_PLUGIN_KEYS = ("generators", "transformers", "exec")


@dataclass(frozen=True)
class CommandOutput:
    """Captured result from an offline manifest renderer CLI invocation."""

    returncode: int
    stdout: str
    stderr: str = ""


CommandRunner = Callable[[Sequence[str], Path, int], CommandOutput]


@dataclass(frozen=True)
class RenderedManifest:
    """Rendered multi-document YAML output from a local Helm or Kustomize directory."""

    source_label: str
    yaml_text: str


@dataclass(frozen=True)
class RenderOutcome:
    """Result of attempting to render a local Helm chart or Kustomize overlay."""

    rendered: tuple[RenderedManifest, ...] = ()
    issues: tuple[EvaluationIssue, ...] = ()


def is_helm_chart_dir(filenames: Sequence[str]) -> bool:
    """Return True when a directory contains a local Helm ``Chart.yaml``."""
    return "Chart.yaml" in filenames


def is_kustomize_dir(filenames: Sequence[str]) -> bool:
    """Return True when a directory contains a local Kustomization file."""
    return any(name in _KUSTOMIZE_FILES for name in filenames)


def _sanitize_release_name(raw_name: str) -> str:
    """Sanitize chart directory name so it can never be parsed as a CLI flag."""
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw_name.lower()).strip("-")
    if not cleaned:
        return "cloudsentinel-release"
    return cleaned[:53].rstrip("-") or "cloudsentinel-release"


def _default_command_runner(argv: Sequence[str], cwd: Path, timeout_s: int) -> CommandOutput:
    completed = subprocess.run(  # noqa: S603
        list(argv),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
        timeout=timeout_s,
    )
    return CommandOutput(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _validate_local_dir(
    target_dir: Path, base_dir: Path, collector_name: str
) -> EvaluationIssue | None:
    rel = target_dir.relative_to(base_dir).as_posix() or "."
    try:
        resolved = target_dir.resolve(strict=True)
    except OSError as exc:
        return EvaluationIssue(
            collector=collector_name,
            reason=EvaluationReason.API_ERROR,
            message=f"Broken directory {rel}: {redact_sensitive_text(str(exc))}",
        )
    if not resolved.is_relative_to(base_dir.resolve()):
        return EvaluationIssue(
            collector=collector_name,
            reason=EvaluationReason.ACCESS_DENIED,
            message=f"Refused symlink pointing outside manifest root: {rel}",
        )
    for dirpath, _dirnames, filenames in os.walk(resolved, followlinks=False):
        cur = Path(dirpath)
        for name in filenames:
            candidate = cur / name
            if candidate.is_symlink():
                try:
                    sym_target = candidate.resolve(strict=True)
                    if not sym_target.is_relative_to(resolved):
                        return EvaluationIssue(
                            collector=collector_name,
                            reason=EvaluationReason.ACCESS_DENIED,
                            message=f"Refused symlink inside {rel} escaping directory: {name}",
                        )
                except OSError as exc:
                    return EvaluationIssue(
                        collector=collector_name,
                        reason=EvaluationReason.API_ERROR,
                        message=f"Broken symlink in {rel}: {redact_sensitive_text(str(exc))}",
                    )
    return None


def _validate_helm_chart(chart_dir: Path, base_dir: Path) -> EvaluationIssue | None:
    rel = chart_dir.relative_to(base_dir).as_posix() or "."
    chart_file = chart_dir / "Chart.yaml"
    try:
        data = yaml.safe_load(chart_file.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        return EvaluationIssue(
            collector="kubernetes.helm",
            reason=EvaluationReason.API_ERROR,
            message=f"Invalid Chart.yaml in {rel}: {redact_sensitive_text(str(exc))}",
        )
    if isinstance(data, dict):
        deps = data.get("dependencies")
        if isinstance(deps, list):
            for dep in deps:
                if not isinstance(dep, dict):
                    continue
                repo = str(dep.get("repository", "")).strip()
                if repo and (_REMOTE_REF_RE.search(repo) or repo.startswith("@") or ".." in repo):
                    return EvaluationIssue(
                        collector="kubernetes.helm",
                        reason=EvaluationReason.ACCESS_DENIED,
                        message=(
                            f"Refused Helm chart ({rel}) with remote or escaping dependency "
                            "repository."
                        ),
                    )
    return None


def _extract_kustomize_refs(value: Any) -> list[str]:
    refs: list[str] = []
    if isinstance(value, str):
        refs.append(value.strip())
    elif isinstance(value, list):
        for item in value:
            refs.extend(_extract_kustomize_refs(item))
    elif isinstance(value, dict):
        for key in ("path", "paths", "files", "base"):
            if key in value:
                refs.extend(_extract_kustomize_refs(value[key]))
    return refs


def _validate_kustomize_dir(kustomize_dir: Path, base_dir: Path) -> EvaluationIssue | None:
    rel = kustomize_dir.relative_to(base_dir).as_posix() or "."
    kfile = next(
        (
            kustomize_dir / name
            for name in sorted(_KUSTOMIZE_FILES)
            if (kustomize_dir / name).exists()
        ),
        None,
    )
    if kfile is None:
        return None
    try:
        data = yaml.safe_load(kfile.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        return EvaluationIssue(
            collector="kubernetes.kustomize",
            reason=EvaluationReason.API_ERROR,
            message=f"Invalid kustomization file in {rel}: {redact_sensitive_text(str(exc))}",
        )
    if not isinstance(data, dict):
        return None

    for key in _KUSTOMIZE_PLUGIN_KEYS:
        if data.get(key):
            return EvaluationIssue(
                collector="kubernetes.kustomize",
                reason=EvaluationReason.ACCESS_DENIED,
                message=f"Refused Kustomize overlay ({rel}) with plugin/exec key '{key}'.",
            )

    kdir_resolved = kustomize_dir.resolve()
    for key in _KUSTOMIZE_PATH_KEYS:
        for ref in _extract_kustomize_refs(data.get(key)):
            if not ref:
                continue
            if _REMOTE_REF_RE.search(ref):
                return EvaluationIssue(
                    collector="kubernetes.kustomize",
                    reason=EvaluationReason.ACCESS_DENIED,
                    message=f"Refused Kustomize overlay ({rel}) with remote reference in '{key}'.",
                )
            ref_path = Path(ref)
            if ref_path.is_absolute() or not (kdir_resolved / ref_path).resolve().is_relative_to(
                kdir_resolved
            ):
                return EvaluationIssue(
                    collector="kubernetes.kustomize",
                    reason=EvaluationReason.ACCESS_DENIED,
                    message=(f"Refused Kustomize overlay ({rel}) with path escape in '{key}'."),
                )
    return None


def _run_renderer(
    *,
    argv: Sequence[str],
    target_dir: Path,
    base_dir: Path,
    collector_name: str,
    source_suffix: str,
    command_runner: CommandRunner | None,
    timeout_s: int,
) -> RenderOutcome:
    rel = target_dir.relative_to(base_dir).as_posix() or "."
    label = f"{rel} ({source_suffix})" if rel != "." else source_suffix
    runner = command_runner or _default_command_runner

    try:
        output = runner(argv, target_dir, timeout_s)
    except subprocess.TimeoutExpired:
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector=collector_name,
                    reason=EvaluationReason.API_ERROR,
                    message=f"Offline renderer timed out after {timeout_s}s for {rel}.",
                ),
            )
        )
    except OSError as exc:
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector=collector_name,
                    reason=EvaluationReason.API_ERROR,
                    message=(
                        f"Failed to invoke renderer for {rel}: "
                        f"{redact_sensitive_text(sanitize_terminal_text(str(exc)))}"
                    ),
                ),
            )
        )

    if output.returncode != 0:
        err = redact_sensitive_text(sanitize_terminal_text(output.stderr.strip()))
        detail = err[:240] if err else f"exit code {output.returncode}"
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector=collector_name,
                    reason=EvaluationReason.API_ERROR,
                    message=f"Offline renderer failed for {rel}: {detail}",
                ),
            )
        )

    if len(output.stdout.encode("utf-8")) > _MAX_RENDERED_BYTES:
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector=collector_name,
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=f"Rendered YAML exceeds {_MAX_RENDERED_BYTES} bytes for {rel}.",
                ),
            )
        )

    return RenderOutcome(rendered=(RenderedManifest(source_label=label, yaml_text=output.stdout),))


def render_helm_chart(
    chart_dir: Path,
    base_dir: Path,
    *,
    command_runner: CommandRunner | None = None,
    which: Callable[[str], str | None] = shutil.which,
    timeout_s: int = _DEFAULT_TIMEOUT_S,
) -> RenderOutcome:
    """Render a local Helm chart directory offline via ``helm template --dry-run=client``."""
    dir_issue = _validate_local_dir(chart_dir, base_dir, "kubernetes.helm")
    if dir_issue is not None:
        return RenderOutcome(issues=(dir_issue,))

    chart_issue = _validate_helm_chart(chart_dir, base_dir)
    if chart_issue is not None:
        return RenderOutcome(issues=(chart_issue,))

    rel = chart_dir.relative_to(base_dir).as_posix() or "."
    helm_bin = which("helm")
    if not helm_bin:
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector="kubernetes.helm",
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=f"Found Helm chart ({rel}) but 'helm' CLI is not installed locally.",
                ),
            )
        )

    release_name = _sanitize_release_name(chart_dir.name)
    return _run_renderer(
        argv=(helm_bin, "template", release_name, ".", "--dry-run=client"),
        target_dir=chart_dir,
        base_dir=base_dir,
        collector_name="kubernetes.helm",
        source_suffix="helm template",
        command_runner=command_runner,
        timeout_s=timeout_s,
    )


def render_kustomize_dir(
    kustomize_dir: Path,
    base_dir: Path,
    *,
    command_runner: CommandRunner | None = None,
    which: Callable[[str], str | None] = shutil.which,
    timeout_s: int = _DEFAULT_TIMEOUT_S,
) -> RenderOutcome:
    """Render a local Kustomize overlay offline with plugins/exec/network disabled."""
    dir_issue = _validate_local_dir(kustomize_dir, base_dir, "kubernetes.kustomize")
    if dir_issue is not None:
        return RenderOutcome(issues=(dir_issue,))

    k_issue = _validate_kustomize_dir(kustomize_dir, base_dir)
    if k_issue is not None:
        return RenderOutcome(issues=(k_issue,))

    rel = kustomize_dir.relative_to(base_dir).as_posix() or "."
    kustomize_bin = which("kustomize")
    if kustomize_bin:
        argv: tuple[str, ...] = (
            kustomize_bin,
            "build",
            "--load-restrictor=LoadRestrictionsRootOnly",
            ".",
        )
    else:
        kubectl_bin = which("kubectl")
        if not kubectl_bin:
            return RenderOutcome(
                issues=(
                    EvaluationIssue(
                        collector="kubernetes.kustomize",
                        reason=EvaluationReason.NOT_SUPPORTED,
                        message=(
                            f"Found Kustomize overlay ({rel}) but neither 'kustomize' "
                            "nor 'kubectl' CLI is installed locally."
                        ),
                    ),
                )
            )
        argv = (kubectl_bin, "kustomize", "--load-restrictor=LoadRestrictionsRootOnly", ".")

    return _run_renderer(
        argv=argv,
        target_dir=kustomize_dir,
        base_dir=base_dir,
        collector_name="kubernetes.kustomize",
        source_suffix="kustomize build",
        command_runner=command_runner,
        timeout_s=timeout_s,
    )
