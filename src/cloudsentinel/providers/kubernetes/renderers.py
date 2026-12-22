"""Offline Helm and Kustomize local manifest renderers (zero network calls)."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from cloudsentinel.core.models import EvaluationIssue, EvaluationReason
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

_MAX_RENDERED_BYTES = 4 * 1024 * 1024  # 4 MiB rendered YAML cap
_DEFAULT_TIMEOUT_S = 30
_KUSTOMIZE_FILES = frozenset({"kustomization.yaml", "kustomization.yml", "Kustomization"})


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
    """Render a local Helm chart directory offline via ``helm template``."""
    dir_issue = _validate_local_dir(chart_dir, base_dir, "kubernetes.helm")
    if dir_issue is not None:
        return RenderOutcome(issues=(dir_issue,))

    rel = chart_dir.relative_to(base_dir).as_posix() or "."
    helm_bin = which("helm")
    if not helm_bin:
        return RenderOutcome(
            issues=(
                EvaluationIssue(
                    collector="kubernetes.helm",
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=(f"Found Helm chart ({rel}) but 'helm' CLI is not installed locally."),
                ),
            )
        )

    release_name = chart_dir.name or "cloudsentinel-release"
    return _run_renderer(
        argv=(helm_bin, "template", release_name, "."),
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
    """Render a local Kustomize overlay offline via ``kustomize build`` or ``kubectl kustomize``."""
    dir_issue = _validate_local_dir(kustomize_dir, base_dir, "kubernetes.kustomize")
    if dir_issue is not None:
        return RenderOutcome(issues=(dir_issue,))

    rel = kustomize_dir.relative_to(base_dir).as_posix() or "."
    kustomize_bin = which("kustomize")
    if kustomize_bin:
        argv: tuple[str, ...] = (kustomize_bin, "build", ".")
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
        argv = (kubectl_bin, "kustomize", ".")

    return _run_renderer(
        argv=argv,
        target_dir=kustomize_dir,
        base_dir=base_dir,
        collector_name="kubernetes.kustomize",
        source_suffix="kustomize build",
        command_runner=command_runner,
        timeout_s=timeout_s,
    )
