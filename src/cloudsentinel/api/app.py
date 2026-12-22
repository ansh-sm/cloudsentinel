"""Versioned FastAPI application (`/health`, `/v1/*`)."""

import os
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Annotated

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import HTMLResponse, PlainTextResponse

from cloudsentinel import __version__
from cloudsentinel.api.auth import build_auth_dependency
from cloudsentinel.api.schemas import (
    AttackPathsResponse,
    ComplianceResponse,
    FindingDetailResponse,
    FindingListResponse,
    HealthResponse,
    HistoryResponse,
    ScanJobResponse,
    ScoreResponse,
    TriggerScanRequest,
)
from cloudsentinel.compliance import normalize_framework_key
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    FindingStatus,
    ProviderType,
    RemediationFormat,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.integrations import render_prometheus_metrics
from cloudsentinel.remediation import (
    KubernetesRemediationGenerator,
    TerraformRemediationGenerator,
)
from cloudsentinel.reporting import DashboardReporter
from cloudsentinel.scan_runner import run_aws_scan, run_kubernetes_scan
from cloudsentinel.storage import SQLiteScanRepository

ScanRunnerFn = Callable[[ScanScope], tuple[ScanResult, dict[str, Resource]]]


def _resolve_manifest_path(raw_path: str | None, allowed_root: Path) -> Path:
    """Resolve and validate a Kubernetes manifest path within ``allowed_root``."""
    if raw_path is None or not raw_path.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="manifest_path is required when provider=kubernetes.",
        )
    if "\x00" in raw_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid manifest_path.",
        )
    root_real = os.path.realpath(os.fspath(allowed_root))
    joined = raw_path if os.path.isabs(raw_path) else os.path.join(root_real, raw_path)
    fullpath = os.path.realpath(joined)
    if fullpath != root_real and not fullpath.startswith(root_real + os.sep):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="manifest_path must stay inside allowed manifest root.",
        )
    if not os.path.exists(fullpath):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="manifest_path does not exist.",
        )
    return Path(fullpath)


def create_app(
    *,
    db_path: Path = Path("cloudsentinel.db"),
    api_key: str | None = None,
    allow_insecure_no_auth: bool = False,
    scan_runner: ScanRunnerFn | None = None,
    allowed_manifest_root: Path | None = None,
) -> FastAPI:
    """Create the versioned CloudSentinel FastAPI application."""
    repo = SQLiteScanRepository(db_path)
    runner: ScanRunnerFn = scan_runner or run_aws_scan
    manifest_root = (allowed_manifest_root or Path.cwd()).resolve()
    auth_dep = build_auth_dependency(
        configured_api_key=api_key,
        allow_insecure_no_auth=allow_insecure_no_auth,
    )
    jobs: dict[str, ScanJobResponse] = {}
    generator = TerraformRemediationGenerator()
    k8s_generator = KubernetesRemediationGenerator()

    app = FastAPI(
        title="CloudSentinel API",
        version=__version__,
        description="Read-only AWS Cloud Security Posture Scanner & Remediation Engine API (/v1).",
    )

    def _run_background_scan(job_id: str, scope: ScanScope) -> None:
        jobs[job_id] = ScanJobResponse(job_id=job_id, status="running")
        try:
            result, _ = runner(scope)
            repo.save_scan(result)
            jobs[job_id] = ScanJobResponse(
                job_id=job_id,
                status="completed",
                scan_id=result.scan_id,
            )
        except Exception as exc:
            jobs[job_id] = ScanJobResponse(
                job_id=job_id,
                status="failed",
                error=type(exc).__name__,
            )

    def _run_k8s_background_scan(
        job_id: str,
        manifest_path: Path,
        cluster_name: str,
    ) -> None:
        jobs[job_id] = ScanJobResponse(job_id=job_id, status="running")
        try:
            result, _ = run_kubernetes_scan(manifest_path, cluster_name=cluster_name)
            repo.save_scan(result)
            jobs[job_id] = ScanJobResponse(
                job_id=job_id,
                status="completed",
                scan_id=result.scan_id,
            )
        except Exception as exc:
            jobs[job_id] = ScanJobResponse(
                job_id=job_id,
                status="failed",
                error=type(exc).__name__,
            )

    def _require_latest_scan() -> ScanResult:
        latest = repo.get_latest()
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No scans recorded yet. Run `sentinel scan --db ...` or POST /v1/scan.",
            )
        return latest

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version=__version__,
            database_exists=db_path.exists(),
        )

    @app.get(
        "/v1/score",
        response_model=ScoreResponse,
        tags=["posture"],
        dependencies=[Depends(auth_dep)],
    )
    def get_score() -> ScoreResponse:
        latest = _require_latest_scan()
        return ScoreResponse(
            scan_id=latest.scan_id,
            provider=latest.provider,
            target_label=latest.target_label,
            completed_at=latest.completed_at,
            resources_scanned=latest.resources_scanned,
            score=latest.score,
            integrity_hash=latest.integrity_hash,
        )

    @app.get(
        "/v1/findings",
        response_model=FindingListResponse,
        tags=["findings"],
        dependencies=[Depends(auth_dep)],
    )
    def list_findings(
        severity: Severity | None = None,
        service: str | None = None,
        finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> FindingListResponse:
        latest = _require_latest_scan()
        filtered = [
            f
            for f in latest.findings
            if (severity is None or f.severity == severity)
            and (service is None or f.resource.service.lower() == service.strip().lower())
            and (finding_status is None or f.status == finding_status)
        ]
        page = tuple(filtered[offset : offset + limit])
        return FindingListResponse(
            scan_id=latest.scan_id,
            total=len(filtered),
            limit=limit,
            offset=offset,
            items=page,
        )

    @app.get(
        "/v1/findings/{finding_id}",
        response_model=FindingDetailResponse,
        tags=["findings"],
        dependencies=[Depends(auth_dep)],
    )
    def get_finding(finding_id: str) -> FindingDetailResponse:
        latest = _require_latest_scan()
        finding = next((f for f in latest.findings if f.finding_id == finding_id), None)
        if finding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Finding '{finding_id}' not found in latest scan.",
            )

        remediation = None
        if finding.resource.provider == ProviderType.KUBERNETES:
            if k8s_generator.supports(finding.check_id, RemediationFormat.KUBERNETES_YAML):
                raw_facts = finding.evidence[0].raw_facts if finding.evidence else {}
                attrs: dict[str, object] = {}
                for key in ("file_path", "start_line", "end_line", "kind", "name", "namespace"):
                    if key in raw_facts:
                        attrs[key] = raw_facts[key]
                synthetic = Resource(
                    uid=finding.resource.uid,
                    provider=finding.resource.provider,
                    account_id=finding.resource.account_id,
                    region=finding.resource.region,
                    service=finding.resource.service,
                    resource_type=finding.resource.resource_type,
                    native_id=finding.resource.native_id,
                    name=finding.resource.name,
                    attributes=attrs,
                )
                remediation = k8s_generator.generate(finding, synthetic)
        elif generator.supports(finding.check_id, RemediationFormat.TERRAFORM):
            synthetic = Resource(
                uid=finding.resource.uid,
                provider=finding.resource.provider,
                account_id=finding.resource.account_id,
                region=finding.resource.region,
                service=finding.resource.service,
                resource_type=finding.resource.resource_type,
                native_id=finding.resource.native_id,
                name=finding.resource.name,
            )
            remediation = generator.generate(finding, synthetic)

        return FindingDetailResponse(
            scan_id=latest.scan_id,
            finding=finding,
            remediation=remediation,
        )

    @app.get(
        "/v1/history",
        response_model=HistoryResponse,
        tags=["history"],
        dependencies=[Depends(auth_dep)],
    )
    def get_history(
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> HistoryResponse:
        return HistoryResponse(
            scans=repo.list_scans(limit=limit),
            mttr_hours_by_severity=repo.compute_mttr_hours_by_severity(),
        )

    @app.post(
        "/v1/scan",
        response_model=ScanJobResponse,
        status_code=status.HTTP_202_ACCEPTED,
        tags=["scans"],
        dependencies=[Depends(auth_dep)],
    )
    def trigger_scan(
        req: TriggerScanRequest,
        background_tasks: BackgroundTasks,
    ) -> ScanJobResponse:
        if req.provider == ProviderType.KUBERNETES:
            resolved_manifest = _resolve_manifest_path(req.manifest_path, manifest_root)
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            job = ScanJobResponse(job_id=job_id, status="queued")
            jobs[job_id] = job
            background_tasks.add_task(
                _run_k8s_background_scan,
                job_id,
                resolved_manifest,
                req.cluster_name,
            )
            return job

        if req.provider != ProviderType.AWS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported provider '{req.provider.value}'.",
            )

        scope = ScanScope(
            regions=req.regions,
            services=req.services or ScanScope().services,
            use_localstack=not req.use_aws,
            endpoint_url=None if req.use_aws else req.endpoint_url,
        )
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        job = ScanJobResponse(job_id=job_id, status="queued")
        jobs[job_id] = job
        background_tasks.add_task(_run_background_scan, job_id, scope)
        return job

    @app.get(
        "/v1/scans/{job_id}",
        response_model=ScanJobResponse,
        tags=["scans"],
        dependencies=[Depends(auth_dep)],
    )
    def get_scan_job(job_id: str) -> ScanJobResponse:
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scan job '{job_id}' not found.",
            )
        return job

    @app.get(
        "/v1/compliance",
        response_model=ComplianceResponse,
        tags=["compliance"],
        dependencies=[Depends(auth_dep)],
    )
    def get_compliance(framework: str | None = None) -> ComplianceResponse:
        latest = _require_latest_scan()
        if latest.compliance is None:
            return ComplianceResponse(
                scan_id=latest.scan_id,
                generated_at=latest.completed_at,
                frameworks=(),
                controls=(),
            )
        if framework is None:
            return ComplianceResponse(
                scan_id=latest.scan_id,
                generated_at=latest.compliance.generated_at,
                frameworks=latest.compliance.frameworks,
                controls=latest.compliance.controls,
            )
        norm = normalize_framework_key(framework)
        return ComplianceResponse(
            scan_id=latest.scan_id,
            generated_at=latest.compliance.generated_at,
            frameworks=tuple(f for f in latest.compliance.frameworks if f.framework == norm),
            controls=tuple(c for c in latest.compliance.controls if c.framework == norm),
        )

    @app.get(
        "/v1/attack-paths",
        response_model=AttackPathsResponse,
        tags=["attack-paths"],
        dependencies=[Depends(auth_dep)],
    )
    def get_attack_paths(
        category: str | None = None,
        severity: Severity | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> AttackPathsResponse:
        latest = _require_latest_scan()
        summary = latest.attack_graph
        if summary is None:
            return AttackPathsResponse(
                scan_id=latest.scan_id,
                generated_at=latest.completed_at,
                node_count=0,
                edge_count=0,
                toxic_combinations_count=0,
                privesc_paths_count=0,
                paths=(),
                nodes=(),
                edges=(),
            )
        filtered = list(summary.paths)
        if category is not None:
            norm_cat = category.strip().lower()
            filtered = [p for p in filtered if p.category.lower() == norm_cat]
        if severity is not None:
            filtered = [p for p in filtered if p.severity == severity]
        return AttackPathsResponse(
            scan_id=latest.scan_id,
            generated_at=summary.generated_at,
            node_count=summary.node_count,
            edge_count=summary.edge_count,
            toxic_combinations_count=summary.toxic_combinations_count,
            privesc_paths_count=summary.privesc_paths_count,
            paths=tuple(filtered[:limit]),
            nodes=summary.nodes,
            edges=summary.edges,
        )

    @app.get(
        "/",
        response_class=HTMLResponse,
        tags=["dashboard"],
        dependencies=[Depends(auth_dep)],
    )
    def web_dashboard() -> HTMLResponse:
        latest = _require_latest_scan()
        remediations = {}
        for f in latest.findings:
            if not generator.supports(f.check_id, RemediationFormat.TERRAFORM):
                continue
            res = Resource(
                uid=f.resource.uid,
                provider=f.resource.provider,
                account_id=f.resource.account_id,
                region=f.resource.region,
                service=f.resource.service,
                resource_type=f.resource.resource_type,
                native_id=f.resource.native_id,
                name=f.resource.name,
            )
            remediations[f.finding_id] = generator.generate(f, res)
        history = repo.list_scans(limit=30)
        html = DashboardReporter().render(
            latest,
            remediations=remediations,
            history=history,
        )
        return HTMLResponse(content=html)

    @app.get(
        "/metrics",
        response_class=PlainTextResponse,
        tags=["observability"],
        dependencies=[Depends(auth_dep)],
    )
    def prometheus_metrics() -> PlainTextResponse:
        latest = repo.get_latest()
        scans = repo.list_scans(limit=100)
        text = render_prometheus_metrics(latest, scans)
        return PlainTextResponse(
            content=text,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    return app
