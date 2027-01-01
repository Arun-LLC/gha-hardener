"""GitHub Actions workflow security auditor."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

_EXPR_INJ_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head_ref)"
)
_UNPINNED_USES_RE = re.compile(r"^[^@]+@(?:main|master|HEAD)$")


@dataclass(frozen=True)
class WorkflowFinding:
    severity: str
    file: str
    line: int
    title: str
    recommendation: str


def audit_workflow_text(file_path: str, raw_yaml: str) -> list[WorkflowFinding]:
    """Audit a single GitHub Actions YAML workflow for security & reliability hazards."""
    findings: list[WorkflowFinding] = []
    try:
        data = yaml.safe_load(raw_yaml)
    except yaml.YAMLError:
        return findings
    if not isinstance(data, dict):
        return findings

    if "permissions" not in data:
        findings.append(
            WorkflowFinding(
                severity="warning",
                file=file_path,
                line=1,
                title="Missing explicit workflow permissions",
                recommendation="Declare minimal top-level `permissions: contents: read` (principle of least privilege).",
            )
        )
    elif data.get("permissions") == "write-all":
        findings.append(
            WorkflowFinding(
                severity="critical",
                file=file_path,
                line=1,
                title="Workflow grants permissions: write-all",
                recommendation="Restrict GITHUB_TOKEN permissions to only required scopes.",
            )
        )

    on_cfg = data.get("on") or data.get(True)
    has_prt = on_cfg == "pull_request_target" or (
        isinstance(on_cfg, (list, dict)) and "pull_request_target" in on_cfg
    )

    jobs = data.get("jobs") or {}
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if "timeout-minutes" not in job:
                findings.append(
                    WorkflowFinding(
                        severity="warning",
                        file=file_path,
                        line=1,
                        title=f"Job `{job_id}` missing timeout-minutes",
                        recommendation="Set `timeout-minutes` so hung runners cannot burn 6 hours of CI minutes.",
                    )
                )
            steps = job.get("steps") or []
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses") or "")
                    if uses and _UNPINNED_USES_RE.match(uses):
                        findings.append(
                            WorkflowFinding(
                                severity="warning",
                                file=file_path,
                                line=1,
                                title=f"Mutable ref `{uses}` in job `{job_id}`",
                                recommendation="Pin third-party actions to a full commit SHA or immutable tag.",
                            )
                        )
                    if has_prt and uses.startswith("actions/checkout"):
                        ref_val = str((step.get("with") or {}).get("ref") or "")
                        if "pull_request.head" in ref_val:
                            findings.append(
                                WorkflowFinding(
                                    severity="critical",
                                    file=file_path,
                                    line=1,
                                    title="Unsafe pull_request_target checkout of PR head",
                                    recommendation="Never check out untrusted PR head code inside a privileged pull_request_target workflow.",
                                )
                            )

    for idx, line in enumerate(raw_yaml.splitlines(), start=1):
        if _EXPR_INJ_RE.search(line):
            findings.append(
                WorkflowFinding(
                    severity="critical",
                    file=file_path,
                    line=idx,
                    title="GitHub Actions expression injection in shell",
                    recommendation="Bind `${{ github.event.* }}` to an `env:` variable before using it inside `run:`.",
                )
            )
    return findings


def scan_workflows(root: Path) -> list[WorkflowFinding]:
    """Scan .github/workflows YAML files under root."""
    findings: list[WorkflowFinding] = []
    targets = [root] if root.is_file() else sorted((root / ".github" / "workflows").glob("*.y*ml"))
    for wf in targets:
        if wf.is_file():
            findings.extend(audit_workflow_text(str(wf), wf.read_text(encoding="utf-8", errors="ignore")))
    return findings
