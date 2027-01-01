from pathlib import Path

from gha_hardener.auditor import audit_workflow_text
from gha_hardener.cli import run_cli


def test_audit_workflow_catches_hazards(tmp_path: Path) -> None:
    wf = (
        "on: pull_request_target\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - uses: thirdparty/tool@main\n"
        '      - run: echo "${{ github.event.pull_request.title }}"\n'
    )
    findings = audit_workflow_text(".github/workflows/pr.yml", wf)
    titles = {f.title for f in findings}
    assert "Missing explicit workflow permissions" in titles
    assert "Unsafe pull_request_target checkout of PR head" in titles
    assert "GitHub Actions expression injection in shell" in titles
    assert any("Mutable ref" in t for t in titles)
    assert any("missing timeout-minutes" in t for t in titles)

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "pr.yml").write_text(wf, encoding="utf-8")
    assert run_cli(["scan", str(tmp_path), "--json"]) == 1
