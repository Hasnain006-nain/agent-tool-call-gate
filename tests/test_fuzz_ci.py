"""Guard for the fuzz step: the seeded attack fuzzer must run in CI on a
small budget, so a regression that re-opens a bypass fails the build
instead of waiting for a full local run. The step runs the CI budget
(200 attacks + 50 benign, 20 s) and writes its report to a temp file so
it never touches the committed results, and lint covers the fuzzer too.
"""

from conftest import ROOT


def test_ci_runs_the_fuzzer_on_a_small_budget():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "fuzz/run_fuzz.py" in workflow
    assert "--attacks 200" in workflow
    assert "--benign 50" in workflow
    assert "--max-seconds 20" in workflow


def test_ci_lints_the_fuzzer():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "ruff check agentgate tests demo mcp_server fuzz integrations" in workflow
