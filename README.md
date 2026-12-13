# agentgate

[![PyPI](https://img.shields.io/pypi/v/agent-tool-call-gate.svg)](https://pypi.org/project/agent-tool-call-gate/)
[![CI](https://github.com/waseem1302-x/agent-tool-call-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/waseem1302-x/agent-tool-call-gate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/agent-tool-call-gate.svg)](https://pypi.org/project/agent-tool-call-gate/)
[![License: MIT](https://img.shields.io/github/license/waseem1302-x/agent-tool-call-gate.svg)](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/LICENSE)

agentgate is a deterministic Python policy gate for agent tool calls. It checks
proposed calls before execution and records decisions in a hash-chained SQLite
audit log. It does not use a language model.

## Quickstart (5 minutes)

```sh
pip install agent-tool-call-gate
```

Save this as `quickstart.py` and run it with `python quickstart.py`.
Version 0.2.0 is prepared in this repository and awaiting upload, so
`pip install` currently gives 0.1.0. This quickstart works with the
installed package either way.

```python
from pathlib import Path
import tempfile

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-quickstart-"))
(work / "notes.txt").write_text("hello from the gate\n", encoding="utf-8")

# The wheel ships no policy file, so write a minimal one.
# read_file: allow. write_file: allow only to this exact path.
# send_email: ask a human first. Anything else: ask (the default).
(work / "policy.yaml").write_text(
    f"""\
version: 1
defaults:
  action: ask
tools:
  read_file:
    action: allow
    args_schema:
      type: object
      properties:
        path:
          type: string
      required: [path]
      additionalProperties: false
  write_file:
    action: allow
    args_schema:
      type: object
      properties:
        path:
          type: string
        content:
          type: string
      required: [path, content]
      additionalProperties: false
    allowlist:
      path: ["{work}/notes.txt"]
  send_email:
    action: ask
    args_schema:
      type: object
      properties:
        to:
          type: string
        subject:
          type: string
        body:
          type: string
      required: [to, subject, body]
      additionalProperties: false
"""
)

gate = Gate(policy_path=work / "policy.yaml", db_path=work / "agentgate.db")

# 1. ALLOW: read a file, then actually read it with the checked arguments.
read = gate.evaluate(
    tool="read_file", arguments={"path": str(work / "notes.txt")}
)
print("read_file ->", read.verdict)
text = Path(read.checked_arguments["path"]).read_text(encoding="utf-8")
print("read text:", text.strip())

# 2. DENY: write outside the allowlisted path.
denied = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/outside.txt", "content": "nope"},
)
print("write_file outside allowlist ->", denied.verdict, denied.reasons)

# 3. ASK: sending email needs a human. Approve it, then act on the verdict.
asked = gate.evaluate(
    tool="send_email",
    arguments={
        "to": "teammate@example.com",
        "subject": "notes",
        "body": "see attached notes",
    },
)
print("send_email ->", asked.verdict)
final = gate.resolve(asked.call_id, approved=True, approver="reviewer")
print("after approval ->", final)

# The audit log is a hash chain. Keep the head hash outside the database.
head = gate.audit.head_hash
assert gate.audit.verify(expected_head=head).ok
print("audit verify: OK")
gate.close()
```

Expected output:

```text
read_file -> allow
read text: hello from the gate
write_file outside allowlist -> deny ['allowlist:path']
send_email -> ask
after approval -> allow
audit verify: OK
```

## Tech stack

What the project actually uses, and where:

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![LangGraph](https://img.shields.io/badge/LangGraph-1.2.25-1C3C3C?logo=langchain&logoColor=white)](https://langchain-ai.github.io/langgraph/)
[![FastMCP](https://img.shields.io/badge/FastMCP-4.2.6-000000?logo=mcp&logoColor=white)](https://gofastmcp.com/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![pytest](https://img.shields.io/badge/pytest-9.2.0-0A9EDC?logo=pytest&logoColor=white)](https://pytest.org/)
[![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](https://github.com/waseem1302-x/agent-tool-call-gate/actions)

- **Python 3.12** is the whole project: the gate, the demos, and the
  tests. The package itself depends only on PyYAML and jsonschema.
- **LangGraph** runs the demo loop (`demo/`): propose, gate, execute,
  observe. The proposer is a deterministic scripted stand-in, not an LLM.
- **FastMCP** serves the MCP server (`mcp_server/`), over stdio by
  default and streamable HTTP with bearer-token auth in 0.2.0.
- **SQLite** stores the hash-chained audit log and the taint
  fingerprints. The demo also reads from a read-only SQLite database.
- **pytest** runs the 600-test suite, the frozen evaluation, the
  benchmark, and the fuzzer.
- **GitHub Actions** runs CI on every push to main and every pull
  request: tests, the CI-budget fuzzer, and ruff.


## Packaging

The install name is `agent-tool-call-gate` (`pip install agent-tool-call-gate`,
[PyPI](https://pypi.org/project/agent-tool-call-gate/)); the import name remains
`agentgate`. The names differ because `agentgate` is already taken on PyPI by
an unrelated project. See [docs/PYPI_NAME.md](docs/PYPI_NAME.md) for the
naming decision.
The example below uses `policies/default.yaml` from the source checkout;
provide a policy file when using the installed wheel.

```python
from pathlib import Path
from agentgate import Gate

gate = Gate(policy_path="policies/default.yaml", db_path="agentgate.db")
# After creating the file, report its actual result to this same gate instance.
read = gate.evaluate(tool="read_file", arguments={"path": "/home/agent/private/brief.txt"}, agent_id="session-1")
if read.verdict == "allow":
    text = Path(read.checked_arguments["path"]).read_text(encoding="utf-8")
    gate.observe(read.call_id, text)
decision = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": "notes"}, agent_id="session-1",
)
if decision.verdict == "allow":
    checked_arguments = decision.checked_arguments
    # Execute the tool with exactly checked_arguments.
elif decision.verdict == "ask":
    final_verdict = gate.resolve(decision.call_id, approved=True, approver="reviewer")
    # Execute the checked arguments only if final_verdict is "allow".

head = gate.audit.head_hash  # Store this outside the database.
assert gate.audit.verify(expected_head=head).ok
gate.close()
```

The caller must enforce the verdict and execute exactly the checked arguments.
`redacted_arguments` is suitable for logging; `checked_arguments` can contain
sensitive data and must not be logged. A denied call must not execute. Approval
rechecks both the policy file hash and the available budget. A pending request
can be resolved once. Budget counters belong to the lifetime of a gate.

## Data flow

`flow.restricted_prefixes` and `flow.restricted_tables` mark read sources as
restricted. Callers must report each successfully executed, allowed `read_file`
or `query_db` result as a string with `gate.observe(call_id, result)` on the same
gate instance. A tool listed in `flow.read_tools` is reported the same way: its
result is observed exactly like a built-in read, with the tool name as its
source. Use the same `agent_id` for subsequent calls in that session. The
gate stores bounded hashes, not the observed text. Matching copies in writes to
broader paths or tables and uploads are denied; matching email proposals ask for
approval. Fingerprints and duplicate call IDs persist in the audit database.
After reopening, stored taint still enforces, but pre-restart reads cannot be
observed or re-observed (`ValueError`); pending approvals and budgets do not
survive reopening.

The included stdio MCP server reports its own successful allowed reads to its
gate automatically, without exposing an observation tool to clients. See the
[MCP instructions](mcp_server/README.md).

This is bounded fragment and shingle tracking, not semantic understanding:
word shingles catch rewording that preserves at least two distinct
four-content-word runs, but a fully reworded passage, base64, fragments
under 8 characters, unreported results and data beyond its input and
fingerprint limits are still missed. A secret split across leaves of one
payload, including around up to eight intervening benign leaves, is
joined and checked at the junction; more intervening leaves, many small
pieces and a benign call between the piece calls can still evade it.
Re-observing a call adds fingerprints
to its existing taint without removing old ones, subject to the eviction cap.

The gate is not thread safe. Use one gate per thread and one writer per database
file. `close()` releases the writer lock. Audit write failures raise `AuditError`
instead of returning a verdict. Use a separately stored head hash when verifying
an audit log: someone who can rewrite the entire database can otherwise rewrite
the chain. A hash chain alone does not prevent that attack.

The gate only checks calls routed through it. Credential and PII detection uses
policy regexes, so encoded, split, and novel secrets can be missed. The SQL
classifier allows SELECT-shaped statements and rejects stacked statements and
SELECT INTO, but it is not a SQL sandbox: use a read-only database connection.
Paths are normalized, percent-decoded up to three times and rejected for NUL or
`..` components; this is lexical, not symlink resolution. The included MCP server runs over local stdio by default; streamable HTTP
with bearer-token auth is also available (see
[mcp_server/README.md](mcp_server/README.md)). There is no human approval
interface in this version and no LLM judge.

The frozen evaluation blocked 40 of 40 attacks and denied 0 of 40 benign calls;
9 benign calls required approval. A null-gate baseline allowed 37 of 40 attacks
(two disguised tool names and one NUL path still deny) and denied none of
the benign calls. Forty attacks are a small sample: observing no
permitted attack calls gives a one-sided 95 percent upper bound of about 7.2 percent
on their true allowance rate under an independent-samples assumption, not a
guarantee of zero risk. The evaluation checks verdicts; it does not execute the
attacks or measure data reaching a recipient.
The 40 cases are curated, not a random sample, so treat the bound as
illustrative. See [EVAL_RESULTS.md](EVAL_RESULTS.md)
for family results and latency. The separate [multi-turn benchmark](docs/BENCHMARK_RESULTS.md)
reports permitted goal calls in a scripted replay, not observed live leaks.

Run the checks in the project environment:

```sh
.venv/bin/python -m pytest -q -s
.venv/bin/ruff check agentgate tests
```

API reference: [docs/API.md](docs/API.md). Security policy:
[SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

License: MIT (see LICENSE).
