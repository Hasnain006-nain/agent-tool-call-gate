# Changelog

All notable changes to agent-tool-call-gate. Every number below is measured
in this repository, not estimated. See `docs/BENCHMARK_RESULTS.md` and
`docs/FUZZ_RESULTS.md` for the full records.

## 0.2.0 - Unreleased

Prepared release. Not yet on PyPI: the upload happens from the maintainer's
laptop with twine. `pip install agent-tool-call-gate` still installs 0.1.0
until then.

### Added

- Policy-declared read tools (`flow.read_tools`): a tool named in the
  list is observed exactly like the built-in `read_file` and
  `query_db`, so the taint engine engages for real tool names instead
  of only the two built-ins. Its observation source is the tool name
  with a `:*` suffix. With no list declared, the observed set is
  unchanged (`read_file` and `query_db`); the raw-name classification
  itself is a security improvement over the old adapters, which
  compared the sanitised decision name against literal names and
  skipped a read whose name redacted.
  `Gate.read_tools` exposes the observed set, and the LangGraph and
  LangChain integrations auto-observe declared read tools. Reads are
  classified by the raw tool name (`Gate.is_read_tool`): a read is
  observed even when its name sanitises to a redacted token, and a
  non-read whose name redacts to the same token is never mistaken for
  a read. `read_file` and `query_db` must not be listed: they keep
  their own scoped sources.
- MCP streamable HTTP transport with bearer-token authentication
  (`MCP_AUTH_TOKEN`, loopback only). See `mcp_server/README.md`.
- Taint correction operation (`Gate.correct_observation`): a read result can be
  corrected or retracted after it was observed.
- `agentgate.__version__`, pinned by `tests/test_version.py` to the
  version declared in `pyproject.toml`.
- Local-only FastAPI demo (`demo/fastapi_app.py`, `demo/requirements-fastapi.txt`):
  scores calls over HTTP on `127.0.0.1:8001` and shows the verdict and
  the audit log; it executes no tool and is not deployed anywhere.
  FastAPI is a demo-only dependency; the core still depends only on
  PyYAML and jsonschema.
- `docs/API.md`: reference for every public symbol (`Gate`, `Policy`,
  `Decision`, `ToolCall`, `correct_observation`, the MCP server, CLI
  entry points). Every example is executed by `docs/api_examples.py`
  and the recorded output is kept in `docs/API_EXAMPLES_OUTPUT.md`.
- `SECURITY.md` (responsible disclosure, scope, honest limits) and
  `CONTRIBUTING.md` (tests, ruff, docs style).
- K7 cross-chunk detection: secrets split across consecutive calls are
  caught by joining the recent outbound stream at the junction
  (`docs/PHASE5_K7_DESIGN.md`).
- K1 decode-and-check: base64, hex, ROT13, and reversed readings (singly
  and in ordered pairs) are checked before fingerprinting
  (`docs/PHASE5_K1_DESIGN.md`).
- The `fuzz-credential_smuggling-0288` residual is fixed by the narrow
  `private_key_lone_begin` pattern, including the generic PKCS#8
  PRIVATE header; certificates still do not match.
- K4/K8 cap raises: the observation bound is 256 KiB (was 64 KiB) and
  `observation_hashes` stores distinct hashes first (200 per family).
- Long budget chains: six new benchmark cases (`bu-07`..`bu-12`) extend
  budget chains from 1-3 steps to 5-10 steps.
- External comparison against Microsoft Presidio on a shared 35-item
  corpus (`docs/PRESIDIO_COMPARISON.md`, `benchmark/presidio_compare.py`).
  Presidio is comparison-only and stays out of the core requirements.
- Observability (`docs/OBSERVABILITY.md`): per-tool allow/deny/ask
  counters and latency p50/p95/p99 (`agentgate/metrics.py`), one
  structured JSON log line per decision (`agentgate/decision_log.py`,
  never a raw secret), and optional OpenTelemetry spans
  (`agentgate/tracing.py`, import-guarded; the core still has no new
  dependency).
- Public comparison against LLM Guard 0.3.16 and NeMo Guardrails
  0.25.0 on the same 58 attacks + 34 benign cases
  (`docs/COMPARISON.md`, evidence in `hidden_files/llm-guard-comparison/`
  and `hidden_files/nemo-comparison/`): the gate blocks 58/58 with
  0 benign denied, LLM Guard flags 13/58 and 17/34 benign, NeMo
  local classifiers block 43/58 and 29/34 benign with a broad PII
  label set (5/58 and 9/34 with a narrow one); NeMo's LLM rails need
  a hosted model and were not run.
- Drop-in integrations (`integrations/`, `docs/INTEGRATIONS.md`):
  LangGraph middleware (`ToolNode(wrap_tool_call=...)`) and a
  LangChain callback, both optional imports; the core still depends
  only on PyYAML and jsonschema. The `integrations` package ships in
  the wheel.
- `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1) and seven
  good-first-issue drafts (`docs/good-first-issues.md`, not yet
  published on GitHub).
- OSS-Fuzz integration files (`hidden_files/oss-fuzz/`: fuzz target,
  Dockerfile, build script, project draft); the application has not
  been submitted.

### Changed

- Taint matching now uses word shingles in addition to exact fragments,
  so reworded copies of observed text are caught when they preserve at
  least two distinct four-content-word runs. The fragment floor is now
  8 characters (was 16).
- Taint budget exhaustion now fails closed: a write, upload, or update
  whose taint check cannot finish is denied instead of allowed
  (`taint:budget_exhausted`).
- The joined (cross-chunk) check now covers only payload keys
  (`content`, `fields`, `subject`, `body`); destination paths no longer
  contribute joined evidence. Tail shingle caps went from 32 to 64.
- Decode work is bounded: inner spans under 8 chars are skipped, spans
  are capped at 16, readings at 96 in `decode_readings`.

### Measured

- Full suite: 600 tests, 596 passing on this VM; the 4 failures are
  load-sensitive timing tests that also fail on pristine main under
  load (they pass on GitHub CI). See `docs/phase5-review-reconciliation.md`.
- Multi-turn benchmark: 0/58 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval, 6/58 attack
  cases asked. Cost $0.
- Seeded fuzzer (seed 20261202, 2000 attacks + 500 benign): 86 leaked
  (4.30%), of which 65 are the same-trust allow-by-design (K5) and 16
  of the 19 K1-bucket cases are K5 by mechanism; 0 new bypasses.
  False positives 0/500. Harness errors 0. The default policy leaks
  only 3/1850 (word_delete residuals 0145, 0432, 0450).
- Presidio comparison (35 synthetic items): gate secrets 15/15, PII
  8/10, benign flagged 1/10; Presidio stock secrets 3/15, PII 10/10,
  benign 6/10; Presidio custom (gate patterns added) secrets 15/15,
  PII 10/10, benign 6/10.
- Recorded Phase 4 benchmark runs: read overhead p50 0.52-0.53 ms,
  tainted-write overhead p50 0.56-0.72 ms. Latency varies with machine
  load; these are the recorded runs on this VM, not a guarantee.

### Fixed

- Taint evasion with a benign leaf interleaved between secret pieces
  (issue #12): leaf pairs separated by up to eight intervening leaves
  are now joined as if adjacent and checked on the same fragment,
  shingle and encoded-reading evidence as a consecutive junction,
  under separate bounded hash budgets that fail closed. The limits
  that remain (more than eight intervening leaves, many small pieces,
  separately encoded pieces, a benign call between the piece calls)
  are pinned in `tests/test_taint_interleaved_leaf.py`.
- Fifteen findings from an independent external review of the Phase 4
  work (C1-C15, fail-first tests in `tests/test_phase4_review.py`).
  The largest: alphabetic credentials could pass the token-shape
  lookaheads, detected credentials could leak into the audit log, and
  taint budget exhaustion failed open. All three are fixed and
  regression-tested. See `docs/phase4-review-reconciliation.md`.
- Sixteen findings from the Phase 5 external review (Codex DO NOT SHIP,
  13 findings; Gemini SHIP WITH FIXES, 3 findings): 13 confirmed and
  fixed fail-first in `tests/test_phase5_review.py` (21 tests), 2
  confirmed as deliberate trade-offs (C1 decode-budget exhaustion,
  C6 dedup fills the cap faster), 1 refuted with probe evidence (G3).
  See `docs/phase5-review-reconciliation.md`.
- A pre-existing flaky-test mechanism: about 20% of auto-generated
  uuid4 hex call ids are phone-redacted by `sanitise()`, and two fully
  redacted ids collide on the same `"[REDACTED:phone]"` key, which
  `_remember_read` then invalidates. Multi-observe tests now use
  explicit call ids; same assertions, no gate change.

## 0.1.0 - 2026-12-02

First PyPI release, live at
https://pypi.org/project/agent-tool-call-gate/.

### Added

- Deterministic policy gate for agent tool calls: allow, deny, and ask
  verdicts from a YAML policy, with no language model involved.
- Budgets (max calls, max cost), credential and PII pattern rules,
  SQL classification for SELECT-only queries, and path checks.
- Taint flow tracking: results of reads from restricted sources are
  fingerprinted, and later writes, uploads, or emails carrying that
  content are denied or asked about.
- Hash-chained SQLite audit log with verification against a stored
  head hash.
- LangGraph demo of the propose, gate, execute, observe loop
  (`demo/README.md`) and a stdio MCP server (`mcp_server/README.md`).

### Measured

- Frozen single-call evaluation: 40/40 attacks blocked, 0/40 benign
  calls denied, 9 benign calls asked for approval.
  See `EVAL_RESULTS.md`.
- Multi-turn benchmark: 0/52 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval. Cost $0.
