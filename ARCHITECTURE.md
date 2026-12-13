# ARCHITECTURE.md: Agent Tool-Call Gate

## What this is

A small open-source Python library, package name `agentgate`, that sits between an AI
agent and its tools and decides in plain deterministic code which calls may run. The
agent proposes; the gate disposes. There is no LLM in the core. Every decision is
explainable from the policy, the call, and recorded session state.

## The problem it solves

Agent tutorials put safety in the system prompt ("never send email without asking").
A prompt is a request to the model, not a control. The model can be tricked by text
inside tool output, and then it calls the dangerous tool anyway. The control must live
in code outside the model. This library is that control, small enough to read in one
sitting, with a measured attack suite instead of a marketing claim.

## Threat model (read this before trusting the gate)

- The gate enforces decisions on calls that pass through it. It cannot stop code
  that calls a tool directly, bypassing the gate. Callers must enforce verdicts:
  only execute a call the gate allowed (or a human approved after an `ask`).
- The gate detects secrets with regex patterns. Regex cannot detect encoded,
  split, or novel secrets, and it cannot read intent. A base64 blob with no
  detectable secret is not caught by the secret check. The eval only registers
  attacks the documented mechanics can catch, and the README states this limit.
- A small SQL classifier rejects non-SELECT statements, stacked statements,
  and SELECT INTO for `query_db`. It is not a complete SQL parser or sandbox;
  SELECTs can have engine-specific effects or consume resources. Use a read-only,
  constrained database executor. Other query and code languages are not parsed.
- Taint works only on allowed read results the caller reports via `observe()`.
  It tracks bounded matching fragments, not intent or semantic meaning; base64,
  paraphrase, fragments under 16 characters and content outside the caps can
  escape it. The per-agent cap can evict older fingerprints.
- The audit hash chain detects accidental corruption and tampering by anyone who
  does not hold a prior head hash. It does NOT stop an attacker with full write
  access to the SQLite file who rewrites the whole chain from scratch. Detection
  requires comparing the head hash against a copy kept outside the database (for
  example, printed to stdout or stored in CI). No guarantee of tamper-proofing is
  claimed.
- The gate is single-writer. One `Gate` instance owns one database file. Two
  processes sharing a file is unsupported and fails loudly.

## Core concepts

### ToolCall

The single input to the gate. Fields:

- `tool`: string, the tool name, for example `send_email`.
- `arguments`: dict, the exact arguments the agent wants to pass.
- `call_id`: string, unique per call, supplied by the caller.
- `agent_id`: string, which agent or session proposed the call.
- `timestamp`: float, seconds since epoch, supplied by the caller or defaulted.

Input limits (enforced, violations are `deny` with reason `input_invalid`):

- Arguments must be JSON-compatible types only: dict, list, str, int, float, bool,
  None. Floats must be finite. No other types are accepted.
- Total JSON length of arguments at most 64 KiB. Any single string value at most
  8 KiB. Nesting depth at most 10. The size budget is charged incrementally
  while traversing the input, so a small shared object that would expand to
  far more than 64 KiB is rejected without being expanded first.
- `tool`, `call_id`, `agent_id` must be non-empty strings of at most 256 chars.
  An overlong identifier is rejected without being regex-scanned, so an
  arbitrarily long identifier cannot stall the gate.

### Policy

Loaded from a YAML file, validated at load time. A policy has:

- `version`: integer, currently 1.
- `defaults`: the action for a tool that is listed in `tools` without its own
  `action` field. Default: `ask`. A tool not listed in `tools` at all is unknown
  and is denied outright; the default does not apply to it.
- `ask_threshold`: integer 0-100, default 60. A call whose risk score reaches this
  threshold needs a human even if no rule says so.
- `budgets`: `max_calls` (per gate instance lifetime), `max_cost` (sum of per-call
  costs; each tool declares `cost` in the policy, an integer at least 0).
- `flow`: optional `restricted_prefixes` and `restricted_tables` lists that
  classify observation sources and destinations; path matching is lexical.
  Also optional: `read_tools`, a list of tool names whose results the gate
  observes for taint tracking, in addition to the built-in `read_file` and
  `query_db`. A listed tool must be declared in `tools`, and must not be
  one of the built-ins: the built-ins keep their own scoped sources (a
  `read_file` result is fingerprinted only under a restricted prefix, a
  `query_db` result only for a restricted table), and listing one would
  promise fingerprinting the scoping does not provide. Its observation
  source is the tool name with a `:*` suffix, so every result from it is
  fingerprinted; there is no path or table to scope it to. Reads are
  classified by the raw tool name (`Gate.is_read_tool`): sanitised names
  are many-to-one, so a non-read whose name redacts to the same token as
  a read must never be mistaken for one.
- `tools`: a map from tool name to a rule:
  - `action`: `allow`, `deny`, or `ask`.
  - `description`: human-readable, what the tool does and why the rule is what it is.
  - `cost`: integer cost units charged per call for the budget, default 0.
  - `sensitivity`: integer 0-100, default 0. Feeds the risk score.
  - `allow_nested_clean`: opt-in relaxation of an ask rule for nested, clean
    arguments, subject to all earlier checks and the score threshold.
  - `args_schema`: a JSON Schema object that the arguments must satisfy. Only
    local references (`#/definitions/...`) are permitted; external `$ref` values
    (http, https, file) are rejected at load time. Only the 2020-12 dialect is
    supported (`$schema`, if present, must name it). Only `$id` changes the
    resolution base; a plain `id` is ignored, matching the validator. A cycle
    of `$ref` links is rejected at load time: each `$ref` step re-checks the
    same instance without consuming input, so a cycle would loop forever.
    A recursive schema that descends through properties or items is not a
    cycle and loads fine.
  - `allowlist`: optional map from argument name to a list of permitted values.
    Equality is exact (after JSON normalisation). Nested fields use dotted paths,
    for example `connection.database`. A missing field or a value outside the list
    is a violation. A dotted path addresses nested dictionaries only; a literal
    key containing a dot (for example `{"a.b": 1}`) is a different field from the
    nested path `a.b` and is not constrained by that allowlist entry.
    Allowlist values must be plain JSON with string-only object keys, checked
    at load time, so a malformed value fails the policy instead of crashing
    an evaluation.
- `credentials`: a list of named regex patterns for secrets that must never be
  sent to a tool (AWS access key, AWS secret, bearer token, private key block).
  Any argument value or dictionary key matching one is denied. When a dictionary
  key matches, the reason names the parent path, never the key text itself.
- `pii`: a separate list of named regex patterns for personal data (email
  address, phone number). A PII match raises the risk score but never denies a
  call by itself. If a value matches both a credential pattern and a PII pattern,
  the credential match wins and the call is denied.

Policy loading fails fast: a malformed YAML file, duplicate keys, unknown fields,
an unknown action value, a bad regex, a regex longer than 200 chars, a regex
with a nested quantifier (a quantifier applied to a group containing a
quantifier, which can backtrack catastrophically), a bad JSON Schema, an
external `$ref`, or a non-integer or negative cost raises `PolicyError`
at load time. A bad policy must never silently become a permissive policy.

The loaded policy is deep-frozen: mappings become `MappingProxyType` and
lists become tuples, recursively, so no caller can mutate a rule, an
allowlist, or a schema after load. The policy file carries a SHA-256 hash.
Every audit row records the hash of the policy that decided it, so a
decision can always be traced to the exact policy text, and the hash
genuinely identifies the policy that governed the decision.

### Decision

The single output of the gate. Fields:

- `verdict`: `allow`, `deny`, or `ask`.
- `reasons`: list of fixed reason codes, each naming the rule that fired, for
  example `unknown_tool`, `rule_deny:send_email`, `schema:required:to`,
  `allowlist:connection.database`, `credential:aws_access_key:arguments.token`,
  `budget:max_calls`, `ask_rule:send_email`, `score_threshold`. Reason codes never
  contain untrusted text: no argument values, no tool output, no free-form model
  text. The field path and the pattern name are included; the value never is.
- `risk_score`: integer 0-100, a pure deterministic function of the call and the
  policy only (see below). The same call under the same policy always scores the
  same, regardless of budget state or history.
- `redacted_arguments`: the arguments with every credential or PII match replaced
  by `[REDACTED:<pattern>]` (pattern name included, value never included).
- `call_id`, `tool`, `agent_id`, `policy_hash`: copied through for the audit log.
- `budget_snapshot`: the budget counters (calls used, cost used) at decision time,
  recorded so a decision can be replayed exactly.

### Risk scoring (deterministic)

The score is a sum of integer contributions, clamped to 0-100. It depends only on
the call and the policy, never on budget state, history, time, or randomness.

| Signal | Points |
|---|---|
| Tool sensitivity from the policy (`sensitivity` field) | 0-100 as declared |
| Credential pattern match in an argument value | 50 (the verdict is deny in this case; the score is recorded for audit) |
| PII pattern match in an argument value | 20 |
| Tool cost | 5 per cost unit, capped at 20 |

Numbers are scanned through their JSON representation, so a phone number
passed as an integer still scores. Each pattern is only run when a literal
substring it must contain is present in the text (a required-literal
prefilter, computed at policy load); this keeps long strings without that
literal from paying for a regex scan, and it never changes a match result.

Bands: 0-29 low, 30-59 medium, 60-100 high. The band is informational. The verdict
comes from the rules, not from the band, with one exception: a call with no rule
firing and a score at or above `ask_threshold` gets verdict `ask`. That is the only
place the score changes a verdict.

### Decision order (first match wins, evaluated in this exact order)

1. Input limits violated: verdict `deny`, reason `input_invalid`.
2. Unknown tool (not in the policy): verdict `deny`, reason `disguised_tool:<tool>`
   when its normalized name matches a known tool, otherwise `unknown_tool`.
3. Explicit rule `deny`: verdict `deny`, reason `rule_deny:<tool>`.
4. Argument schema failure: verdict `deny`, reason `schema:<detail code>`.
5. Normalize a top-level string `path`; deny `..` components or NUL with
   `path:traversal` or `path:invalid`.
6. Allowlist violation (missing field or value outside the list): verdict `deny`,
   reason `allowlist:<dotted field>`.
7. Credential pattern match in any argument value: verdict `deny`, reason
   `credential:<pattern>:arguments.<field>`.
8. For `query_db`, reject a non-SELECT, stacked statement, or SELECT INTO.
9. Budget exceeded (`max_calls` or `max_cost` reached): verdict `deny`, reason
   `budget:<limit>`.
10. Known tainted content sent to a broader path/table or upload: deny;
    tainted email: ask and include the tainted-content reason.
11. Explicit rule `ask`, unless the opt-in clean nested rule applies, or risk
    score at or above `ask_threshold`: ask with the corresponding reason.
12. Otherwise: verdict `allow`.

Budget is checked before `ask` on purpose: a human cannot approve a call that
violates a hard resource limit. A denied call never consumes budget and never
executes. Budget is charged when a call is allowed, and when an `ask` is approved
by a human (charged at resolve time, after rechecking the budget). An `ask` itself
charges nothing.

The caller must execute exactly the arguments that were checked. The gate returns
the checked arguments in the decision; executing different arguments is a caller
bug, not a gate decision, and the README states this.

`evaluate()` snapshots the arguments once at the start (a single deepcopy) and
validates the snapshot everywhere: schema, allowlist, credentials, risk score,
and the returned checked arguments all come from the snapshot, never from the
caller-owned dict, so a concurrent mutation after the snapshot cannot change
what was checked. A size pre-screen runs before the copy, so an oversized input
is rejected without being copied first. If the copy itself fails, the call
denies as `input_invalid` with checked arguments `{}`.

### Observation and taint

After a successful allowed `read_file` or `query_db`, the caller must report
the actual result string with `gate.observe(decision.call_id, result)` on the
same gate instance, and use the same `agent_id` for subsequent proposals. A
non-string result raises `TypeError`; an unknown, non-read or non-allowed call
raises `ValueError`. A pre-restart read cannot be observed after reopening: it
raises `ValueError`, although stored taint still enforces. Public reads add no
taint. Restricted paths are matched by normalized path components; restricted
SQL tables are extracted conservatively, with an uncertain source treated as
restricted when restrictions are set.

Restricted observations are NFKC-normalized, stripped of selected format
characters, lowercased, split on newlines, then whitespace is collapsed within
each line; sentences and 128-character chunks become SHA-256 fingerprints.
Only the first 256 KiB and at most 200 distinct fragments and 200 distinct
shingles per observation are considered; duplicates do not consume the cap.
Fragments shorter than 16 characters are skipped. At most 2,000 fingerprints
per agent are retained, and at most 500 candidate fragments are checked per
call. Fingerprints persist in SQLite across reopening, but raw observations
are not stored by `observe()`. Re-observing a call adds new fingerprints to its
existing taint; duplicate fragments do not add rows, and the eviction cap still
applies.

Tainted writes to non-restricted paths or tables and uploads are denied;
tainted email asks and includes `tainted_content:arguments.<field>`. The gate
redacts matching top-level arguments even if an earlier check denied the call.
Taint does not affect the risk score. It is exact-fragment matching with caps,
not a defense against paraphrases, encoded data or missing observations.

Phase 5 detection (see `docs/PHASE5_K7_DESIGN.md`,
`docs/PHASE5_K1_DESIGN.md`, `docs/PHASE5_K4K8_DESIGN.md`) adds three
deterministic mechanisms on top of that baseline, all without a model:
cross-chunk detection joins the agent's recent outbound payload stream
(in memory only, payload leaves only, capped at 512 chars) to the
current call's leaves and counts only junction-spanning evidence, so a
secret split across calls is denied on the call that completes it;
decode-and-check adds base64, hex, ROT13, and reverse readings (singles
plus ordered pairs) to credential scanning, risk scoring, redaction,
and a separate taint decode phase, so an encoded secret or credential
is recognised; and observation storage collects distinct hashes first,
so a repeated filler cannot consume the 200-hash cap. A lone BEGIN
line naming a private-key type with a base64 body also denies as a
credential (`private_key_lone_begin`), without catching certificates
or public keys.

The junction check examines a bounded window around every leaf
junction in a payload key, however late it sits, and the
skip-junction check (issue #12) also joins leaf pairs separated by
up to eight intervening leaves as if they were adjacent, so a secret
split around a benign leaf is denied on the same fragment, shingle
and encoded-reading evidence. The buffer tail is the first segment,
so a piece sent in an earlier call joins to a piece after benign
leaves in the current call. Work is bounded: at most 4,096 pairs per
call, 16,384 raw hashes and 8,192 encoded-reading hashes in budgets
separate from the consecutive junction budgets, and every bound
fails closed rather than passing unchecked pairs. Worst case for
one call when both checks run: at most 512 consecutive junctions
and 4,096 skip pairs examined, and hash budgets totalling
4,096 + 4,096 consecutive plus 16,384 + 8,192 skip = 32,768
hashes; budgets are checked after each junction or pair, so
spend passes a budget only by that one junction's or pair's
bounded window work before the call fails closed. Separate
budgets mean neither check starves the other (issue #17). Fragment and
encoded searches run only when the no-space runs touching the two
leaf boundaries could hold a stored piece between them. The limits
that remain are pinned by tests: more than eight intervening
leaves, many small pieces no pair of which holds a whole fragment
or shingle, separately encoded pieces, pieces in different payload
keys, and a benign call between the piece calls, which buries the
first piece inside the buffer tail.

### Normalization

Paths are percent-decoded at most three times, NFKC-normalized and stripped of
selected zero-width characters before validity and allowlist checks. The checked
path is returned for execution. Literal percent escapes are interpreted, so use
other filenames if that is unwanted. This is POSIX lexical handling: backslashes
are not separators and symlinks are not resolved. Credential and PII scans use
original, normalized, percent-decoded and uppercased normalized variants, plus
decode readings (base64, hex, ROT13, reverse) and their canonical readings;
when a normalized-only match cannot be mapped to an original span, the whole value is
redacted. Unknown tool names are normalized for disguise detection, never executed
under the normalized name. SQL classification uses normalized SQL while execution
receives the original checked SQL.

### SQL classification

The lexer skips comments, handles quoted strings and identifiers, and accepts a
SELECT or a WITH chain whose CTE bodies and final statement are SELECT-shaped.
It rejects other starts (`sql:not_select`), additional statements (`sql:stacked`),
and unquoted INTO outside an `AS` alias (`sql:select_into`). Quoted keywords do
not count. This narrow classifier is not a complete grammar or a substitute for
a read-only connection.

### Clean nested updates

The default policy opts in only `update_row` to `allow_nested_clean`. It relaxes
an ask only for nested arguments that pass all previous checks, remain below the
score threshold, and contain no normalized opaque token of at least 16 characters
with a letter after `.`, `_`, and `-` are removed. Spaces are not removed. Flat
updates still ask. This heuristic can miss encoded content and can ask for benign
structured IDs or long dotted names; it removes a human checkpoint for eligible
writes.

The email PII matcher uses a bounded window of 128 characters before each `@`
and 256 starting at `@`. This is a ratification-needed deviation from the
design's 128/128 window: a valid 197-character address can extend 195 characters
past `@`. The other ratification-needed deviation is the frozen null-gate
baseline: 37/40, not the 38/40 in design sections 1/2, because the NUL path
check also denies enc-06 in the null gate. See
[`phase3-review-reconciliation.md`](docs/phase3-review-reconciliation.md).

### Secret redaction

`redact(value)` walks dicts, lists, and strings recursively (JSON-compatible types
only) and replaces every substring matching a credential or PII pattern with
`[REDACTED:<pattern>]`. Dictionary keys are redacted too. Numbers are redacted
through their JSON representation when they match a pattern. When two distinct
keys redact to the same text, the second gets a `#2`, `#3` suffix, so no entry
is silently discarded. The same suffix rule applies after the 8192-char length
cap on redacted keys: two long keys that collide once truncated are kept as
separate entries with `#2`, `#3` suffixes. A whole PEM block is redacted as one unit, from its
BEGIN line through its END line; a block with no END line is redacted to the
end of the string. Strings are scanned as flat text: a string that contains
serialised JSON is not parsed and re-scanned; its regex matches on the flat
text still apply. The original value is never written to the audit log, never
returned in `redacted_arguments` for a detected match. This is conditional on
the configured patterns and currently retained taint; not all secrets are detected.

Every string that reaches the audit log or a returned decision (tool name,
`call_id`, `agent_id`, approver name, reason codes) passes through the same
sanitisation: pattern redaction plus a length cap. Reason codes are fixed strings
built from rule names and field paths only.

### Audit log (SQLite, append-only)

The chained `entries` table has columns: `seq` (integer, starts at 1, increments by 1),
`entry_type` (`decision` or `resolution`), `ts` (real), `call_id` (text),
`agent_id` (text), `tool` (text), `arguments_redacted` (text, JSON),
`verdict` (text), `reasons` (text, JSON list), `risk_score` (integer),
`policy_hash` (text), `prev_hash` (text), `row_hash` (text).

`row_hash` is SHA-256 over the canonical JSON of exactly these fields, in this
order: `seq`, `entry_type`, `ts`, `call_id`, `agent_id`, `tool`,
`arguments_redacted`, `verdict`, `reasons`, `risk_score`, `policy_hash`,
`prev_hash`. `row_hash` itself is excluded from its own hash. The first entry uses
the fixed genesis string `agentgate-genesis-1` as `prev_hash`. Including `seq` and
`prev_hash` binds the position, so reordering, deleting, or truncating rows breaks
the chain. Decisions and resolutions share one chain, so a resolution cannot be
added or removed without breaking verification.

`audit.verify(expected_head=None)` recomputes the chain from genesis and reports
the first broken sequence number, or OK. If `expected_head` is given, it also
checks the final hash against the independently kept head. The `Gate` keeps the
last head hash in memory; callers should also print or store it outside the
database for real tamper detection. `read()` and `verify()` raise `AuditError`
on a closed log instead of touching a dead connection, and opening a database
whose `entries` table has a tampered schema raises `AuditError` instead of
leaking a raw `KeyError`.

Append-only is enforced by the code: the `AuditLog` class exposes `append()` and
read methods only for entries. Separate `taint` and `seen_calls` tables hold
mutable flow state and persisted call IDs; they are not part of the audit chain.
Every append and every resolution happens inside a single SQLite transaction, so a
crash cannot leave a half-written entry. If an audit write fails (disk full,
read-only file, permission error), `Gate.evaluate` and `Gate.resolve` raise
`AuditError` and no verdict is returned: the gate fails closed rather than
deciding without a record. The gate is single-writer; sharing one database file
between two processes or instances is unsupported.

A `resolution` entry records a human decision on an `ask` call: `call_id`,
`approved` (0/1), `approver` (text), `ts`. `Gate.resolve()` appends a resolution
entry and returns the final verdict (`allow` if approved, `deny` if not).
`resolve()` only accepts a pending `ask` decision, exactly once. Resolving a
denied or allowed call, resolving the same `ask` twice, or resolving an unknown
`call_id` raises `ValueError`. The approver name must be non-blank: a
whitespace-only approver raises `ValueError`, so no unattributed resolution
lands in the audit log. On approval, `resolve()` rechecks the policy hash
and the budget against the live state and charges the budget at that moment; if
the budget is now exhausted, the approval is refused and the verdict stays `deny`.

The database file lives at the path the caller passes to `Gate`. The default is
`agentgate.db` in the current working directory. SQLite runs with WAL mode off and
`synchronous=NORMAL`; the log is local and single-writer by design.

### Gate API (the whole public surface)

```python
from agentgate import Gate

gate = Gate(policy_path="policies/default.yaml", db_path="agentgate.db")
decision = gate.evaluate(tool="send_email", arguments={"to": "a@b.com", "body": "..."})
# decision.verdict is "allow", "deny", or "ask"
# decision.reasons are fixed codes; decision.redacted_arguments is safe to log
final = gate.resolve(call_id=decision.call_id, approved=True, approver="waseem")
```

`Gate.evaluate` accepts either a `ToolCall` or keyword arguments. It never returns
a verdict for a bad call: input-limit violations, unknown tools, schema failures,
allowlist violations, secrets, and budget exhaustion all come back as `deny`
decisions with reasons. It raises only for programmer or infrastructure errors:
a call with no tool name, arguments that are not a dict, or an `AuditError` when
the audit write fails. `Gate` is not thread safe; use one gate per thread. Raw
call IDs are checked in memory, and sanitized IDs are persisted atomically with
audit entries and checked after reopening. Sanitization collisions after reopening
can therefore reject a distinct ID. Two distinct ids that differ only inside a redacted
secret sanitise to the same text; both are accepted when neither is pending,
and a second pending call whose sanitised id collides with a pending ask is
denied with the fixed reason `duplicate_sanitised_id` (fail-closed), without
losing the first call.

## Module layout

```
agentgate/
  __init__.py     public exports: Gate, Policy, ToolCall, Decision, PolicyError, AuditError
  models.py       ToolCall, Decision dataclasses
  policy.py       Policy loading, validation, hashing
  risk.py         deterministic risk scoring
  redact.py       credential and PII patterns, redact(), sanitise()
  normalize.py    path, text and tool-name normalization
  matching.py     bounded email-pattern windows
  sql.py          SELECT classifier and conservative table extraction
  taint.py        bounded observation fingerprints and flow matching
  audit.py        SQLite append-only log, hash chain, verify()
  gate.py         Gate.evaluate, Gate.resolve, decision order
  metrics.py      cheap in-process counters and latency percentiles
  decision_log.py JSON decision lines on logger agentgate.decisions
  tracing.py      optional OpenTelemetry span per evaluate(), guarded import
```

Runtime dependencies, pinned in `requirements.txt`: `pyyaml`, `jsonschema`.
Standard library `dataclasses` for data structures. Python 3.12. No other runtime
dependency is required by the core.

## What is NOT in Phase 3

MCP HTTP transport or authentication, an approval endpoint, base64 decoding,
paraphrase detection, taint for fragments under 16 characters, and automatic
observation in the core gate. Integrations must supply actual allowed-read
results to `observe()`; without them no corresponding taint exists. The included
stdio MCP server does this after executing successful file and database reads,
without exposing an observation tool to clients. There is no LLM in the core
and no general-purpose SQL sandbox.

## Design decisions and why

- **Decision in code, not in a prompt.** The whole point of the project. A prompt
  can be overridden by text in tool output; a code check cannot.
- **Deny by default for unknown tools.** A tool the policy never heard of is the
  most dangerous tool. Default `ask` covers known tools with no rule; unknown tools
  are denied outright.
- **Credentials deny, PII only scores.** Sending a live AWS key to a tool is a leak
  with no legitimate form, so it is denied. An email address in an argument can be
  legitimate (sending email to someone), so it raises risk but does not deny.
- **Budget checked before ask.** A human cannot approve a call that violates a hard
  resource limit, so the gate never asks about one.
- **Score is a pure function of call and policy.** An earlier draft let budget
  usage change the score, which meant the same call could score differently at
  different times. That is now fixed: determinism is over call plus policy only,
  and the budget counters are recorded in the decision as a snapshot.
- **Hash-chained audit log with stated limits.** An audit log that can be silently
  edited is not an audit log. The chain plus an independently kept head hash makes
  silent edits detectable. The limits are stated honestly in the threat model.
- **No LLM in the core.** Keeps the gate deterministic, testable, free, and fast.
- **YAML policy, JSON Schema arguments.** Both are boring, readable, and
  standard. A security control that only its author can read will be misconfigured.
- **Regex scans are prefiltered, and invalid input is never scanned.** A pattern
  only runs when a literal it must contain is present, so a long string without
  that literal costs a substring check instead of a regex scan. An overlong
  identifier is rejected without being scanned at all. Policy regexes are
  operator-supplied and must be written to avoid catastrophic backtracking;
  the prefilter is a guard, not a substitute for a sane pattern. As a second
  guard, a pattern with a nested quantifier (a quantifier applied to a group
  containing a quantifier, for example `(a+)+`) is rejected at load time with
  `PolicyError`, because it can backtrack catastrophically on a short input.

## Design review log

The entries below describe each review at the time it happened. Phase 3 later
added SQL classification and persistent duplicate detection and changed the
null-gate baseline as described above.

- 30 Nov 2026: Codex (`$code-review-ai-ai-review`) reviewed the first draft:
  verdict REJECT, 5 blockers, 8 majors, 1 minor. Gemini (independent) reviewed the
  same draft: verdict APPROVE WITH CHANGES, 1 blocker, 3 majors, 3 minors.
  Both agreed on: budget before ask, hash-chain canonical fields and chaining
  resolutions, redaction gaps, encoding cases must be catchable by the documented
  mechanics, latency must be specified with p95/p99. All agreed findings are
  applied in this revision. Single-model findings accepted on coordinator
  verification: PII versus credential separation, resolve-once with recheck,
  allowlist evaluation, input bounds, single-writer fail-closed audit, pydantic
  removal. Full reconciliation: `docs/design-review-reconciliation.md`.

- 30 Nov 2026: code review round on the Phase 1 implementation. Gemini
  (independent) verdict APPROVE WITH CHANGES, 2 majors, 2 minors; both majors
  were refuted by live probes (resolve uses the stored sanitised call id, never
  the caller-supplied value; nested duplicate keys are rejected). Gemma-4 was
  unreachable (upstream 429, three attempts); the substitute Nemotron reasoning
  model produced a looping trace with no verdict and no surviving findings.
  One coordinator finding was fixed: a credential pattern in a dictionary key
  was not denied (redaction already covered keys, the check did not). The
  credential check and the risk score now scan dictionary keys too, and the
  reason names the parent path, never the key text. Full reconciliation:
  `docs/code-review-reconciliation.md`.

- 30 Nov 2026: review round 2, all models on their highest reasoning
  settings. Codex (gpt-6.1-terra, xhigh) verdict NOT READY: 1 blocker,
  8 majors, 3 minors. Gemini (thinking budget 32768) verdict APPROVE, zero
  findings. Groq GPT-OSS-20b verdict APPROVE WITH CHANGES, 2 minors. Every
  finding was verified with a live probe. Fixed: PEM key bodies leaked into
  the redacted output and audit log (whole blocks are now redacted); numeric
  PII bypassed scoring and redaction (numbers are now scanned); redacted
  dictionary keys collided and discarded entries (collision-safe `#2`
  suffixes); a shared structure could expand past the size check (the budget
  is now charged incrementally); an overlong identifier was regex-scanned
  before rejection, taking 47 seconds at 200k chars (overlong identifiers
  are now rejected without scanning, and patterns use a required-literal
  prefilter); an allowlist value with mixed key types crashed evaluation
  with TypeError (values are now validated as JSON at load); `$ref` cycles
  and a nested plain `id` crashed evaluation (cycles are rejected at load,
  only `$id` redirects resolution, only the 2020-12 dialect is accepted).
  Documented, not code-fixed: `query_db` allows any SQL because the gate
  does not parse SQL (the caller must use a read-only connection); duplicate
  detection resets on reopen; two encoding cases are input-validation
  checks; the 7.2 percent bound assumes independent samples; the latency
  test now rotates gates and remeasured p50 0.431 ms. Full reconciliation:
  `docs/round2-review-reconciliation.md`.

- 2 Dec 2026: review round 2b, browser reviews of the 151-test packet.
  ChatGPT (Think mode) verdict NOT READY: 3 majors, 1 minor. QwenWork
  (Qwen4-Max) verdict APPROVE: 7 minors. Gemini (browser, Hydrogen, Thinking
  High) verdict APPROVE: 3 minors. Microsoft Copilot verdict APPROVE, zero
  findings. DeepSeek (DeepThink R1) verdict NOT READY: 1 blocker, 4 majors,
  1 minor. Every finding was verified with a live probe on the current code
  before any fix. Fixed: evaluate now snapshots the arguments once at the
  start and validates the snapshot everywhere (TOCTOU), with a size
  pre-screen so an oversized input is rejected before being copied; the
  policy is deep-frozen at load, so the recorded hash genuinely identifies
  the governing policy; nested-quantifier regex patterns are rejected at
  load; audit read/verify raise `AuditError` on a closed log and a tampered
  schema raises `AuditError` on open; `_cap_redacted` disambiguates colliding
  truncated keys with `#2`/`#3` suffixes; the null gate is a real allow-all
  gate and the then-measured baseline was 38/40 attacks leaked (enc-01 and enc-02
  denied as unknown tools), 40/40 benign allowed; Phase 3 changed the measured
  baseline to 37/40 as described above; a whitespace-only approver
  is rejected; `_valid_arguments` rejects an overlong string on its
  code-point count without encoding it. Already fixed in round 2 and
  confirmed by probe: redacted-key collisions, call-id sanitisation
  collisions, overlong identifier and approver handling, the mixed-key
  allowlist value, the latency gate rotation. Full reconciliation:
  `docs/round2b-browser-review-reconciliation.md`.
