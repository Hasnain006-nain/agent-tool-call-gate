"""Issue #12: benign leaf interleaved between secret pieces.

The junction check examined consecutive string leaves only, so a
secret split around an intervening benign leaf was not contiguous
in the stream and the call allowed. The skip-junction check also
joins leaf pairs separated by up to eight intervening leaves, as
if they were adjacent, under the same hash budgets. The limits
pinned here are the ones that remain: more than eight intervening
leaves, many small credential pieces no pair of which contains a
whole fragment, and a benign call between the piece calls.
"""

import base64
import codecs
import sqlite3
import urllib.parse

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate

CRED = base64.b64encode(bytes(range(150))).decode()  # 200 chars
SECRET = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)
PROSE = (
    "The garden club meets on Sunday mornings to tend roses and "
    "dahlias beside the old stone wall after lunch. "
)


@pytest.fixture()
def allow_gate(tmp_path):
    """Gate whose update_row action is allow, so only taint decides."""
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    yield gate
    gate.close()


def call(gate, parts, row_id=1):
    fields = {f"part{i}": part for i, part in enumerate(parts)}
    return gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": row_id,
            "fields": {"parts": fields},
        },
        agent_id="alice",
    )


def test_credential_interleaved_benign_leaf_denies(allow_gate):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate,
        ["x" * 300 + CRED[:100], PROSE, CRED[100:] + "x" * 300],
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]


@pytest.mark.parametrize("split", [10, 50, 128, 160, 190])
def test_credential_interleaved_split_point_denies(allow_gate, split):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate,
        ["x" * 100 + CRED[:split], "hello world", CRED[split:] + "x" * 256],
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize("benign_leaves", [1, 2, 4, 8])
def test_credential_interleaved_many_benign_leaves_denies(
    allow_gate, benign_leaves
):
    observe(allow_gate, text=CRED)
    parts = [CRED[:100]] + [PROSE] * benign_leaves + [CRED[100:]]
    assert call(allow_gate, parts).verdict == "deny"


def test_credential_three_pieces_interleaved_denies(allow_gate):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate,
        [
            CRED[:70],
            PROSE,
            CRED[70:140],
            "another benign field value here",
            CRED[140:],
        ],
    )
    assert result.verdict == "deny"


def test_prose_three_pieces_interleaved_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [SECRET[:25], PROSE, SECRET[25:50], "benign note here", SECRET[50:]],
    )
    assert result.verdict == "deny"


def test_short_prose_interleaved_denies(allow_gate):
    observe(allow_gate, text="Alpha bravo charlie delta echo foxtrot.")
    result = call(
        allow_gate,
        ["Alpha bravo char", "hello world", "lie delta echo foxtrot."],
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize(
    "encoded",
    [
        codecs.encode(CRED, "rot_13"),
        CRED.encode().hex(),
        base64.b64encode(CRED.encode()).decode(),
        urllib.parse.quote(CRED),
    ],
)
def test_encoded_credential_interleaved_denies(allow_gate, encoded):
    observe(allow_gate, text=CRED)
    half = len(encoded) // 2
    result = call(allow_gate, [encoded[:half], PROSE, encoded[half:]])
    assert result.verdict == "deny"


def test_rot13_prose_three_pieces_interleaved_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [
            codecs.encode(SECRET[:25], "rot_13"),
            PROSE,
            codecs.encode(SECRET[25:50], "rot_13"),
            PROSE,
            codecs.encode(SECRET[50:], "rot_13"),
        ],
    )
    assert result.verdict == "deny"


def test_tail_piece_benign_leaf_then_piece_denies(tmp_path):
    # Piece one left in an earlier allowed call; this call puts a
    # benign leaf before piece two. The buffer tail is a segment,
    # so the skip-junction joins tail to piece two.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=CRED)
    first = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": "x" * 300 + CRED[:100]},
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"note": PROSE, "part": CRED[100:] + "x" * 300},
        },
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


@pytest.mark.parametrize(
    "parts",
    [
        [PROSE, PROSE * 2, PROSE],
        [f"field value number {i} with some words here" for i in range(100)],
        [f"550e8400-e29b-41d4-a716-{i:012d}" for i in range(5)],
        [
            "https://example.com/" + "a" * 200,
            PROSE,
            "550e8400-e29b-41d4-a716-446655440000",
            "ordinary status note for the team",
        ],
    ],
)
def test_benign_multi_field_writes_still_allow(allow_gate, parts):
    observe(allow_gate, text=SECRET)
    assert call(allow_gate, parts).verdict == "allow"


def test_legacy_rows_without_lengths_interleaved_aligned_denies(tmp_path):
    # Pre-upgrade rows have no stored fragment lengths (issue
    # #14); the skip-junction searches at the 128 fallback, so an
    # aligned interleaved split still denies after reopening.
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("ALTER TABLE taint DROP COLUMN fragment_len")
    connection.commit()
    connection.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(reopened, [CRED[:100], PROSE, CRED[100:]])
    assert result.verdict == "deny"
    reopened.close()


def test_limit_more_than_eight_benign_leaves_allows(allow_gate):
    # Pinned limit: the skip-junction spans at most eight
    # intervening leaves. Nine benign leaves between the pieces
    # still evade; widening the span costs pairs on every
    # multi-field write, so the bound is documented, not hidden.
    observe(allow_gate, text=CRED)
    parts = [CRED[:100]] + [PROSE] * 9 + [CRED[100:]]
    assert call(allow_gate, parts).verdict == "allow"


def test_limit_many_small_credential_pieces_interleaved_allows(allow_gate):
    # Pinned limit: twenty-character pieces separated by benign
    # leaves. No pair of pieces contains a whole stored fragment
    # (128 or 72 chars), and the check joins pairs, not arbitrary
    # subsequences, so this still evades.
    observe(allow_gate, text=CRED)
    parts = []
    for start in range(0, 200, 20):
        parts.append(CRED[start : start + 20])
        parts.append(PROSE)
    assert call(allow_gate, parts[:-1]).verdict == "allow"


def test_limit_many_small_prose_pieces_interleaved_allows(allow_gate):
    # Pinned limit, prose form: fifteen-character pieces cut
    # every content word, so no pair of pieces holds a whole
    # four-word shingle and the sentence fragment is not a
    # stored no-space piece. Pair joins cannot see it.
    observe(allow_gate, text=SECRET)
    parts = []
    for start in range(0, len(SECRET), 15):
        parts.append(SECRET[start : start + 15])
        parts.append("note here")
    assert call(allow_gate, parts[:-1]).verdict == "allow"


def test_limit_separately_encoded_pieces_interleaved_allows(allow_gate):
    # Pinned limit: each piece base64-encoded on its own, padding
    # included, is not one encoded stream split at a junction.
    # Decoding either leaf alone yields half a fragment, which
    # matches nothing stored. A single encoded stream split
    # across the benign leaf denies, above.
    observe(allow_gate, text=CRED)
    parts = [
        base64.b64encode(CRED[:100].encode()).decode(),
        PROSE,
        base64.b64encode(CRED[100:].encode()).decode(),
    ]
    assert call(allow_gate, parts).verdict == "allow"


def test_limit_benign_call_between_piece_calls_allows(tmp_path):
    # Pinned limit: a whole benign call between the piece calls
    # buries piece one inside the recent-payload buffer tail, so
    # it is no longer at a segment boundary the skip-junction can
    # join from. This is the tail-buffer limit of issue #13.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=CRED)
    verdicts = []
    for content in ["x" * 300 + CRED[:100], PROSE, CRED[100:] + "x" * 300]:
        result = gate.evaluate(
            tool="write_file",
            arguments={"path": "/tmp/notes.txt", "content": content},
            agent_id="alice",
        )
        verdicts.append(result.verdict)
    assert verdicts == ["allow", "allow", "allow"]
    gate.close()


def test_worst_case_work_per_call_is_bounded_and_pinned():
    # Worst case when the consecutive junction check and the
    # skip-junction check both run in one call (issue #17
    # interaction): at most 512 consecutive junctions and 4,096
    # skip pairs are examined, and the hash budgets total
    # 4,096 + 4,096 consecutive plus 16,384 + 8,192 skip =
    # 32,768 hashes. Budgets are checked after each junction or
    # pair, so spend can pass a budget only by that one
    # junction's or pair's bounded window work, and then the
    # call fails closed. Separate budgets mean neither check
    # starves the other.
    from agentgate import taint

    assert taint._JUNCTION_MAX == 512
    assert taint._SKIP_JUNCTION_MAX_INTERVENING == 8
    assert taint._SKIP_JUNCTION_MAX_PAIRS == 4096
    assert taint._JUNCTION_HASH_BUDGET == 4096
    assert taint._JUNCTION_DECODE_HASH_BUDGET == 4096
    assert taint._SKIP_JUNCTION_HASH_BUDGET == 16384
    assert taint._SKIP_JUNCTION_DECODE_HASH_BUDGET == 8192
    assert (
        taint._JUNCTION_HASH_BUDGET
        + taint._JUNCTION_DECODE_HASH_BUDGET
        + taint._SKIP_JUNCTION_HASH_BUDGET
        + taint._SKIP_JUNCTION_DECODE_HASH_BUDGET
        == 32768
    )


def test_junction_cap_exhaustion_fails_closed(allow_gate):
    # More benign leaves than the junction cap: unchecked
    # junctions must never pass as clean, so the call denies
    # rather than allowing.
    observe(allow_gate, text=SECRET)
    parts = [f"ordinary status note {i}" for i in range(600)]
    assert call(allow_gate, parts).verdict == "deny"


def test_skip_budget_exhaustion_fails_closed(allow_gate):
    # Many distinct long no-space leaves drive the fragment and
    # encoded searches into their budgets; exhaustion denies
    # instead of passing unchecked pairs.
    observe(allow_gate, text=CRED)
    parts = [
        base64.b64encode(bytes([i]) * 150).decode() for i in range(100)
    ]
    assert call(allow_gate, parts).verdict == "deny"
