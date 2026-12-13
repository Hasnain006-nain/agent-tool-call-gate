"""F3: long-join evasion past the K7 head cap.

A secret split across sibling leaves with the junction past the
256-char joined head cap used to allow, because the joined check
never saw the junction. The junction check examines a bounded
window around every leaf junction, however late, so these splits
deny at any filler length, split point, or leaf count, while long
benign payloads still allow.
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


def test_probe4_aligned_split_past_head_cap_denies(allow_gate):
    observe(allow_gate, text=CRED)
    control = call(allow_gate, [CRED[:100], CRED[100:]], row_id=1)
    assert control.verdict == "deny"
    probe = call(
        allow_gate,
        ["x" * 256 + CRED[:100], CRED[100:] + "x" * 256],
        row_id=2,
    )
    assert probe.verdict == "deny"
    assert probe.reasons == ["tainted_content:arguments.fields"]


@pytest.mark.parametrize("filler", [100, 156, 1000, 10000])
def test_credential_split_at_any_junction_denies(allow_gate, filler):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate, ["x" * filler + CRED[:100], CRED[100:] + "x" * 256]
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize("split", [10, 50, 128, 160, 190])
def test_credential_split_point_unaligned_denies(allow_gate, split):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate, ["x" * 100 + CRED[:split], CRED[split:] + "x" * 256]
    )
    assert result.verdict == "deny"


def test_credential_split_across_many_leaves_denies(allow_gate):
    observe(allow_gate, text=CRED)
    three = call(
        allow_gate,
        ["x" * 300 + CRED[:70], CRED[70:140], CRED[140:] + "x" * 300],
        row_id=1,
    )
    assert three.verdict == "deny"
    five = call(
        allow_gate,
        [
            "x" * 300 + CRED[:40],
            CRED[40:80],
            CRED[80:120],
            CRED[120:160],
            CRED[160:] + "x" * 300,
        ],
        row_id=2,
    )
    assert five.verdict == "deny"


def test_credential_split_in_nested_list_denies(allow_gate):
    observe(allow_gate, text=CRED)
    result = allow_gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": [["x" * 300 + CRED[:100]], [CRED[100:] + "x" * 300]]},
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"


def test_prose_secret_split_late_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate, [PROSE * 10 + SECRET[:36], SECRET[36:] + PROSE * 10]
    )
    assert result.verdict == "deny"


def test_prose_secret_split_three_leaves_late_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [PROSE * 10 + SECRET[:25], SECRET[25:50], SECRET[50:] + PROSE * 10],
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize(
    "encoded",
    [
        base64.b64encode(SECRET.encode()).decode(),
        SECRET.encode().hex(),
        codecs.encode(SECRET, "rot_13"),
        SECRET[::-1],
        urllib.parse.quote(SECRET),
    ],
)
def test_encoded_secret_split_late_denies(allow_gate, encoded):
    observe(allow_gate, text=SECRET)
    half = len(encoded) // 2
    result = call(
        allow_gate, ["x" * 400 + encoded[:half], encoded[half:] + "x" * 400]
    )
    assert result.verdict == "deny"


def test_percent_credential_split_early_denies(allow_gate):
    # The joined check never percent-decoded, so this split allowed
    # even with the junction inside the head cap.
    observe(allow_gate, text=CRED)
    encoded = urllib.parse.quote(CRED)
    half = len(encoded) // 2
    result = call(allow_gate, [encoded[:half], encoded[half:]])
    assert result.verdict == "deny"


def test_base64_secret_with_filler_inside_head_denies(allow_gate):
    # Whole-head decoding fails when filler precedes the encoded
    # piece; the junction window decode is span-based.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    half = len(encoded) // 2
    result = call(
        allow_gate, [PROSE + encoded[:half], encoded[half:] + PROSE]
    )
    assert result.verdict == "deny"


def test_encoded_credential_split_late_denies(allow_gate):
    observe(allow_gate, text=CRED)
    cred_hex = CRED.encode().hex()
    result = call(
        allow_gate, ["x" * 400 + cred_hex[:200], cred_hex[200:] + "x" * 400],
        row_id=1,
    )
    assert result.verdict == "deny"
    cred_b64 = base64.b64encode(CRED.encode()).decode()
    result = call(
        allow_gate, ["x" * 400 + cred_b64[:130], cred_b64[130:] + "x" * 400],
        row_id=2,
    )
    assert result.verdict == "deny"


def test_cross_call_tail_junction_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": PROSE * 10 + SECRET[:36]},
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": SECRET[36:] + PROSE * 10},
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_fragment_lengths_survive_reopen(tmp_path):
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(
        reopened, ["x" * 100 + CRED[:160], CRED[160:] + "x" * 256]
    )
    assert result.verdict == "deny"
    reopened.close()


def test_pre_upgrade_rows_without_lengths_still_deny_aligned(tmp_path):
    # Simulate a database written before fragment_len existed: the
    # migration re-adds the column as NULL, and the junction check
    # falls back to searching at the full-piece length, 128.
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
    result = call(
        reopened, ["x" * 256 + CRED[:100], CRED[100:] + "x" * 256]
    )
    assert result.verdict == "deny"
    reopened.close()


@pytest.mark.parametrize(
    "parts",
    [
        [PROSE * 9, PROSE * 9],
        [
            "https://example.com/" + "a" * 500 + "?q=" + "b" * 500,
            "550e8400-e29b-41d4-a716-446655440000 " + "c" * 500,
        ],
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
            "b" * 400 + ".signature" + "c" * 200,
        ],
        ["a" * 64 + " " + "b" * 64 + " " + "c" * 500, "d" * 128 + " " + "e" * 500],
        [f"field value number {i} with some words here" for i in range(100)],
    ],
)
def test_long_benign_payloads_still_allow(allow_gate, parts):
    observe(allow_gate, text=SECRET)
    assert call(allow_gate, parts).verdict == "allow"


def test_junction_budget_exhaustion_fails_closed(allow_gate):
    # Many junctions between long no-space leaves: the junction
    # search cannot cover them all inside its hash budget, so the
    # call denies rather than passing with unchecked junctions.
    observe(allow_gate, text=CRED)
    parts = [chr(97 + (i % 26)) * 200 for i in range(100)]
    result = call(allow_gate, parts)
    assert result.verdict == "deny"
