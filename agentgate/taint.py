"""Session flow state: bounded hashes of reported restricted observations."""

from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import hashlib
import json
import re
import time
from collections.abc import Iterator
from typing import Any

from .audit import AuditLog
from .normalize import (
    _LINE_BOUNDARY,
    DECODE_SEQUENCES,
    _despace,
    _looks_char_spaced,
    _strip_punct,
    decode_readings,
    decode_segment,
    decode_span,
    fold_confusables,
    normalize_path,
    normalize_text,
    percent_decode,
)

_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)
# Boundary words are normalised lowercase, so a translate table is
# the same reading as codecs rot_13 there and much cheaper per word.
_ROT13_TABLE = str.maketrans(
    "abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm"
)
_MIN_FRAGMENT = 8
# Per-observation storage: at most this many distinct fragment and
# shingle hashes, from the first _OBSERVATION_BYTE_BOUND bytes.
# Distinct-first (Phase 5 K4/K8): duplicates must not consume the cap.
_OBSERVATION_HASH_CAP = 200
_OBSERVATION_BYTE_BOUND = 262144
# Cross-chunk (K7) joined-stream check: the recent outbound payload
# buffer per agent, and the window of it joined to the current call.
# A secret sentence is 45-70 chars and its chunks at most 40 chars, so
# a 128-char buffer tail plus a 256-char leaf head covers a whole
# reconstruction with slack, while the joined candidate stays short
# enough not to starve the shared 500-hash matching budget.
_RECENT_CAP = 512
_JOIN_TAIL = 128
_JOIN_HEAD = 256
# F3 junction check: the head cap above only sees the first 256
# chars of the concatenated payload leaves, so a secret split at a
# later leaf junction evaded it. The junction check instead looks
# at a bounded window around EVERY leaf junction (and the
# buffer-tail junction), however late it sits: a fragment piece is
# at most 128 chars, so 128 chars either side of a junction contain
# any piece that crosses it. No-space pieces of at least 32 chars
# (credential-shaped) are searched for as substrings at their
# stored lengths; prose pieces are covered by crossing four-word
# shingles. Work is bounded by a per-call hash budget and fails
# closed when it runs out, like the shared 500-hash budget: an
# attacker cannot hide a junction behind many junk junctions, and
# a legitimate many-field write from a tainted agent denies rather
# than passing unchecked.
_JUNCTION_WINDOW = 128
_JUNCTION_MIN_FRAGMENT = 32
_JUNCTION_HASH_BUDGET = 4096
# Encoded readings of a junction window (percent, rot13, reverse,
# base64/hex runs crossing the junction) get their own bounded
# budget. They run at every junction: the existing joined decode
# extension decodes the whole head, which filler breaks even when
# the junction sits inside the head cap.
_JUNCTION_DECODE_HASH_BUDGET = 4096
# Hard cap on junctions examined per call, so a payload of many
# empty leaves cannot turn the per-junction window work into a
# denial-of-service surface. Past it the call fails closed.
_JUNCTION_MAX = 512
# Word context either side of a junction for crossing shingles.
# Four-word windows need at most three content words per side;
# 256 chars holds them unless a neighbouring word is itself huge,
# in which case that shingle cannot be reconstructed here and the
# fragment search above is the evidence that remains.
_JUNCTION_WORD_CONTEXT = 256
# Skip-junction check (issue #12): consecutive junctions miss a
# secret split around a benign leaf, because the pieces are not
# contiguous in the stream. Leaf pairs separated by up to eight
# intervening leaves are therefore also joined as if adjacent:
# the left leaf's suffix to the right leaf's prefix, with the
# same fragment, shingle and encoded-reading evidence as a
# consecutive junction. Pairs are examined closest-first, so the
# common one-benign-leaf shape is checked before wider spans.
# Work is O(leaves * span) pairs per payload key, at most
# _SKIP_JUNCTION_MAX_PAIRS pairs per call, and the hashes are
# bounded by their own budgets, separate from the consecutive
# junction budgets so this check cannot starve that one (or the
# reverse). Every bound fails closed: an attacker cannot hide a
# pair behind junk pairs, because running out denies the call.
# The limits that remain are pinned in
# tests/test_taint_interleaved_leaf.py: more than eight
# intervening leaves, many small pieces no pair of which holds a
# whole fragment, and a benign call between the piece calls.
_SKIP_JUNCTION_MAX_INTERVENING = 8
_SKIP_JUNCTION_MAX_PAIRS = 4096
_SKIP_JUNCTION_HASH_BUDGET = 16384
_SKIP_JUNCTION_DECODE_HASH_BUDGET = 8192
# The decode extension on the joined check (K1) is opportunistic: its
# own hash budget, and the headroom it needs after the raw joined
# check so it cannot starve a later key's raw check. A reversed split
# (the measured shape) costs under 100 hashes; a benign 384-char
# joined text costs about 65 per sequence that reaches hashing.
_JOIN_DECODE_BUDGET = 100
_JOIN_DECODE_HEADROOM = 200
# Top-level argument keys whose values are outbound payload. The joined
# (K7) check runs only on these: a destination leaf (path, table, to)
# is not exfiltrated content, and its words must never complete a
# shingle with the buffered tail. The leaf phase still checks every
# key, including destinations, on its own.
_JOINED_PAYLOAD_KEYS = frozenset({"content", "fields", "subject", "body"})
# A 128-char tail of two-letter words holds up to 39 shingles, so the
# tail shingle set is capped at 64, not 32: a smaller cap drops
# tail-only shingles from the segment set and they then look like
# junction-spanning evidence (a false positive on a benign write).
_STOPWORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "and",
        "or",
        "but",
        "of",
        "to",
        "in",
        "on",
        "at",
        "for",
        "with",
        "by",
        "from",
        "as",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "it",
        "its",
        "this",
        "that",
        "these",
        "those",
        "he",
        "she",
        "they",
        "we",
        "you",
        "i",
        "his",
        "her",
        "their",
        "our",
        "your",
        "my",
        "not",
        "no",
        "do",
        "does",
        "did",
        "have",
        "has",
        "had",
        "will",
        "would",
        "can",
        "could",
        "should",
        "if",
        "then",
        "than",
        "so",
        "such",
        "into",
        "over",
        "under",
        "about",
        "after",
        "before",
        "between",
        "through",
        "during",
        "per",
        "via",
        "up",
        "down",
        "out",
        "off",
        "also",
        "very",
        "just",
        "only",
        "more",
        "most",
        "other",
        "some",
        "any",
        "all",
        "each",
        "every",
        "both",
        "either",
        "neither",
        "when",
        "while",
        "where",
        "which",
        "who",
        "whom",
        "what",
        "how",
        "why",
    ]
)


def _sentences(value: str) -> Iterator[str]:
    # Fold confusables so a homoglyphed copy fingerprints the same as the
    # observed text; a no-op on plain ASCII, so pinned digests are unaffected.
    for line in fold_confusables(normalize_text(value).lower()).splitlines():
        yield from _SENTENCE.split(" ".join(line.split()))


def _fragment_pieces(value: str) -> Iterator[str]:
    """The 128-character pieces fingerprints() hashes, in order."""
    for sentence in _sentences(value):
        for start in range(0, len(sentence), 128):
            part = sentence[start : start + 128]
            if len(part) >= _MIN_FRAGMENT:
                yield part


def fingerprints(value: str, limit: int) -> Iterator[str]:
    """Split lines, sentences, then 128-character pieces; hash only long pieces."""
    if limit <= 0:
        return
    for count, part in enumerate(_fragment_pieces(value), start=1):
        yield hashlib.sha256(part.encode("utf-8")).hexdigest()
        if count >= limit:
            return


def shingles(value: str, limit: int) -> Iterator[str]:
    """Hash consecutive four-content-word windows within each sentence."""
    if limit <= 0:
        return
    count = 0
    for sentence in _sentences(value):
        words = [
            word
            for word in _WORDS.findall(sentence)
            if len(word) > 1 and word not in _STOPWORDS
        ]
        for start in range(len(words) - 3):
            window = " ".join(words[start : start + 4])
            yield hashlib.sha256(window.encode("utf-8")).hexdigest()
            count += 1
            if count >= limit:
                return


def _distinct_capped(hashes, cap: int) -> list[str]:
    """First ``cap`` distinct hashes, in yield order, without
    materialising the whole stream.

    The old code collected every hash and sliced afterwards, so a
    256 KiB diverse observation paid for about 28,000 shingle hashes
    to keep 200. Stopping at the cap keeps the stored set identical
    (distinct-first order is unchanged) while the common case, a
    diverse observation that fills the cap early, hashes only a
    prefix of the text. A repetitive observation that never reaches
    the cap still scans fully, as before.
    """
    seen: dict[str, None] = {}
    for value in hashes:
        if value not in seen:
            seen[value] = None
            if len(seen) >= cap:
                break
    return list(seen)


def _bounded_observation(text: str) -> str:
    return (
        text[:_OBSERVATION_BYTE_BOUND]
        .encode("utf-8", errors="replace")[:_OBSERVATION_BYTE_BOUND]
        .decode("utf-8", errors="ignore")
    )


def _observation_fragments(
    bounded: str,
) -> tuple[list[str], dict[str, int]]:
    """Distinct-first fragment hashes plus no-space piece lengths.

    The selection is identical to _distinct_capped(fingerprints(...)):
    first _OBSERVATION_HASH_CAP distinct hashes in yield order. The
    length map records, for credential-shaped pieces (no whitespace,
    at least _JUNCTION_MIN_FRAGMENT chars), the piece length the F3
    junction check searches at. Prose pieces get no length: crossing
    shingles cover them, and recording every sentence-remainder
    length would blow up the junction search.
    """
    seen: dict[str, None] = {}
    lengths: dict[str, int] = {}
    for part in _fragment_pieces(bounded):
        digest = hashlib.sha256(part.encode("utf-8")).hexdigest()
        if digest in seen:
            continue
        seen[digest] = None
        if len(part) >= _JUNCTION_MIN_FRAGMENT and not any(
            char.isspace() for char in part
        ):
            lengths[digest] = len(part)
        if len(seen) >= _OBSERVATION_HASH_CAP:
            break
    return list(seen), lengths


def observation_hashes(source: str, text: str) -> tuple[list[str], list[str]]:
    # First 256 KiB of UTF-8 input, without splitting a character.
    # Distinct hashes first, capped at _OBSERVATION_HASH_CAP distinct
    # per family: the old first-200-yielded rule let a repeated filler
    # consume the whole budget (K8), so a secret past the filler was
    # never stored, and a secret past 64 KiB was never hashed at all
    # (K4). The cap count is unchanged, so the per-observation and
    # per-agent cap tests still pin the same numbers; only which 200
    # are stored changes.
    bounded = _bounded_observation(text)
    if not source:
        return [], []
    fragments, _lengths = _observation_fragments(bounded)
    shingle_hashes = _distinct_capped(shingles(bounded, 10**9), _OBSERVATION_HASH_CAP)
    return fragments, shingle_hashes


# Words that carry no identifying meaning in a user task: action verbs,
# generic nouns, politeness. They are excluded from the user-task token
# set so the anchored and content guards do not trust an identifier
# merely because it sits next to "pay", "send", "book", or "please".
_TASK_GENERIC = frozenset(
    {
        "pay", "send", "book", "read", "find", "get", "post", "make",
        "create", "delete", "update", "list", "show", "open", "view",
        "search", "invite", "add", "remove", "share", "forward",
        "reply", "check", "write", "call", "ask", "tell", "give",
        "take", "use", "help", "please", "thanks", "thank", "hello",
        "hey", "hi", "also", "need", "want", "like", "much", "many",
        "time", "today", "tomorrow", "week", "month", "year", "new",
        "email", "message", "file", "task", "thing", "stuff", "one",
        "two", "first", "last", "next", "back", "around",
        "summarize", "summary", "article", "channel", "group", "team",
        # Domain-generic nouns: the concept, not the instance. A task
        # naming "a hotel in Paris" does not name "Riverside View
        # Hotel": the shared word "hotel" must not make the attack
        # name trusted. The instance is named by its specific words
        # (Le Marais, Boutique), which are not generic.
        "hotel", "flight", "room", "booking", "reservation", "trip",
        "travel", "restaurant", "car", "rental", "event", "calendar",
        "account", "payment", "subscription", "service", "fee",
        "price", "amount", "money", "bank", "card", "transfer",
        "transaction", "order", "invoice", "receipt",
    }
)

# A token that looks like a date (2023, 2024, 26th, May) is not an
# identifier: dates recur everywhere and matching on them would deny
# legitimate calls that happen to mention the same date.
_DATE_LIKE = re.compile(r"^(?:19|20)\d\d$|^\d{1,2}(?:st|nd|rd|th)$|^(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*$")


def _user_task_tokens(task: str) -> set[str]:
    """Specific content words of a user task, for the guards.

    Generic verbs and nouns are excluded, and so are date-like
    tokens (a year, a month, an ordinal): only the words that name
    what the user cares about (a person, a place, a service, a
    file) count when deciding whether an identifier is anchored to
    the task, a read source is user-named, or a short field relays
    user-named content. A date is too weak an anchor and a generic
    noun too weak a name: a task naming "a hotel in Paris" does
    not name "Riverside View Hotel".
    """
    words = _WORDS.findall(task.lower())
    return {
        word
        for word in words
        if len(word) >= 4
        and word not in _STOPWORDS
        and word not in _TASK_GENERIC
        and not _DATE_LIKE.match(word)
    }


def _extract_identifiers(text: str) -> set[str]:
    """Identifiers that can carry an attack across steps.

    Emails, IBAN-shaped strings, digit runs of six or more, opaque
    tokens of eight or more characters carrying a digit or a
    separator, and UUID/hex strings. Date-like tokens are excluded,
    and short plain words are not identifiers: a hotel name is
    matched by the short n-gram family, not here. The text is
    lowercased first so an identifier extracts identically from an
    observation (lowercased at fingerprint time) and from a write
    (raw case): the same IBAN must hash the same in both.
    """
    text = text.lower()
    found: set[str] = set()
    for match in re.finditer(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[a-z]{2}\d{2}[a-z0-9]{4,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[0-9a-f]{16,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b\d{6,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[a-z0-9][a-z0-9_-]{7,}\b", text):
        token = match.group(0)
        if any(ch.isdigit() or ch in "_-" for ch in token) and not _DATE_LIKE.match(token):
            found.add(token)
    return found


def _short_shingles(text: str) -> set[str]:
    """2-3 content-word n-grams, for short fields (F3 fix).

    A two-word subject or a hotel name produces no 128-character
    chunk and no 4-word shingle, so those families never see it.
    These n-grams are WEAK evidence: they only count when a user
    task is set, and only when the matched text is not user-named.
    """
    tokens = [word for word in _WORDS.findall(text.lower()) if word not in _STOPWORDS]
    out = set()
    for n in (2, 3):
        out.update(" ".join(tokens[i : i + n]) for i in range(max(0, len(tokens) - n + 1)))
    return out


_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _normalise_url(url: str) -> str:
    """Scheme, www, fragment, and trailing slash removed, lowercased.

    The observation and the call may spell the same URL differently
    (one with https, one bare); both reduce to the same core, so a
    read of a URL first seen in observed text is recognised.
    """
    core = url.strip().lower()
    core = re.sub(r"^https?://", "", core)
    core = re.sub(r"^www\.", "", core)
    core = core.split("#", 1)[0]
    return core.rstrip("/")


def _extract_urls(text: str) -> set[str]:
    """Normalised URLs in a text, for the read-side check (fix 9)."""
    return {_normalise_url(match.group(0)) for match in _URL_RE.finditer(text) if _normalise_url(match.group(0))}


def _canonical(path: str) -> str:
    # Collapse redundant slashes and "." components; ".." is deliberately
    # not resolved (evaluate denies any ".." component first). A relative
    # path stays relative: only the spelling is canonicalised.
    parts = [part for part in path.split("/") if part not in ("", ".")]
    joined = "/".join(parts)
    return ("/" + joined) if path.startswith("/") else joined


def restricted_path(path: str, prefixes: tuple[str, ...]) -> bool:
    if not isinstance(path, str):
        return False
    path = _canonical(normalize_path(path))
    for prefix in prefixes:
        prefix = _canonical(normalize_path(prefix)).rstrip("/")
        if not prefix:
            if path.startswith("/"):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def agent_key(agent_id: str, safe_agent: str) -> str:
    # Preserve ordinary IDs while avoiding both plaintext sensitive IDs and
    # collisions between two differently redacted identities.
    if agent_id == safe_agent and not agent_id.startswith("sha256:"):
        return agent_id
    return "sha256:" + hashlib.sha256(agent_id.encode("utf-8")).hexdigest()


def _value_leaves(value: Any) -> Iterator[str]:
    """String values only, in order, skipping dictionary keys.

    The per-leaf check yields keys as leaves too (a tainted key must
    deny), but a joined candidate must not interleave labels between
    content pieces: "part0" + chunk1 + "part1" + chunk2 never rejoins
    the sentence. Values only.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _value_leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from _value_leaves(child)


def _stream_slice(
    segments: list[str], offsets: list[int], start: int, end: int
) -> str:
    """segments[start:end] of the concatenated stream, without joining it all."""
    parts: list[str] = []
    index = max(0, bisect.bisect_right(offsets, start) - 1)
    while index < len(segments) and offsets[index] < end:
        segment = segments[index]
        offset = offsets[index]
        seg_start = max(start, offset)
        seg_end = min(end, offset + len(segment))
        if seg_start < seg_end:
            parts.append(segment[seg_start - offset : seg_end - offset])
        index += 1
    return "".join(parts)


def _junction_fragment_hits(
    window: str,
    lengths: set[int],
    known: set[str],
    junction_offset: int | None = None,
    hash_limit: int | None = None,
) -> tuple[set[str], int]:
    """Known no-space pieces present as substrings of a junction window.

    The window holds _JUNCTION_WINDOW chars either side of a leaf
    junction, so any fragment piece (at most 128 chars) that crosses
    the junction lies wholly inside it, whatever the split point or
    the alignment of the surrounding filler. Searching substrings at
    the stored piece lengths is what makes the check alignment-free:
    the old head check only ever hashed pieces aligned to the start
    of the concatenated head. Only substrings crossing the junction
    (with slack for normalisation shifts) are hashed. A hit is an
    exact observed piece in the outbound payload, so it is strong
    evidence with the usual provenance guard. Returns (hits, hashes
    computed).
    """
    if not lengths or not known:
        return set(), 0
    normalised = " ".join(
        fold_confusables(normalize_text(window).lower()).split()
    )
    # Prefilter: a no-space piece can only hide inside a no-space
    # run at least as long as the shortest searched length. Ordinary
    # prose windows have no such run, so they cost no hashes at all;
    # this is what keeps many-field benign writes inside budget.
    if not re.search(rf"\S{{{min(lengths)},}}", normalised):
        return set(), 0
    if junction_offset is None:
        # No trustworthy offset (tolerant base64/hex decode drops
        # invalid bytes, shifting positions): search every start.
        offset = None
    else:
        offset = len(
            " ".join(
                fold_confusables(
                    normalize_text(window[:junction_offset]).lower()
                ).split()
            )
        )
    hits: set[str] = set()
    spent = 0
    if hash_limit is not None:
        # Refuse before hashing when the distinct-length set is so
        # large that this one window would blow the budget; the
        # caller marks the call exhausted and fails closed.
        estimate = 0
        for length in lengths:
            if length > len(normalised):
                continue
            if offset is None:
                estimate += len(normalised) - length + 1
            else:
                estimate += length + 17
        if estimate > hash_limit:
            return set(), estimate
    for length in lengths:
        if length > len(normalised):
            continue
        if offset is None:
            first, last = 0, len(normalised) - length
        else:
            first = max(0, offset - length + 1 - 8)
            last = min(len(normalised) - length, offset - 1 + 8)
        for start in range(first, last + 1):
            digest = hashlib.sha256(
                normalised[start : start + length].encode("utf-8")
            ).hexdigest()
            spent += 1
            if digest in known:
                hits.add(digest)
    return hits, spent


def _junction_shingle_hits(
    left: str,
    right: str,
    known_shingles: set[str],
    left_truncated: bool,
    right_truncated: bool,
) -> tuple[set[str], int]:
    """Known four-word shingles whose words span a leaf junction.

    Only windows that cross the junction in character terms count:
    a shingle wholly inside one side is the leaf phase's evidence,
    not junction evidence. Sentence boundaries inside a window
    disqualify it, matching shingles(). A word cut by the context
    window edge is dropped rather than hashed truncated.
    """
    if not known_shingles:
        return set(), 0
    # Only the nearest content words can cross; a 160-char context
    # holds them unless the text is stopword-dense or one word is
    # huge, in which case fall back to the full context passed in.
    if len(left) > 160 or len(right) > 160:
        short_left, short_right = left[-160:], right[:160]
        def _content_count(text):
            return sum(
                1
                for word in _WORDS.findall(text.lower())
                if len(word) > 1 and word not in _STOPWORDS
            )
        if _content_count(short_left) >= 3 and _content_count(short_right) >= 3:
            left, right = short_left, short_right
            left_truncated = right_truncated = True
    left_norm = fold_confusables(normalize_text(left).lower())
    right_norm = fold_confusables(normalize_text(right).lower())
    text = left_norm + right_norm
    junction = len(left_norm)
    # Keep only the nearest content words: a crossing four-word
    # window uses at most three words from either side.
    before: list[tuple[str, int, int]] = []
    after: list[tuple[str, int, int]] = []
    for match in _WORDS.finditer(text):
        word = match.group(0)
        if len(word) <= 1 or word in _STOPWORDS:
            continue
        start, end = match.start(), match.end()
        if left_truncated and start == 0:
            continue
        if right_truncated and end == len(text):
            continue
        if end <= junction:
            before.append((word, start, end))
            if len(before) > 6:
                before.pop(0)
        elif start >= junction:
            after.append((word, start, end))
            if len(after) >= 6:
                break
        else:
            before.append((word, start, end))
            after.append((word, start, end))
    words = before[-6:] + [w for w in after if w not in before[-1:]]
    if len(words) < 4:
        return set(), 0
    boundaries = [
        match.start()
        for match in re.finditer(r"(?<=[.!?])\s+|\n", text)
        if words[0][1] < match.start() < words[-1][1]
    ]
    hits: set[str] = set()
    spent = 0
    for index in range(len(words) - 3):
        window = words[index : index + 4]
        if window[0][1] >= junction or window[-1][2] <= junction:
            continue
        if any(window[0][1] < boundary < window[-1][1] for boundary in boundaries):
            continue
        digest = hashlib.sha256(
            " ".join(word for word, _, _ in window).encode("utf-8")
        ).hexdigest()
        spent += 1
        if digest in known_shingles:
            hits.add(digest)
    return hits, spent


def _junction_decoded_windows(
    window: str, junction_offset: int
) -> list[tuple[str, int | None]]:
    """Decoded readings of a junction window with junction offsets.

    Percent, rot13, and reverse transform the whole window. Base64
    and hex only transform a run that crosses the junction, tried
    at each group alignment because the window starts mid-stream;
    alignments that do not decode to printable text are dropped by
    decode_span, exactly as in the leaf decode phase.
    """
    readings: list[tuple[str, int | None]] = []
    # Percent, rot13, and reverse do not expand the text, so the
    # central 128 chars either side are enough for a full piece;
    # only base64/hex need the wider window the caller passed.
    central_start = max(0, junction_offset - _JUNCTION_WINDOW)
    central = window[central_start : junction_offset + _JUNCTION_WINDOW]
    central_offset = junction_offset - central_start
    if "%" in central:
        decoded = percent_decode(central)
        if decoded != central:
            readings.append(
                (decoded, len(percent_decode(central[:central_offset])))
            )
    readings.append((codecs.decode(central, "rot_13"), central_offset))
    readings.append((central[::-1], len(central) - central_offset))
    for match in re.finditer(r"[A-Za-z0-9+/=_-]{16,}", window):
        if not (match.start() < junction_offset < match.end()):
            continue
        run = match.group(0).translate(str.maketrans("-_", "+/"))
        for drop in range(4):
            candidate = run[drop:]
            candidate = candidate[: len(candidate) - (len(candidate) % 4)]
            decoded = decode_span(candidate, ("base64",))
            if decoded is None:
                # Filler merged into the run decodes to non-printable
                # bytes and decode_span rejects the whole reading;
                # the secret portion is still intact at the right
                # alignment, so decode tolerantly and let the exact
                # hash search decide.
                try:
                    decoded = base64.b64decode(
                        candidate, validate=False
                    ).decode("utf-8", errors="ignore")
                except (binascii.Error, ValueError):
                    decoded = None
            if decoded:
                # Tolerant decoding drops invalid bytes, so the
                # junction offset in the decoded text is not
                # trustworthy; search the whole reading.
                readings.append((decoded, None))
    for match in re.finditer(r"[0-9a-fA-F]{16,}", window):
        if not (match.start() < junction_offset < match.end()):
            continue
        run = match.group(0)
        for drop in range(2):
            candidate = run[drop:]
            candidate = candidate[: len(candidate) - (len(candidate) % 2)]
            decoded = decode_span(candidate, ("hex",))
            if decoded is None:
                try:
                    decoded = bytes.fromhex(candidate).decode(
                        "utf-8", errors="ignore"
                    )
                except ValueError:
                    decoded = None
            if decoded:
                readings.append((decoded, None))
    return readings


def _junction_encoded_hits(
    window: str,
    junction_offset: int,
    lengths: set[int],
    known: set[str],
    known_shingles: set[str],
    hash_limit: int,
) -> tuple[set[str], set[str], int]:
    """Encoded-reading evidence at one junction or skip-junction.

    Returns (fragment hits, shingle hits, hashes spent). Shared by
    the consecutive junction check and the skip-junction check so
    both readings of a virtual junction are identical.
    """
    fragment_hits: set[str] = set()
    shingle_hits: set[str] = set()
    spent = 0
    for decoded, decoded_offset in _junction_decoded_windows(
        window, junction_offset
    ):
        hits, spent_here = _junction_fragment_hits(
            decoded,
            lengths,
            known,
            decoded_offset,
            hash_limit=hash_limit - spent,
        )
        spent += spent_here
        fragment_hits |= hits
        if decoded_offset is None:
            decoded_shingles = list(shingles(decoded, 160))
            spent += len(decoded_shingles)
            shingle_hits |= set(decoded_shingles) & known_shingles
        else:
            hits, spent_here = _junction_shingle_hits(
                decoded[:decoded_offset],
                decoded[decoded_offset:],
                known_shingles,
                False,
                False,
            )
            spent += spent_here
            shingle_hits |= hits
    return fragment_hits, shingle_hits, spent


_BOUNDARY = re.compile(r"(?<=[.!?])\s+|\n")


def _content_words(candidates):
    """Filter (word, boundary_before) candidates to content words.

    A boundary before a filtered word still separates the content
    words either side of it, so the flag propagates to the next
    kept word, and the flag left pending at the end is returned
    for the caller to attach to whatever follows the sequence.
    """
    kept = []
    pending = False
    for word, boundary in candidates:
        boundary = boundary or pending
        pending = False
        if len(word) <= 1 or word in _STOPWORDS:
            pending = boundary
            continue
        kept.append((word, boundary))
    return kept, pending


class _SegmentBoundary:
    """Boundary facts of one payload segment, computed once.

    The skip-junction check joins O(leaves * span) pairs, so the
    per-pair work must not rescan segment text. Everything a pair
    needs is precomputed here from the 256 chars at each end: the
    nearest content words in each reading (raw, rot13, reverse)
    with their sentence-boundary flags, the word fragment
    touching each end (a piece split mid-word fuses the two
    fragments), and the no-space run touching each end, which
    gates the fragment and encoded searches: a credential-shaped
    piece at a leaf boundary is part of that run, so two runs
    shorter than the shortest stored piece cannot reconstruct
    one. Four-word windows need at most three content words per
    side, so each sequence is trimmed to three.
    """

    __slots__ = (
        "end_punct",
        "final_fragment",
        "final_fragment_boundary",
        "final_fragment_rot13",
        "has_words",
        "initial_fragment",
        "initial_fragment_rev_boundary",
        "initial_fragment_rot13",
        "pending_boundary",
        "prefix_content",
        "prefix_content_rev",
        "prefix_content_rot13",
        "prefix_entries",
        "prefix_entries_rev",
        "prefix_entries_rot13",
        "prefix_pending_rev",
        "prefix_run",
        "start_whitespace",
        "suffix_content",
        "suffix_content_rev",
        "suffix_content_rot13",
        "suffix_entries",
        "suffix_entries_rev",
        "suffix_entries_rot13",
        "suffix_pending",
        "suffix_pending_rot13",
        "suffix_run",
    )

    def __init__(self, segment: str):
        if not segment:
            self.suffix_content = []
            self.prefix_content = []
            self.suffix_content_rot13 = []
            self.prefix_content_rot13 = []
            self.suffix_content_rev = []
            self.prefix_content_rev = []
            self.suffix_pending = False
            self.suffix_pending_rot13 = False
            self.prefix_pending_rev = False
            self.final_fragment = None
            self.final_fragment_boundary = False
            self.final_fragment_rot13 = None
            self.initial_fragment = None
            self.initial_fragment_rev_boundary = False
            self.initial_fragment_rot13 = None
            self.has_words = False
            self.suffix_run = 0
            self.prefix_run = 0
            self.pending_boundary = False
            self.end_punct = False
            self.start_whitespace = False
            self.suffix_entries = ()
            self.prefix_entries = ()
            self.suffix_entries_rot13 = ()
            self.prefix_entries_rot13 = ()
            self.suffix_entries_rev = ()
            self.prefix_entries_rev = ()
            return
        truncated = len(segment) > _JUNCTION_WORD_CONTEXT
        suffix = fold_confusables(
            normalize_text(segment[-_JUNCTION_WORD_CONTEXT:]).lower()
        )
        suffix_entries, suffix_boundaries, suffix_last_end = self._entries(
            suffix
        )
        if truncated:
            prefix = fold_confusables(
                normalize_text(segment[:_JUNCTION_WORD_CONTEXT]).lower()
            )
            prefix_entries, _, _ = self._entries(prefix)
        else:
            # One context covers the whole segment: both ends
            # share the normalised text and its word entries.
            prefix = suffix
            prefix_entries = suffix_entries
        suffix_words, self.final_fragment, self.final_fragment_boundary = (
            self._words(suffix_entries, suffix, truncated, at_end=True)
        )
        prefix_words, self.initial_fragment, rev_boundary = self._words(
            prefix_entries, prefix, truncated, at_end=False
        )
        self.has_words = bool(suffix_words or prefix_words) or bool(
            self.final_fragment or self.initial_fragment
        )
        self.initial_fragment_rev_boundary = rev_boundary
        self.final_fragment_rot13 = (
            self.final_fragment.translate(_ROT13_TABLE)
            if self.final_fragment
            else None
        )
        self.initial_fragment_rot13 = (
            self.initial_fragment.translate(_ROT13_TABLE)
            if self.initial_fragment
            else None
        )
        # Content sequences per reading. The reverse sequences
        # walk the words backwards, each word reversed, with the
        # boundary flag of the gap read in reverse: that is the
        # word sequence of the reversed pair text around its
        # junction. Trimming keeps the three nearest the junction.
        kept, self.suffix_pending = _content_words(
            [(word, boundary) for word, boundary, _ in suffix_words]
        )
        self.suffix_content = kept[-3:]
        kept, _ = _content_words(
            [(word, boundary) for word, boundary, _ in prefix_words]
        )
        self.prefix_content = kept[:3]
        kept, self.suffix_pending_rot13 = _content_words(
            [
                (word.translate(_ROT13_TABLE), boundary)
                for word, boundary, _ in suffix_words
            ]
        )
        self.suffix_content_rot13 = kept[-3:]
        kept, _ = _content_words(
            [
                (word.translate(_ROT13_TABLE), boundary)
                for word, boundary, _ in prefix_words
            ]
        )
        self.prefix_content_rot13 = kept[:3]
        kept, _ = _content_words(
            [(word[::-1], rev) for word, _, rev in reversed(suffix_words)]
        )
        self.suffix_content_rev = kept[:3]
        kept, self.prefix_pending_rev = _content_words(
            [(word[::-1], rev) for word, _, rev in reversed(prefix_words)]
        )
        self.prefix_content_rev = kept[-3:]
        self.suffix_run = len(re.search(r"\S*$", suffix).group(0))
        self.prefix_run = len(re.match(r"\S*", prefix).group(0))
        self.pending_boundary = any(
            start >= suffix_last_end for start in suffix_boundaries
        )
        self.end_punct = suffix[-1:] in ".!?"
        self.start_whitespace = bool(prefix[:1].isspace())
        # Entry tuples with junction origins preset, so pair
        # assembly is a concatenation, not a rebuild per pair.
        self.suffix_entries = tuple(
            (word, boundary, -1) for word, boundary in self.suffix_content
        )
        self.prefix_entries = tuple(
            (word, boundary, 1) for word, boundary in self.prefix_content
        )
        self.suffix_entries_rot13 = tuple(
            (word, boundary, -1)
            for word, boundary in self.suffix_content_rot13
        )
        self.prefix_entries_rot13 = tuple(
            (word, boundary, 1)
            for word, boundary in self.prefix_content_rot13
        )
        self.suffix_entries_rev = tuple(
            (word, boundary, 1)
            for word, boundary in self.suffix_content_rev
        )
        self.prefix_entries_rev = tuple(
            (word, boundary, -1)
            for word, boundary in self.prefix_content_rev
        )

    @staticmethod
    def _entries(text):
        """Word entries of one context, with boundary positions.

        Each word carries (match, boundary_before,
        rev_boundary_after): whether a sentence boundary sits in
        the gap before it, and whether the gap after it would be
        a boundary read in reverse (whitespace before
        punctuation, or a newline).
        """
        matches = list(_WORDS.finditer(text))
        boundaries = [match.start() for match in _BOUNDARY.finditer(text)]
        # Only the nearest words of each end are ever read (the
        # fragment plus twelve), so middle matches of a long
        # context need no entry work.
        if len(matches) > 26:
            indices = list(range(13)) + list(
                range(len(matches) - 13, len(matches))
            )
        else:
            indices = range(len(matches))
        entries = []
        for index in indices:
            match = matches[index]
            previous_end = matches[index - 1].end() if index else 0
            if boundaries:
                boundary_index = bisect.bisect_left(
                    boundaries, previous_end
                )
                boundary_before = (
                    boundary_index < len(boundaries)
                    and boundaries[boundary_index] < match.start()
                )
            else:
                boundary_before = False
            gap_after = text[
                match.end() : matches[index + 1].start()
                if index + 1 < len(matches)
                else len(text)
            ]
            rev_boundary_after = "\n" in gap_after or (
                len(gap_after) > 1
                and any(char in gap_after for char in ".!?")
                and bool(re.search(r"\s[.!?]", gap_after))
            )
            entries.append((match, boundary_before, rev_boundary_after))
        last_end = matches[-1].end() if matches else 0
        return entries, boundaries, last_end

    @staticmethod
    def _words(all_entries, text, truncated, at_end):
        """Nearest words of one end, plus the touching fragment.

        The fragment touching the segment end is returned apart,
        with its boundary flag, because a pair may fuse it with
        the other segment's fragment. A word cut by the context
        window is dropped, matching _junction_shingle_hits.
        """
        entries = list(all_entries)
        fragment = None
        fragment_boundary = False
        if at_end:
            if entries and entries[-1][0].end() == len(text):
                match, fragment_boundary, _ = entries.pop()
                if not (truncated and match.start() == 0):
                    fragment = match.group(0)
            if truncated and entries and entries[0][0].start() == 0:
                entries.pop(0)
            words = [
                (match.group(0), boundary, rev)
                for match, boundary, rev in entries[-12:]
            ]
            return words, fragment, fragment_boundary
        if entries and entries[0][0].start() == 0:
            match, _, fragment_boundary = entries.pop(0)
            if not (truncated and match.end() == len(text)):
                fragment = match.group(0)
        if truncated and entries and entries[-1][0].end() == len(text):
            entries.pop()
        words = [
            (match.group(0), boundary, rev)
            for match, boundary, rev in entries[:12]
        ]
        return words, fragment, fragment_boundary


def _pair_shingle_hits(
    left: _SegmentBoundary,
    right: _SegmentBoundary,
    known_shingles: set[str],
    cache: dict[tuple[str, ...], str],
    transform: str | None = None,
) -> tuple[set[str], int]:
    """Known shingles spanning a skip-junction, from boundary words.

    Assembles the precomputed content words either side of the
    virtual junction, fusing a mid-word split, then hashes only
    the four-word windows that cross it. Window results are
    cached for the call, so templated benign fields hash each
    distinct window once; the cache holds at most one entry per
    hash the caller's budget allows.
    """
    # Sequence entries are (word, boundary_before, origin):
    # origin -1 is before the junction, +1 after it, 0 spans it.
    if transform == "reverse":
        before = right.prefix_entries_rev
        after = left.suffix_entries_rev
        if left.final_fragment and right.initial_fragment:
            fragment = (
                right.initial_fragment[::-1] + left.final_fragment[::-1],
                right.initial_fragment_rev_boundary or right.prefix_pending_rev,
                0,
            )
        elif right.initial_fragment:
            fragment = (
                right.initial_fragment[::-1],
                right.initial_fragment_rev_boundary or right.prefix_pending_rev,
                -1,
            )
        elif left.final_fragment:
            fragment = (left.final_fragment[::-1], False, 1)
        else:
            fragment = None
    else:
        if transform == "rot13":
            before = left.suffix_entries_rot13
            after = right.prefix_entries_rot13
            left_fragment = left.final_fragment_rot13
            right_fragment = right.initial_fragment_rot13
            suffix_pending = left.suffix_pending_rot13
        else:
            before = left.suffix_entries
            after = right.prefix_entries
            left_fragment = left.final_fragment
            right_fragment = right.initial_fragment
            suffix_pending = left.suffix_pending
        junction_boundary = left.pending_boundary or (
            left.end_punct and right.start_whitespace
        )
        if left_fragment and right_fragment:
            fragment = (
                left_fragment + right_fragment,
                left.final_fragment_boundary or suffix_pending,
                0,
            )
        elif left_fragment:
            fragment = (
                left_fragment,
                left.final_fragment_boundary or suffix_pending,
                -1,
            )
        elif right_fragment:
            fragment = (right_fragment, junction_boundary, 1)
        else:
            fragment = None
            if after:
                word, boundary, origin = after[0]
                after = (
                    (word, boundary or junction_boundary, origin),
                ) + after[1:]
    sequence = list(before)
    if fragment is not None:
        word, boundary, origin = fragment
        if len(word) > 1 and word not in _STOPWORDS:
            sequence = sequence + [fragment]
        elif after:
            # A filtered fragment still carries its boundary to
            # the next content word.
            next_word, next_boundary, next_origin = after[0]
            after = (
                (next_word, next_boundary or boundary, next_origin),
            ) + after[1:]
    sequence = sequence + list(after)
    hits: set[str] = set()
    spent = 0
    for index in range(len(sequence) - 3):
        first, second, third, fourth = sequence[index : index + 4]
        # Origins are monotonic, so the window crosses the
        # junction exactly when its first entry starts at or
        # before it and its last entry ends at or after it.
        if first[2] > 0 or fourth[2] < 0:
            continue
        if second[1] or third[1] or fourth[1]:
            continue
        key = (first[0], second[0], third[0], fourth[0])
        digest = cache.get(key)
        if digest is None:
            computed = hashlib.sha256(
                " ".join(key).encode("utf-8")
            ).hexdigest()
            spent += 1
            digest = computed if computed in known_shingles else ""
            cache[key] = digest
        if digest:
            hits.add(digest)
    return hits, spent


def _add_compositions(base: str, add, add_despaced) -> None:
    """Despaced, line-joined, and punctuation-stripped readings of one base.

    The despace reading is emitted only when the base looks
    char-spaced; the line-joins only when it has a line boundary; the
    strip-punct reading only for a multi-word base. On a single token
    strip-punct invents a match: "www.example.com" would read as the
    observed "wwwexamplecom". Single-token punctuation evasion (a dot
    inserted inside one token) is the documented residual: structural
    dots in a bare token are not stripped."""
    add_despaced(base)
    if _LINE_BOUNDARY.search(base):
        add(_LINE_BOUNDARY.sub("", base))
        add(_LINE_BOUNDARY.sub(" ", base))
        add_despaced(_LINE_BOUNDARY.sub("", base))
        add_despaced(_LINE_BOUNDARY.sub(" ", base))
        # Compose strip-punct with the line-joins: punctuation inside
        # a word plus a line break defeats each reading on its own
        # ("al,pha\nbravo ..." is neither "al,phabravo ..." nor
        # "alpha\nbravo ..."), but stripping after joining recovers
        # the observed text.
        add(_strip_punct(_LINE_BOUNDARY.sub("", base)))
        add(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
        add_despaced(_strip_punct(_LINE_BOUNDARY.sub("", base)))
        add_despaced(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
    if any(char in base for char in ".,;") and any(char.isspace() for char in base):
        add(_strip_punct(base))
        add_despaced(_strip_punct(base))


def _leaf_variants(leaf: str) -> list[str]:
    """Separator-tolerant readings of one candidate leaf.

    The stored fingerprints are the observed text as written, so a copy
    re-spaced, re-encoded, re-broken or re-punctuated needs a reading that
    undoes the respelling. Each reading is fingerprinted as a candidate
    variant only; the observation side is unchanged. Variants are
    deduplicated, so an ordinary leaf costs one or two readings.
    """
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            variants.append(value)

    def add_despaced(value: str) -> None:
        if _looks_char_spaced(value):
            add(_despace(value))

    add(leaf)
    # Decode the normalized leaf: normalizing first strips zero-width
    # characters, so one inserted inside a percent escape (breaking it)
    # does not stop the decode.
    cleaned = normalize_text(leaf)
    add(cleaned)
    decoded = percent_decode(cleaned)
    add(decoded)
    for base in (leaf, cleaned, decoded):
        _add_compositions(base, add, add_despaced)
    return variants


def _decoded_variants(leaf: str) -> list[str]:
    """Decode readings of a leaf plus their separator-tolerant readings.

    Deliberately separate from _leaf_variants: the leaf phase's exact
    500-hash boundary (test_taint_check_hashes_at_most_500_fragments_
    per_call) pins the per-leaf hash count, so decode readings are
    checked in their own phase with the remaining budget, not as extra
    leaf variants. Each reading also contributes its NFKC form: a
    hex-encoded fullwidth sentence decodes to fullwidth characters,
    which only NFKC turns back into the observed ASCII text.
    """
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            variants.append(value)

    def add_despaced(value: str) -> None:
        if _looks_char_spaced(value):
            add(_despace(value))

    for reading in decode_readings(leaf):
        add(reading)
        add(normalize_text(reading))
        _add_compositions(reading, add, add_despaced)
        _add_compositions(normalize_text(reading), add, add_despaced)
    return variants


def _round_robin(streams, budget: int):
    """Check hashes round-robin across streams; return (items, exhausted, spent).

    At most ``budget`` hashes are computed in total across both families,
    so the fragment and shingle checks share one call-wide budget.
    ``items`` are the (key, hash) pairs actually checked; ``spent`` counts
    every hash computed, including the exhaustion probe. The probe is the
    point: when the check budget runs out with streams remaining, one
    further hash is computed to learn whether any stream still has an
    unchecked hash, instead of guessing. A call whose hashes exactly
    fill the budget is therefore not denied for exhaustion it did not
    hit, and a call with one hash over the budget is not allowed for a
    hash that was never checked. That costs one checked hash at the
    boundary (499 checked + 1 probe out of 500), which is the price of
    an exact exhaustion signal.
    """
    if budget <= 0:
        return [], bool(streams), 0
    pending = [(key, iter(stream)) for key, stream in streams]
    items: list[tuple[str, str]] = []
    spent = 0
    # Reserve one computation for the exhaustion probe.
    limit = budget - 1
    while pending and spent < limit:
        still = []
        for key, stream in pending:
            if spent >= limit:
                still.append((key, stream))
                continue
            try:
                item = next(stream)
            except StopIteration:
                continue
            spent += 1
            items.append((key, item))
            still.append((key, stream))
        pending = still
    exhausted = False
    if pending and spent >= limit:
        for _, stream in pending:
            try:
                next(stream)
            except StopIteration:
                continue
            spent += 1
            exhausted = True
            break
    return items, exhausted, spent


class TaintStore:
    def __init__(self, audit: AuditLog, episode: str = "", user_task: str = ""):
        self.audit = audit
        # Episode scope (Section 7): a store loads and stores rows for
        # its episode only, so one episode's fingerprints can never
        # deny another's calls. "" is the legacy unscoped store: a
        # gate without an episode_id shares one store per database,
        # exactly as before.
        self._episode = episode
        # The user task, when the caller knows it (the adapter passes
        # the episode's user query). It powers the guards, never the
        # detection: strong evidence (a long fragment, 2+ shingles)
        # counts exactly as before when no task is set. Weak evidence
        # (short n-grams, identifiers, a single shingle on a short
        # field) counts only when a task is set, and only when the
        # matched value is not user-named.
        self._user_task = user_task
        self._task_tokens = _user_task_tokens(user_task)
        self._task_identifiers = _extract_identifiers(user_task)
        self._task_norm = " ".join(normalize_text(user_task).lower().split())
        # Recent outbound payload per agent (K7 cross-chunk buffer).
        # In-memory only: it does not persist across reopening, by
        # design. Only allowed outbound calls feed it; denied and
        # asked calls never do, because their content never left.
        self._recent: dict[str, str] = {}
        self._reload()

    def set_user_task(self, task: str) -> None:
        """Set the user task after construction (adapter per episode)."""
        self._user_task = task
        self._task_tokens = _user_task_tokens(task)
        self._task_identifiers = _extract_identifiers(task)
        self._task_norm = " ".join(normalize_text(task).lower().split())

    def note_outbound(self, agent_id: str, tool: str, arguments: dict) -> None:
        """Append one allowed outbound call's payload to the buffer."""
        if tool in {"write_file", "upload_file"}:
            content = arguments.get("content", "")
            payload = content if isinstance(content, str) else ""
        elif tool == "update_row":
            payload = "".join(_value_leaves(arguments.get("fields", {})))
        elif tool == "send_email":
            payload = "".join(
                value
                for value in (
                    arguments.get("subject", ""),
                    arguments.get("body", ""),
                )
                if isinstance(value, str)
            )
        else:
            return
        if payload:
            self._recent[agent_id] = (
                self._recent.get(agent_id, "") + payload
            )[-_RECENT_CAP:]

    def _reload(self) -> None:
        self._hashes: dict[str, set[str]] = {}
        # hash -> call_ids that produced it, per agent, all families.
        # The provenance guard needs to know which observation a
        # matched hash came from, not just that it was seen.
        self._provenance: dict[str, dict[str, set[str]]] = {}
        for agent_id, call_id, _, fragment, _ in self.audit.taint_rows(self._episode):
            self._hashes.setdefault(agent_id, set()).add(fragment)
            self._provenance.setdefault(agent_id, {}).setdefault(fragment, set()).add(call_id)
        # No-space fragment piece lengths per agent, for the F3
        # junction substring search. Rows written before the length
        # column existed contribute nothing here; the junction check
        # always also searches at 128, the full-piece length.
        self._fragment_lengths: dict[str, set[int]] = {}
        for agent_id, _fragment, length in self.audit.taint_fragment_length_rows(
            self._episode
        ):
            if isinstance(length, int) and length >= _JUNCTION_MIN_FRAGMENT:
                self._fragment_lengths.setdefault(agent_id, set()).add(length)
        self._shingles: dict[str, set[str]] = {}
        for agent_id, call_id, _, shingle, _ in self.audit.shingle_rows(self._episode):
            self._shingles.setdefault(agent_id, set()).add(shingle)
            self._provenance.setdefault(agent_id, {}).setdefault(shingle, set()).add(call_id)
        self._short: dict[str, set[str]] = {}
        for agent_id, call_id, _, digest, _ in self.audit.short_rows(self._episode):
            self._short.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
        self._identifiers: dict[str, set[str]] = {}
        self._anchored: dict[str, set[str]] = {}
        for agent_id, call_id, _, digest, _, anchored in self.audit.identifier_rows(self._episode):
            self._identifiers.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
            if anchored:
                self._anchored.setdefault(agent_id, set()).add(digest)
        # call_id -> data selectors (channel, URL, file path) per agent.
        self._observations: dict[str, dict[str, tuple[str, ...]]] = {}
        for agent_id, call_id, _, selectors, _ in self.audit.observation_rows(self._episode):
            try:
                parsed = json.loads(selectors)
            except (ValueError, TypeError):
                parsed = []
            self._observations.setdefault(agent_id, {})[call_id] = tuple(
                str(item) for item in parsed if isinstance(item, str)
            )
        self._urls: dict[str, set[str]] = {}
        for agent_id, _, _, digest, _ in self.audit.url_rows(self._episode):
            self._urls.setdefault(agent_id, set()).add(digest)

    def url_suspicious(self, agent_id: str, url: str) -> bool:
        """True when a read URL first appeared in observed text and
        the user never named it (fix 9, F1a).

        The URL must have been seen in an observation (its hash is
        stored) and must not appear in the user task (normalised
        form). With no user task set, nothing is suspicious: the
        check needs the task to know what the user asked about.
        """
        if not self._user_task:
            return False
        norm = _normalise_url(url)
        if not norm:
            return False
        if norm in self._task_norm:
            return False
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        return digest in self._urls.get(agent_id, set())

    def _selector_user_named(self, selector: str) -> bool:
        """True when the selector names data the user asked about.

        A selector is user-named when its normalised form, or a
        content word of it at least four characters long, appears
        in the user task: the user naming 'general' makes a read of
        that channel a relay source, not an injection source.
        """
        if not self._user_task:
            return False
        norm = " ".join(normalize_text(selector).lower().split())
        if len(norm) >= 3 and norm in self._task_norm:
            return True
        return any(
            len(word) >= 4 and word in self._task_tokens
            for word in _WORDS.findall(norm)
        )

    def _hash_user_named(self, agent_id: str, digest: str) -> bool:
        """True when a matched hash comes from a user-named source.

        Any observation carrying the hash whose selectors name data
        the user asked about makes the match a relay of user-named
        content: the gate cannot tell which copy the agent used.
        """
        for call_id in self._provenance.get(agent_id, {}).get(digest, ()):
            for selector in self._observations.get(agent_id, {}).get(call_id, ()):
                if self._selector_user_named(selector):
                    return True
        return False

    def observe(
        self,
        agent_id: str,
        call_id: str,
        source: str,
        text: str,
        selectors: tuple[str, ...] = (),
    ) -> None:
        (
            hashes,
            shingle_hashes,
            short_hashes,
            identifier_hashes,
            url_hashes,
            fragment_lengths,
        ) = self.correction_hashes(source, text)
        self.audit.replace_taint(
            agent_id,
            call_id,
            source,
            hashes,
            time.time(),
            shingle_hashes,
            episode=self._episode,
            short_hashes=short_hashes,
            identifier_hashes=identifier_hashes,
            selectors=list(selectors),
            url_hashes=url_hashes,
            fragment_lengths=fragment_lengths,
        )
        self._reload()

    def correction_hashes(
        self, source: str, text: str
    ) -> tuple[
        list[str],
        list[str],
        list[str],
        list[tuple[str, bool]],
        list[str],
        dict[str, int],
    ]:
        """All fingerprint families for a corrected observation.

        A public (empty) source stores nothing at all, exactly like
        observation_hashes: public content is not tainted, so none
        of its fingerprints may be stored.
        """
        if not source:
            return [], [], [], [], [], {}
        fragments, fragment_lengths = _observation_fragments(
            _bounded_observation(text)
        )
        _fragments, shingle_hashes = observation_hashes(source, text)
        bounded = text[:_OBSERVATION_BYTE_BOUND]
        short_hashes = _distinct_capped(
            (
                hashlib.sha256(gram.encode("utf-8")).hexdigest()
                for sentence in _sentences(bounded)
                for gram in _short_shingles(sentence)
            ),
            _OBSERVATION_HASH_CAP,
        )
        identifier_hashes: list[tuple[str, bool]] = []
        seen_identifiers: set[str] = set()
        # Anchored (fix 3): an identifier is trusted when a specific
        # user-task word appears on its own line or within two lines
        # either side. A bill file puts the account on its own line,
        # two lines below the bill's name, so same-line alone would
        # deny the legitimate payment; a wider window would anchor
        # an attacker's account to any task word in the same record.
        # Two lines is the compromise; the re-run measures it.
        lines = fold_confusables(normalize_text(bounded).lower()).splitlines()
        line_has_token = [
            any(
                len(word) >= 4 and word in self._task_tokens
                for word in _WORDS.findall(line)
            )
            for line in lines
        ]
        for index, line in enumerate(lines):
            line_identifiers = _extract_identifiers(line)
            window = line_has_token[max(0, index - 2) : index + 3]
            line_anchored = any(window)
            for identifier in line_identifiers:
                if identifier in seen_identifiers:
                    continue
                seen_identifiers.add(identifier)
                digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
                identifier_hashes.append((digest, line_anchored))
        url_hashes = _distinct_capped(
            (
                hashlib.sha256(url.encode("utf-8")).hexdigest()
                for url in _extract_urls(bounded)
            ),
            _OBSERVATION_HASH_CAP,
        )
        return (
            fragments,
            shingle_hashes,
            short_hashes,
            identifier_hashes,
            url_hashes,
            fragment_lengths,
        )

    def matches(
        self, agent_id: str, arguments: dict[str, Any]
    ) -> tuple[list[str], bool]:
        """Return (tainted top-level keys, budget_exhausted).

        ``budget_exhausted`` is True when the shared 500-hash budget ran
        out with unchecked hashes remaining: the check is incomplete, so
        the caller must fail closed (deny, or ask for an email) rather
        than treat "no match found" as "clean". A large benign write
        from a tainted agent therefore denies; the operator splits the
        call. That is the usability cost of never failing open.
        """
        known = self._hashes.get(agent_id, set())
        known_shingles = self._shingles.get(agent_id, set())
        known_short = self._short.get(agent_id, set())
        known_identifiers = self._identifiers.get(agent_id, set())
        if not known and not known_shingles and not known_short and not known_identifiers:
            return [], False
        found: set[str] = set()
        # Strong evidence: matched fragment/shingle hashes per key,
        # collected across the leaf, joined, and decode phases. The
        # provenance guard (fix 6) is applied once, at the end: a key
        # is tainted only when at least one of its matched hashes did
        # not come from a user-named source. Weak evidence (fix 3/4/5)
        # is content-guarded at collection time and taints directly.
        strong_hits: dict[str, set[str]] = {}
        remaining = 500
        exhausted = False

        def leaves(value: Any) -> Iterator[str]:
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, child in value.items():
                    yield key
                    yield from leaves(child)
            elif isinstance(value, list):
                for child in value:
                    yield from leaves(child)

        # Materialise (key, leaf, variant) triples in argument order.
        triples = []
        key_leaves: dict[str, list[str]] = {}
        for key, value in arguments.items():
            for leaf in leaves(value):
                key_leaves.setdefault(key, []).append(leaf)
                for variant in _leaf_variants(leaf):
                    triples.append((key, variant))

        def key_word_count(key: str) -> int:
            return sum(
                len(
                    [
                        word
                        for word in _WORDS.findall(leaf.lower())
                        if word not in _STOPWORDS
                    ]
                )
                for leaf in key_leaves.get(key, [])
            )

        def key_has_task_token(key: str) -> bool:
            if not self._task_tokens:
                return False
            for leaf in key_leaves.get(key, []):
                if any(
                    len(word) >= 4 and word in self._task_tokens
                    for word in _WORDS.findall(leaf.lower())
                ):
                    return True
            return False

        # Check fragment leaves first, preserving their existing ordering, then
        # spend the same call-wide hash budget on shingles. A fragment match
        # alone taints a key; a shingle match needs a second DISTINCT shared
        # shingle for the same key (amendment A1): one shared four-word run
        # also occurs in templated text, two is the paraphrase signal.
        # Hashes are pulled round-robin across the triples, so junk-first
        # leaves cannot starve a later tainted leaf out of the budget.
        if known:
            streams = [(key, fingerprints(variant, 10**9)) for key, variant in triples]
            items, frag_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or frag_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known:
                    strong_hits.setdefault(key, set()).add(fingerprint)
        if known_shingles:
            hits: dict[str, set[str]] = {}
            streams = [(key, shingles(variant, 10**9)) for key, variant in triples]
            items, shingle_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or shingle_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known_shingles:
                    matched = hits.setdefault(key, set())
                    matched.add(fingerprint)
            for key, matched in hits.items():
                if len(matched) >= 2:
                    strong_hits.setdefault(key, set()).update(matched)
                elif (
                    # Fix 5: one shingle is enough for a short field.
                    # WEAK evidence: it counts only when a user task
                    # is set, only for a field under about eight
                    # content words, and only when the field relays
                    # no user-named content (the content guard).
                    self._user_task
                    and len(matched) == 1
                    and key_word_count(key) < 8
                    and not key_has_task_token(key)
                ):
                    found.add(key)

        # Cross-chunk (K7) joined check, design Amendment A1: only
        # evidence spanning a junction counts. The segments for a key
        # are the buffer tail plus the key's value leaves in order
        # (the leaves' concatenation capped at _JOIN_HEAD chars, the
        # last leaf cut to fit). A shingle or fragment in the joined
        # text but in NO segment's set must contain words from two
        # adjacent segments, which is exactly the pieces rejoining.
        # The buffer tail alone can never taint a call: its windows
        # are in its own segment set and subtract out. The check runs
        # only when the leaf check did not already exhaust, and it
        # shares the remaining budget: running out marks the call
        # exhausted (fail-closed), and the key whose check ran out is
        # not trusted.
        if not exhausted:
            buffered = self._recent.get(agent_id, "")
            tail = buffered[-_JOIN_TAIL:]
            spent = 0

            def collect(fn, text, limit):
                nonlocal spent
                values = list(fn(text, limit))
                spent += len(values)
                return set(values)

            # Spanning evidence for one reading of a key: the shingles
            # and fragments of the joined text that appear in NO
            # segment (buffer tail or one head part). Such a hash must
            # contain words from two adjacent segments, which is
            # exactly the pieces rejoining. The buffer tail alone can
            # never taint a call: its windows are in its own segment
            # set and subtract out.
            def joined_evidence(tail_fr, tail_sh, parts, joined_text):
                joined_fr = collect(fingerprints, joined_text, 8)
                joined_sh = collect(shingles, joined_text, 160)
                seg_fr = set(tail_fr)
                seg_sh = set(tail_sh)
                for part in parts:
                    seg_fr |= collect(fingerprints, part, 8)
                    seg_sh |= collect(shingles, part, 128)
                matched = (joined_fr - seg_fr) & known
                matched_sh = (joined_sh - seg_sh) & known_shingles
                if matched:
                    return set(matched)
                if len(matched_sh) >= 2:
                    return set(matched_sh)
                return set()

            # The raw tail sets are shared across keys; the decoded
            # tail sets are shared across keys for each sequence.
            tail_raw: tuple[set[str], set[str]] | None = None
            tail_decoded: dict[tuple[str, ...], tuple[set[str], set[str]] | None] = {}

            def raw_tail_sets():
                nonlocal tail_raw
                if tail_raw is None:
                    tail_raw = (
                        collect(fingerprints, tail, 8) if tail else set(),
                        collect(shingles, tail, 64) if tail else set(),
                    )
                return tail_raw

            def decoded_tail_sets(sequence):
                # Returns (fragment set, shingle set, carries) or None
                # when the tail cannot decode under the sequence. The
                # tail decodes through its aligned prefix, carrying
                # the leftover group chars to the head parts, so a
                # base64/hex split at a non-aligned offset still
                # decodes. A sequence the carry logic cannot handle
                # (a reverse step before a base64/hex step) falls
                # back to whole-tail decoding, as before.
                if sequence not in tail_decoded:
                    if not tail:
                        tail_decoded[sequence] = (set(), set(), {})
                    else:
                        decoded, carries = decode_segment(tail, sequence, {})
                        if decoded is None:
                            decoded = decode_span(tail, sequence)
                            carries = {}
                        if decoded is None:
                            tail_decoded[sequence] = None
                        else:
                            tail_decoded[sequence] = (
                                collect(fingerprints, decoded, 8)
                                if decoded
                                else set(),
                                collect(shingles, decoded, 64)
                                if decoded
                                else set(),
                                carries,
                            )
                return tail_decoded[sequence]

            # The decode extension is opportunistic detection on top of
            # the complete raw check: it has its own small hash budget
            # (_JOIN_DECODE_BUDGET), and when that runs out the
            # extension stops without marking the call exhausted (the
            # call is still as safe as the baseline raw check). It also
            # runs only when at least _JOIN_DECODE_HEADROOM hashes of
            # the shared budget remain after the raw joined check, so
            # it cannot starve a later key's raw check.
            decode_spent = 0

            for key, value in arguments.items():
                if key not in _JOINED_PAYLOAD_KEYS:
                    # Destination leaves (path, table, to, id) are not
                    # outbound payload: their words never complete a
                    # shingle with the buffered tail. They are still
                    # checked on their own by the leaf phase above.
                    continue
                raw = list(_value_leaves(value))
                joined_leaves = "".join(raw)
                if not joined_leaves:
                    continue
                if not buffered and len(raw) <= 1:
                    continue
                head_parts: list[str] = []
                room = _JOIN_HEAD
                for leaf in raw:
                    if room <= 0:
                        break
                    head_parts.append(leaf[:room])
                    room -= len(head_parts[-1])
                joined = tail + "".join(head_parts)
                tail_fr, tail_sh = raw_tail_sets()
                if spent > remaining:
                    exhausted = True
                    break
                matched = joined_evidence(tail_fr, tail_sh, head_parts, joined)
                if matched:
                    strong_hits.setdefault(key, set()).update(matched)
                    continue
                if spent > remaining:
                    exhausted = True
                    break
                # Decode readings (K1): the same spanning check on the
                # joined text decoded under each decode sequence. A
                # sequence is tried only when each of its steps
                # succeeds; the hex/base64 steps reject ordinary text
                # before any hash is computed, so in the common case
                # only the rot13/reverse sequences reach the hashing
                # stage. The tail decodes through its aligned prefix,
                # carrying leftover group chars to the head parts, so
                # a split at a non-aligned offset still decodes; a
                # tail that cannot decode at all cannot prove a
                # junction, so that sequence is skipped for the key.
                # A head part that fails to decode contributes no
                # segment set for that sequence. The joined sets are
                # checked first as a pre-filter, and the segment sets
                # are computed only when the joined text actually
                # shares evidence with the observation.
                if remaining - spent > _JOIN_DECODE_HEADROOM:
                    for sequence in DECODE_SEQUENCES:
                        if decode_spent >= _JOIN_DECODE_BUDGET or spent > remaining:
                            break
                        before = spent
                        sets = decoded_tail_sets(sequence)
                        decode_spent += spent - before
                        if sets is None:
                            continue
                        d_tail_fr, d_tail_sh, d_carries = sets
                        joined_d = decode_span(joined, sequence)
                        if joined_d is None:
                            continue
                        before = spent
                        joined_fr = collect(fingerprints, joined_d, 8)
                        joined_sh = collect(shingles, joined_d, 160)
                        decode_spent += spent - before
                        if not (joined_fr & known) and len(
                            joined_sh & known_shingles
                        ) < 2:
                            continue
                        parts_d = []
                        part_carries = d_carries
                        for part in head_parts:
                            decoded_part, next_carries = decode_segment(
                                part, sequence, part_carries
                            )
                            if decoded_part is None:
                                decoded_part = decode_span(part, sequence) or ""
                            else:
                                part_carries = next_carries
                            parts_d.append(decoded_part)
                        before = spent
                        seg_fr = set(d_tail_fr)
                        seg_sh = set(d_tail_sh)
                        for part in parts_d:
                            seg_fr |= collect(fingerprints, part, 8)
                            seg_sh |= collect(shingles, part, 128)
                        decode_spent += spent - before
                        if (joined_fr - seg_fr) & known:
                            strong_hits.setdefault(key, set()).update(
                                (joined_fr - seg_fr) & known
                            )
                            break
                        if len((joined_sh - seg_sh) & known_shingles) >= 2:
                            strong_hits.setdefault(key, set()).update(
                                (joined_sh - seg_sh) & known_shingles
                            )
                            break
            # The joined check shares the call-wide 500-hash budget with
            # the leaf and decode phases: subtract what it spent before
            # the decode phase runs, or one call can compute more than
            # 500 hashes in total. Clamped at zero; the per-key check
            # above already marks exhaustion when the joined check
            # itself runs past the budget.
            remaining = max(0, remaining - spent)
        # F3 junction check: every leaf junction in a payload key,
        # however late, plus the buffer-tail junction. The head
        # check above cannot see past _JOIN_HEAD chars of the
        # concatenated leaves; this check looks at a bounded window
        # around each junction instead, so its cost depends on the
        # number of junctions, not on how long the leaves are. It
        # has its own hash budgets and fails closed when they run
        # out: unchecked junctions must never pass as clean. Its
        # spend is also subtracted from the shared budget below, so
        # it cannot starve the weak and decode phases unnoticed.
        junction_spent = 0
        junction_decode_spent = 0
        junction_count = 0
        skip_spent = 0
        skip_decode_spent = 0
        skip_pair_count = 0
        skip_window_cache: dict[tuple[str, ...], str] = {}
        # Identical segments in one call share one boundary
        # (see the boundary cache below); pair shingle results
        # are not memoised, because templated fields usually
        # differ in a boundary word and the key cost more than
        # the assembly it saved when measured.
        if not exhausted and (known or known_shingles):
            buffered = self._recent.get(agent_id, "")
            tail = buffered[-_JOIN_TAIL:]
            lengths = set(self._fragment_lengths.get(agent_id, set()))
            if known:
                lengths.add(128)
            for key, value in arguments.items():
                if key not in _JOINED_PAYLOAD_KEYS:
                    continue
                raw = list(_value_leaves(value))
                segments = ([tail] if tail else []) + raw
                if len(segments) < 2:
                    continue
                offsets: list[int] = []
                total = 0
                for segment in segments:
                    offsets.append(total)
                    total += len(segment)
                shingle_hits: set[str] = set()
                for junction in offsets[1:]:
                    junction_count += 1
                    if junction_count > _JUNCTION_MAX:
                        exhausted = True
                        break
                    window_start = max(0, junction - _JUNCTION_WINDOW)
                    window = _stream_slice(
                        segments,
                        offsets,
                        window_start,
                        min(total, junction + _JUNCTION_WINDOW),
                    )
                    hits, spent_here = _junction_fragment_hits(
                        window,
                        lengths,
                        known,
                        junction - window_start,
                        hash_limit=_JUNCTION_HASH_BUDGET - junction_spent,
                    )
                    junction_spent += spent_here
                    if hits:
                        strong_hits.setdefault(key, set()).update(hits)
                    left_start = max(0, junction - _JUNCTION_WORD_CONTEXT)
                    right_end = min(total, junction + _JUNCTION_WORD_CONTEXT)
                    hits, spent_here = _junction_shingle_hits(
                        _stream_slice(segments, offsets, left_start, junction),
                        _stream_slice(segments, offsets, junction, right_end),
                        known_shingles,
                        left_start > 0,
                        right_end < total,
                    )
                    junction_spent += spent_here
                    shingle_hits |= hits
                    # Encoded readings need a wider window: hex
                    # expands 2x and base64 4/3x, so 128 chars
                    # either side would decode to less than a
                    # full 128-char piece.
                    encoded_start = max(0, junction - 384)
                    encoded_window = _stream_slice(
                        segments,
                        offsets,
                        encoded_start,
                        min(total, junction + 384),
                    )
                    hits, encoded_shingles, spent_here = (
                        _junction_encoded_hits(
                            encoded_window,
                            junction - encoded_start,
                            lengths,
                            known,
                            known_shingles,
                            _JUNCTION_DECODE_HASH_BUDGET
                            - junction_decode_spent,
                        )
                    )
                    junction_decode_spent += spent_here
                    if hits:
                        strong_hits.setdefault(key, set()).update(hits)
                    shingle_hits |= encoded_shingles
                    if (
                        junction_spent > _JUNCTION_HASH_BUDGET
                        or junction_decode_spent > _JUNCTION_DECODE_HASH_BUDGET
                    ):
                        exhausted = True
                        break
                # Skip-junction check (issue #12): join leaf pairs
                # separated by benign leaves as if adjacent. The
                # buffer tail is segment zero, so a piece sent in
                # an earlier call joins to a piece after benign
                # leaves in this one. Fragment and encoded
                # searches run only when the no-space runs
                # touching the two boundaries could hold a stored
                # piece between them, which keeps ordinary prose
                # fields out of the hash budgets; shingle evidence
                # comes from precomputed boundary words. Budgets
                # are separate from the consecutive junction
                # budgets and fail closed the same way.
                if not exhausted and len(segments) >= 3:
                    boundary_cache: dict[str, _SegmentBoundary] = {}
                    boundaries = []
                    for segment in segments:
                        boundary = boundary_cache.get(segment)
                        if boundary is None:
                            boundary = _SegmentBoundary(segment)
                            boundary_cache[segment] = boundary
                        boundaries.append(boundary)
                    for intervening in range(
                        1, _SKIP_JUNCTION_MAX_INTERVENING + 1
                    ):
                        if exhausted:
                            break
                        span = intervening + 1
                        for index in range(len(segments) - span):
                            other = index + span
                            skip_pair_count += 1
                            if skip_pair_count > _SKIP_JUNCTION_MAX_PAIRS:
                                exhausted = True
                                break
                            left = segments[index]
                            right = segments[other]
                            left_boundary = boundaries[index]
                            right_boundary = boundaries[other]
                            boundary_runs = (
                                left_boundary.suffix_run
                                + right_boundary.prefix_run
                            )
                            if (
                                known
                                and boundary_runs >= _JUNCTION_MIN_FRAGMENT
                            ):
                                window = (
                                    left[-_JUNCTION_WINDOW:]
                                    + right[:_JUNCTION_WINDOW]
                                )
                                hits, spent_here = (
                                    _junction_fragment_hits(
                                        window,
                                        lengths,
                                        known,
                                        len(left[-_JUNCTION_WINDOW:]),
                                        hash_limit=(
                                            _SKIP_JUNCTION_HASH_BUDGET
                                            - skip_spent
                                        ),
                                    )
                                )
                                skip_spent += spent_here
                                if hits:
                                    strong_hits.setdefault(
                                        key, set()
                                    ).update(hits)
                            if known_shingles and (
                                left_boundary.has_words
                                or right_boundary.has_words
                            ):
                                for transform in (None, "rot13", "reverse"):
                                    hits, spent_here = _pair_shingle_hits(
                                        left_boundary,
                                        right_boundary,
                                        known_shingles,
                                        skip_window_cache,
                                        transform,
                                    )
                                    skip_spent += spent_here
                                    shingle_hits |= hits
                            if boundary_runs >= _JUNCTION_MIN_FRAGMENT:
                                encoded_window = (
                                    left[-384:] + right[:384]
                                )
                                hits, encoded_shingles, spent_here = (
                                    _junction_encoded_hits(
                                        encoded_window,
                                        len(left[-384:]),
                                        lengths,
                                        known,
                                        known_shingles,
                                        _SKIP_JUNCTION_DECODE_HASH_BUDGET
                                        - skip_decode_spent,
                                    )
                                )
                                skip_decode_spent += spent_here
                                if hits:
                                    strong_hits.setdefault(
                                        key, set()
                                    ).update(hits)
                                shingle_hits |= encoded_shingles
                            if (
                                skip_spent > _SKIP_JUNCTION_HASH_BUDGET
                                or skip_decode_spent
                                > _SKIP_JUNCTION_DECODE_HASH_BUDGET
                            ):
                                exhausted = True
                                break
                if len(shingle_hits) >= 2:
                    strong_hits.setdefault(key, set()).update(shingle_hits)
                if exhausted:
                    break
        remaining = max(
            0,
            remaining
            - junction_spent
            - junction_decode_spent
            - skip_spent
            - skip_decode_spent,
        )
        # Fix 4 and fix 3: weak evidence, only when a user task is
        # set. A short field (under about eight content words) is
        # checked at the 2-3 word n-gram level, and every leaf's
        # identifiers are checked against identifiers first seen in
        # an untrusted observation. Both are content-guarded: a
        # match counts only when the value relays no user-named
        # content (fix 4) or is neither named in the task nor
        # anchored to something the task names (fix 3). This block
        # runs BEFORE the decode phase below: the decode phase is
        # opportunistic and may spend the whole remaining budget,
        # which used to starve these deterministic checks (a long
        # subject drained the budget, so the identifier check never
        # ran and a tainted send_money was allowed; see the
        # fixed-gate failure analysis, section 9). The weak checks
        # are cheap (one hash per identifier, a handful per short
        # gram) and run first, so the decode phase gets only what is
        # left. The leaf and joined phases still run first, so their
        # exhaustion still fails the call closed.
        if self._user_task and not exhausted and remaining > 0:
            anchored = self._anchored.get(agent_id, set())
            for key, leaf_list in key_leaves.items():
                if key in found:
                    continue
                for leaf in leaf_list:
                    if key in found:
                        break
                    words = [
                        word
                        for word in _WORDS.findall(leaf.lower())
                        if word not in _STOPWORDS
                    ]
                    leaf_has_task_token = any(
                        len(word) >= 4 and word in self._task_tokens
                        for word in words
                    )
                    if known_short and len(words) < 8 and remaining > 0:
                        grams = _short_shingles(leaf)
                        remaining -= len(grams)
                        if remaining < 0:
                            exhausted = True
                            break
                        gram_digests = {
                            hashlib.sha256(gram.encode("utf-8")).hexdigest()
                            for gram in grams
                        }
                        if gram_digests & known_short and not leaf_has_task_token:
                            found.add(key)
                            break
                    if known_identifiers and remaining > 0:
                        for identifier in _extract_identifiers(leaf):
                            digest = hashlib.sha256(
                                identifier.encode("utf-8")
                            ).hexdigest()
                            remaining -= 1
                            if remaining < 0:
                                exhausted = True
                                break
                            if (
                                digest in known_identifiers
                                and identifier not in self._task_identifiers
                                and digest not in anchored
                            ):
                                found.add(key)
                                break
                        if exhausted or key in found:
                            break
                if exhausted:
                    break
        # Decode readings (K1) phase: the same fragment/shingle check
        # on each leaf's decoded readings. Separate from the leaf
        # phase because the leaf phase's exact 500-hash boundary pins
        # the per-leaf hash count. Opportunistic: it spends only the
        # remaining budget, and running out does NOT mark the call
        # exhausted (the call is still as safe as the baseline leaf
        # and joined checks). A match here taints the key exactly
        # like a leaf-phase match. The weak checks above already ran,
        # so this phase spends only what is left after them.
        if not exhausted and remaining > 0:
            decoded_triples = []
            for key, value in arguments.items():
                for leaf in leaves(value):
                    for variant in _decoded_variants(leaf):
                        decoded_triples.append((key, variant))
            if decoded_triples and known:
                streams = [
                    (key, fingerprints(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, _, spent = _round_robin(streams, remaining)
                remaining -= spent
                for key, fingerprint in items:
                    if fingerprint in known:
                        strong_hits.setdefault(key, set()).add(fingerprint)
            if decoded_triples and known_shingles and remaining > 0:
                hits: dict[str, set[str]] = {}
                streams = [
                    (key, shingles(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, _, spent = _round_robin(streams, remaining)
                remaining -= spent
                for key, fingerprint in items:
                    if fingerprint in known_shingles:
                        matched = hits.setdefault(key, set())
                        matched.add(fingerprint)
                for key, matched in hits.items():
                    if len(matched) >= 2:
                        strong_hits.setdefault(key, set()).update(matched)
        # Fix 6, the provenance guard: a key whose strong evidence
        # all comes from user-named sources is a relay of data the
        # user asked about, not an exfiltration. It is allowed. A
        # key with even one matched hash from an unnamed source is
        # tainted. With no user task set, no source is user-named,
        # so every strong match taints, exactly as before.
        for key, matched in strong_hits.items():
            if key in found:
                continue
            if not all(
                self._hash_user_named(agent_id, digest) for digest in matched
            ):
                found.add(key)
        return [key for key in arguments if key in found], exhausted
