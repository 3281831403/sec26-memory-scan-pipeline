"""Posting lists over admitted records.

A record is filed under its image and its grade; each posting list is put into
answer order at build time so a lookup never sorts.  Answer order is by grade,
then weight, then recency, then intake id, and the same order drives the score
kept on a hit.

The index keeps one flat posting list per image (for inspection and for
:func:`serialize`) and one per-image, per-grade copy used by the query walk so a
grade floor can start from the eligible lists and stop early.

Serialisation writes a compact, checksummed body: the record table only, with
the key/label vocabularies factored out and the payload deflated.  It carries no
wall clock reading, so two writes over one batch produce the same bytes, and a
body whose checksum does not match is refused outright.
"""

from __future__ import annotations

import hashlib
import json
import zlib

from . import Meter

GRADES = ('benign', 'suspicious', 'malicious')

_RANK = {name: position for position, name in enumerate(GRADES)}

_MAGIC = b'MEM2'
_DIGEST_LEN = 8

SCALE_GRADE = 10 ** 12
SCALE_WEIGHT = 10 ** 9

COLUMNS = ("t", "ki", "li", "gi", "w")


def grade_rank(name):
    """Numeric rank for a grade name; unknown names rank lowest."""
    return _RANK.get(name, 0)


def score(record):
    """Answer score: grade first, then weight, then recency."""
    return (
        grade_rank(record["grade"]) * SCALE_GRADE
        + record["weight"] * SCALE_WEIGHT
        + record["ts"]
    )


def _order(record):
    return (-score(record), record["id"])


def _assemble(records):
    """Build the postings for ``records``; ids are list positions."""
    by_grade = {}
    for record in records:
        buckets = by_grade.get(record["key"])
        if buckets is None:
            buckets = by_grade[record["key"]] = [[] for _ in GRADES]
        buckets[grade_rank(record["grade"])].append(record["id"])
    postings = {}
    for key, buckets in by_grade.items():
        for bucket in buckets:
            bucket.sort(key=lambda record_id: (-score(records[record_id]), record_id))
        postings[key] = [record_id for bucket in reversed(buckets) for record_id in bucket]
    newest = 0
    for record in records:
        if record["ts"] > newest:
            newest = record["ts"]
    return {
        "records": list(records),
        "postings": postings,
        "by_grade": by_grade,
        "vocab": sorted(postings),
        "newest": newest,
    }


def build(records, meter=None):
    """File every record under its key and grade; one unit per record."""
    meter = meter if meter is not None else Meter()
    records = list(records)
    for _record in records:
        meter.charge(1)
    return _assemble(records)


def serialize(index):
    """Write the index out as deterministic, self-checking bytes."""
    records = index["records"]
    keys = index.get("vocab") or sorted(index["postings"])
    key_pos = {name: position for position, name in enumerate(keys)}
    labels = sorted({record["label"] for record in records})
    label_pos = {name: position for position, name in enumerate(labels)}
    table = [
        [
            int(record["ts"]),
            key_pos[record["key"]],
            label_pos[record["label"]],
            grade_rank(record["grade"]),
            int(record["weight"]),
        ]
        for record in records
    ]
    payload = {
        "v": 2,
        "k": keys,
        "l": labels,
        "r": table,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = zlib.compress(raw, 9)
    digest = hashlib.sha256(body).digest()[:_DIGEST_LEN]
    return _MAGIC + digest + body


def _refuse(message):
    raise ValueError("damaged index payload: %s" % message)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output, refusing damage."""
    if not isinstance(data, (bytes, bytearray)):
        _refuse("not bytes")
    data = bytes(data)
    if len(data) <= len(_MAGIC) + _DIGEST_LEN:
        _refuse("truncated header")
    if data[:len(_MAGIC)] != _MAGIC:
        _refuse("bad magic")
    start = len(_MAGIC)
    digest = data[start:start + _DIGEST_LEN]
    body = data[start + _DIGEST_LEN:]
    if hashlib.sha256(body).digest()[:_DIGEST_LEN] != digest:
        _refuse("checksum mismatch")
    try:
        payload = json.loads(zlib.decompress(body).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - any decode failure means damage
        _refuse("unreadable body (%s)" % type(exc).__name__)
    if not isinstance(payload, dict) or payload.get("v") != 2:
        _refuse("bad version")
    keys = payload.get("k")
    labels = payload.get("l")
    table = payload.get("r")
    if not isinstance(keys, list) or not isinstance(labels, list) or not isinstance(table, list):
        _refuse("bad sections")
    if not all(isinstance(name, str) for name in keys + labels):
        _refuse("bad vocabulary")
    records = []
    for position, row in enumerate(table):
        if not isinstance(row, list) or len(row) != len(COLUMNS):
            _refuse("bad record row")
        ts, key_index, label_index, grade_index, weight = row
        if not all(type(value) is int for value in (ts, key_index, label_index, grade_index, weight)):
            _refuse("bad record value")
        if not 0 <= key_index < len(keys) or not 0 <= label_index < len(labels):
            _refuse("record vocabulary out of range")
        if not 0 <= grade_index < len(GRADES):
            _refuse("record grade out of range")
        records.append(
            {
                "id": position,
                "ts": ts,
                "key": keys[key_index],
                "label": labels[label_index],
                "grade": GRADES[grade_index],
                "weight": weight,
            }
        )
    return _assemble(records)
