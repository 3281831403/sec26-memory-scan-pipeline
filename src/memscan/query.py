"""Condition checks and answer assembly.

A condition names a image, a grade floor, an absolute span and a size.
Every part is checked before any work starts: a field that does not belong, a
field that is missing, a span that is not an ordered pair of plain integers and
a size outside the allowed range are all refused, and a refused condition moves
no counter, no cache tally and no work unit.

Answers come from the per-grade posting lists of the named image, each already
in answer order.  The eligible lists are merged by answer order and the walk
stops once the requested size is met, so the cost is the number of candidates
actually examined.  The assembled answer is kept as a tuple of ``(score, id)``
pairs so the store never holds a caller-visible object.
"""

from __future__ import annotations

import re

from . import Meter
from . import index as index_mod

GRADES = ('benign', 'suspicious', 'malicious')
_RANK = {name: position for position, name in enumerate(GRADES)}
LIMIT_MAX = 25
SPAN_MAX = 2_000_000_000

_KEY = re.compile('[a-z][a-z0-9 _-]{2,20}\\.exe')

FIELDS = ("key", "min_grade", "since", "until", "limit")


def _plain_int(value):
    return type(value) is int


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != set(FIELDS):
        return False, "bad_fields"
    key = spec["key"]
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        return False, "bad_key"
    grade = spec["min_grade"]
    if not isinstance(grade, str) or grade not in _RANK:
        return False, "bad_grade"
    since = spec["since"]
    until = spec["until"]
    if not _plain_int(since) or not _plain_int(until):
        return False, "bad_span"
    if not 0 <= since <= SPAN_MAX or not 0 <= until <= SPAN_MAX:
        return False, "bad_span"
    if since > until:
        return False, "bad_span"
    limit = spec["limit"]
    if not _plain_int(limit) or not 1 <= limit <= LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(index, score_value, record_id):
    record = index["records"][record_id]
    return {
        "id": record_id,
        "ts": record["ts"],
        "key": record["key"],
        "label": record["label"],
        "grade": record["grade"],
        "weight": record["weight"],
        "score": score_value,
    }


def _merge(index, spec, meter):
    """Merge the eligible grade lists in answer order until the size is met."""
    floor = _RANK[spec["min_grade"]]
    since = spec["since"]
    until = spec["until"]
    size = spec["limit"]
    buckets = index.get("by_grade", {}).get(spec["key"], [])
    lists = [buckets[grade] for grade in range(floor, len(GRADES)) if grade < len(buckets)]
    positions = [0] * len(lists)
    meter.charge(len(lists))
    records = index["records"]
    picked = []
    while len(picked) < size:
        best = None
        best_list = -1
        for position, bucket in enumerate(lists):
            cursor = positions[position]
            if cursor >= len(bucket):
                continue
            record_id = bucket[cursor]
            candidate = (-index_mod.score(records[record_id]), record_id)
            if best is None or candidate < best:
                best = candidate
                best_list = position
        if best_list < 0:
            break
        positions[best_list] += 1
        meter.charge(1)
        record = records[best[1]]
        if since <= record["ts"] <= until:
            picked.append((-best[0], best[1]))
    return tuple(picked)


def run(index, cache, spec, meter=None):
    """Answer one validated condition; a stored answer costs nothing."""
    meter = meter if meter is not None else Meter()
    ident = (spec["key"], spec["min_grade"], spec["since"], spec["until"], spec["limit"])
    answer = cache.get(ident)
    if answer is None:
        answer = _merge(index, spec, meter)
        cache.put(ident, answer)
    return [_hit(index, score_value, record_id) for score_value, record_id in answer]
