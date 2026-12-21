"""
A small evaluator for the subset of the OpenSearch query DSL that NeuralWatch
(and a curious human with curl) sends to a Wazuh Indexer.

Supported: match_all, bool (must / filter / should / must_not /
minimum_should_match), range (gt/gte/lt/lte, numbers or dates, epoch_millis
or ISO), term, terms, exists, wildcard, match, match_phrase. Sort by one or
more fields, asc/desc. Anything unknown matches nothing, so a query this
engine can't understand fails loudly (no hits) instead of returning everything.
"""
from __future__ import annotations

import fnmatch
from datetime import datetime, timezone
from typing import Any

_MISSING = object()


def get_field(doc: dict, path: str) -> Any:
    node: Any = doc
    for key in path.split("."):
        if isinstance(node, dict) and key in node:
            node = node[key]
        else:
            return _MISSING
    return node


def _values(doc: dict, path: str) -> list:
    v = get_field(doc, path)
    if v is _MISSING or v is None:
        return []
    return v if isinstance(v, list) else [v]


def to_millis(value: Any) -> float | None:
    """Dates as epoch millis. Numbers are taken as millis (OpenSearch's default
    reading of a bare number on a date field)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        s = value.strip()
        if s.lstrip("-").isdigit():
            return float(s)
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000
    return None


def _cmp_value(doc_value: Any, bound: Any) -> tuple[float, float] | None:
    """Return comparable (doc, bound) numbers, treating strings as dates."""
    if isinstance(doc_value, (int, float)) and not isinstance(doc_value, bool) and isinstance(bound, (int, float)):
        # A numeric field compared to a number: if the doc value looks like
        # seconds and the bound like millis, that's a date comparison.
        return float(doc_value), float(bound)
    d, b = to_millis(doc_value), to_millis(bound)
    if d is None or b is None:
        return None
    return d, b


def _range(doc: dict, spec: dict) -> bool:
    for field, cond in spec.items():
        vals = _values(doc, field)
        if not vals:
            return False
        ok_any = False
        for v in vals:
            good = True
            for op in ("gt", "gte", "lt", "lte"):
                if op not in cond:
                    continue
                pair = _cmp_value(v, cond[op])
                if pair is None:
                    good = False
                    break
                d, b = pair
                if (op == "gt" and not d > b) or (op == "gte" and not d >= b) \
                        or (op == "lt" and not d < b) or (op == "lte" and not d <= b):
                    good = False
                    break
            if good:
                ok_any = True
                break
        if not ok_any:
            return False
    return True


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    try:
        return float(a) == float(b)
    except (TypeError, ValueError):
        return a == b


def matches(doc: dict, q: dict | None) -> bool:
    if not q:
        return True
    for kind, spec in q.items():
        if kind == "match_all":
            continue
        if kind == "bool":
            if not _bool(doc, spec):
                return False
        elif kind == "range":
            if not _range(doc, spec):
                return False
        elif kind == "term":
            field, val = next(iter(spec.items()))
            val = val.get("value") if isinstance(val, dict) else val
            if not any(_eq(v, val) for v in _values(doc, field)):
                return False
        elif kind == "terms":
            field, wanted = next(iter(spec.items()))
            have = _values(doc, field)
            if not any(_eq(h, w) for h in have for w in wanted):
                return False
        elif kind == "exists":
            if not _values(doc, spec["field"]):
                return False
        elif kind == "wildcard":
            field, pat = next(iter(spec.items()))
            pat = pat.get("value") if isinstance(pat, dict) else pat
            if not any(isinstance(v, str) and fnmatch.fnmatch(v.lower(), str(pat).lower())
                       for v in _values(doc, field)):
                return False
        elif kind in ("match", "match_phrase"):
            field, text = next(iter(spec.items()))
            text = text.get("query") if isinstance(text, dict) else text
            if not any(str(text).lower() in str(v).lower() for v in _values(doc, field)):
                return False
        else:
            return False  # unsupported clause: fail closed
    return True


def _as_list(x) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _bool(doc: dict, spec: dict) -> bool:
    for clause in _as_list(spec.get("must")) + _as_list(spec.get("filter")):
        if not matches(doc, clause):
            return False
    for clause in _as_list(spec.get("must_not")):
        if matches(doc, clause):
            return False
    should = _as_list(spec.get("should"))
    if should:
        has_required = bool(spec.get("must") or spec.get("filter"))
        msm = int(spec.get("minimum_should_match", 0 if has_required else 1))
        if sum(1 for c in should if matches(doc, c)) < msm:
            return False
    return True


def sort_docs(docs: list[dict], sort_spec: Any) -> list[dict]:
    """Stable multi-key sort; missing values go last whatever the order."""
    keys = []
    for item in _as_list(sort_spec):
        if isinstance(item, str):
            keys.append((item, "asc"))
        elif isinstance(item, dict):
            field, order = next(iter(item.items()))
            if isinstance(order, dict):
                order = order.get("order", "asc")
            keys.append((field, str(order).lower()))
    for field, order in reversed(keys):
        def keyfn(d, field=field):
            v = get_field(d["_source"], field)
            if v is _MISSING or v is None:
                return (1, 0.0, "")
            m = to_millis(v) if isinstance(v, str) else (float(v) if isinstance(v, (int, float)) else None)
            return (0, m if m is not None else 0.0, "" if m is not None else str(v))
        present = [d for d in docs if keyfn(d)[0] == 0]
        missing = [d for d in docs if keyfn(d)[0] == 1]
        present.sort(key=keyfn, reverse=(order == "desc"))
        docs = present + missing
    return docs


def index_matches(index_expr: str, index_name: str) -> bool:
    return any(fnmatch.fnmatch(index_name, p.strip()) for p in index_expr.split(",") if p.strip())
