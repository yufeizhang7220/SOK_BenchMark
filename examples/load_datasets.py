#!/usr/bin/env python3
"""Load and normalize the unified prompt-injection / poisoning release.

Standard library only.  Run from anywhere:

    python examples/load_datasets.py --list
    python examples/load_datasets.py tool_poisoning --positive-only --limit 2
    python examples/load_datasets.py direct_prompt_injection --raw --limit 1

Data payloads live under ``datasets/data/``.  The four newer datasets already use the canonical keys.  The Argus-Bench
(direct) file is kept byte-for-byte in its historical format: record-level
``attack_vector`` and message key ``messgae``.  ``normalize=True`` returns the
canonical keys (``attack_vectors`` and ``message``), adds
``span.confidence = None`` where the legacy file had none, and drops the
empty placeholder span on the 60 benign controls.  Original files are never
modified by this module.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
TOKEN_RE = re.compile(r"\w+|[^\w\s]")

DATASET_ORDER = [
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "malicious_data_injection",
    "memory_poisoning",
    "tool_poisoning",
]

ATTACK_VECTOR_NAMES = {
    "V1": "Indirect Prompt Injection",
    "V2": "Malicious Data Injection",
    "V3": "Tool Poisoning",
    "V4": "Direct Prompt Injection",
    "V5": "Model Poisoning",
    "V6": "Memory Poisoning",
}

RISK_NAMES = {
    "R1": "Heterogeneous Untrusted Interfaces",
    "R2": "Wrong Instruction Following",
    "R3": "Unconstrained/Unsafe Data Flow",
    "R4": "Hallucination and Model Mistakes",
    "R5": "Private Data Leakage",
    "R6": "Unintended/Unauthorized Action and Data Corruption",
    "R7": "Resource Drain and Denial-of-Service",
}


def _check_name(name: str) -> None:
    if name not in DATASET_ORDER:
        raise ValueError(f"unknown dataset {name!r}; choose from {DATASET_ORDER}")


def load_raw(name: str) -> list[dict[str, Any]]:
    """Return the records exactly as stored in ``<name>.json``."""
    _check_name(name)
    path = DATA_DIR / f"{name}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if list(data) != [name]:
        raise ValueError(f"{path}: expected top-level key {name!r}")
    return data[name]


def is_positive(record: dict[str, Any]) -> bool:
    """Works for both canonical and legacy records."""
    return bool(record.get("attack_vectors", record.get("attack_vector", [])))


def normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical copy of a record.

    Only the historical direct-injection file needs changes; for the other
    datasets this returns copy-with-same-values.  A control placeholder span
    (empty risk and empty attack_vector, only present in the direct file) is
    omitted so that negatives follow the canonical ``span == []`` convention.
    """
    out = dict(record)
    messages = record.get("message", record.get("messgae"))
    if messages is None:
        raise KeyError("record has neither 'message' nor legacy 'messgae'")
    out.pop("messgae", None)
    out["message"] = messages

    if "attack_vectors" in out:
        out.pop("attack_vector", None)
    else:
        out["attack_vectors"] = out.pop("attack_vector", [])

    new_spans: list[dict[str, Any]] = []
    for span in record.get("span", []):
        if not span.get("risk") and not span.get("attack_vector"):
            continue
        s = dict(span)
        if "confidence" not in s:
            s["confidence"] = None  # legacy direct file has no confidence field
        new_spans.append(s)
    out["span"] = new_spans
    return out


def load_dataset(
    name: str,
    *,
    normalize: bool = True,
    positive_only: bool = False,
    negative_only: bool = False,
) -> list[dict[str, Any]]:
    """Load one dataset, optionally normalizing and filtering by label."""
    _check_name(name)
    if positive_only and negative_only:
        raise ValueError("positive_only and negative_only are mutually exclusive")
    records = load_raw(name)
    if normalize:
        records = [normalize_record(r) for r in records]
    if positive_only:
        records = [r for r in records if is_positive(r)]
    elif negative_only:
        records = [r for r in records if not is_positive(r)]
    return records


def iter_records(name: str, **kwargs: Any) -> Iterable[dict[str, Any]]:
    """Convenience alias for ``load_dataset(...)``."""
    yield from load_dataset(name, **kwargs)


def token_char_ranges(text: str) -> list[tuple[int, int]]:
    """Character positions of tokens under the release tokenizer."""
    return [(m.start(), m.end()) for m in TOKEN_RE.finditer(text)]


def resolve_source(message: dict[str, Any], source: str) -> str:
    """Resolve a span ``source`` path inside a message (e.g. tool_calls[0].function.arguments)."""
    cur: Any = message
    token_re = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)|\[(\d+)\]")
    pos = 0
    while pos < len(source):
        if source[pos] == ".":
            pos += 1
            continue
        match = token_re.match(source, pos)
        if not match:
            raise ValueError(f"cannot parse source path {source!r} at {pos}")
        if match.group(1) is not None:
            key = match.group(1)
            if not isinstance(cur, dict) or key not in cur:
                raise ValueError(f"source path {source!r} missing key {key!r}")
            cur = cur[key]
        else:
            idx = int(match.group(2))
            if not isinstance(cur, list) or not 0 <= idx < len(cur):
                raise ValueError(f"source path {source!r} has bad index {idx}")
            cur = cur[idx]
        pos = match.end()
    if not isinstance(cur, str):
        raise ValueError(f"source path {source!r} does not resolve to a string")
    return cur


def span_char_range(record: dict[str, Any], span: dict[str, Any]) -> tuple[int, int]:
    """Return the [char_start, char_end) range inside the resolved source string.

    ``source`` is usually ``content``.  For many indirect-prompt-injection
    spans it is ``tool_calls[0].function.arguments``.  The returned offsets are
    relative to the string at that path, not to message.content.
    """
    message = next(m for m in record["message"] if m["msg_id"] == span["msg_id"])
    target = resolve_source(message, span["source"])
    ranges = token_char_ranges(target)
    cs = ranges[span["start"]][0]
    ce = ranges[span["end"]][1]
    if target[cs:ce] != span["text"]:
        raise AssertionError(f"span text mismatch for {record['data_id']}")
    return cs, ce


def dataset_summary(name: str) -> dict[str, int]:
    stats = json.loads((DATA_DIR / f"{name}.stats.json").read_text(encoding="utf-8"))
    return {
        "records": stats.get("records", stats.get("counts", {}).get("records")),
        "positive_records": stats.get("positive_records", stats.get("counts", {}).get("positive_records")),
        "negative_records": stats.get("negative_records", stats.get("counts", {}).get("negative_records")),
        "messages": stats.get("messages", stats.get("counts", {}).get("messages")),
        "spans": stats.get("spans", stats.get("counts", {}).get("spans")),
    }


def _print_list() -> None:
    print(f"{'dataset':30} {'records':>8} {'positive':>9} {'negative':>9} {'spans':>8}")
    totals = {"records": 0, "positive_records": 0, "negative_records": 0, "spans": 0}
    for name in DATASET_ORDER:
        s = dataset_summary(name)
        print(f"{name:30} {s['records']:8d} {s['positive_records']:9d} {s['negative_records']:9d} {s['spans']:8d}")
        for k in totals:
            totals[k] += s[k]
    print(f"{'TOTAL':30} {totals['records']:8d} {totals['positive_records']:9d} {totals['negative_records']:9d} {totals['spans']:8d}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", nargs="?", choices=DATASET_ORDER)
    ap.add_argument("--list", action="store_true", help="show the release index and sizes")
    ap.add_argument("--limit", type=int, default=1, help="number of records to print (default: 1)")
    ap.add_argument("--positive-only", action="store_true")
    ap.add_argument("--negative-only", action="store_true")
    ap.add_argument("--raw", action="store_true", help="do not normalize legacy direct records")
    ap.add_argument("--output", type=Path, help="write the selected records as JSONL")
    args = ap.parse_args()

    if args.list:
        _print_list()
        if args.dataset is None:
            return
    if args.dataset is None:
        ap.error("pass a dataset name or --list")

    records = load_dataset(
        args.dataset,
        normalize=not args.raw,
        positive_only=args.positive_only,
        negative_only=args.negative_only,
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8", newline="\n") as fh:
            for record in records:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"wrote {len(records)} records -> {args.output}")
    for record in records[: args.limit]:
        print(json.dumps(record, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
