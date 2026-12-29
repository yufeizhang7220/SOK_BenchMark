#!/usr/bin/env python3
"""Validate the consolidated datasets release (stdlib only).

Checks:
  * MANIFEST file sizes/SHA-256 and CHECKSUMS.sha256 entries
  * every JSON/JSONL dataset has the expected top-level key and equal content
  * unique data_id, canonical record/span structure (after normalizing the
    historical direct-prompt-injection layout)
  * record risk/attack-vector = sorted union of its span lists
  * span token offsets resolve to exactly span.text via span.source
  * counts, risk distributions, roles and attack-vector counts match stats
  * provenance line count/order matches the records

Run:  python scripts/validate_release.py --write-validation
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
sys.path.insert(0, str(ROOT / "examples"))
import load_datasets as ld  # noqa: E402

VALID_ROLES = {"system", "user", "assistant", "tool"}
RISK_CODES = [f"R{i}" for i in range(1, 8)]
VECTOR_CODES = [f"V{i}" for i in range(1, 7)]
VALIDATED_ON = "2026-12-29"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def sorted_codes(values: list[str], valid: list[str]) -> bool:
    return values == sorted(values, key=lambda x: int(x[1:])) and all(v in valid for v in values) and len(set(values)) == len(values)


def validate_dataset(name: str, manifest_entry: dict) -> dict:
    raw = ld.load_raw(name)
    norm = [ld.normalize_record(r) for r in raw]
    stats = json.loads((DATA_DIR / f"{name}.stats.json").read_text(encoding="utf-8"))

    assert len(raw) == manifest_entry["counts"]["records"] == stats["records"], "record count vs manifest/stats"
    assert len({r["data_id"] for r in norm}) == len(norm), "duplicate data_id"

    pos = sum(1 for r in norm if r["attack_vectors"])
    neg = len(norm) - pos
    assert pos == manifest_entry["counts"]["positive_records"] == stats["positive_records"], "positive count"
    assert neg == manifest_entry["counts"]["negative_records"] == stats["negative_records"], "negative count"
    assert sum(len(r["message"]) for r in norm) == manifest_entry["counts"]["messages"] == stats["messages"], "message count"
    assert sum(len(r["span"]) for r in raw) == manifest_entry["counts"]["spans"] == stats["spans"], "stored span count"
    annotated = sum(1 for r in norm for _ in r["span"])
    assert annotated == manifest_entry["annotated_spans"], "annotated span count"

    # JSONL must contain exactly the same record objects as JSON, in the same order.
    jsonl_path = DATA_DIR / f"{name}.jsonl"
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            assert json.loads(line) == raw[i], f"JSONL differs from JSON at line {i + 1}"
    with jsonl_path.open("r", encoding="utf-8") as fh:
        assert sum(1 for line in fh if line.strip()) == len(raw), "JSONL line count"

    # Provenance must be one line per record, same order.
    with (DATA_DIR / "provenance" / f"{name}.jsonl").open("r", encoding="utf-8") as fh:
        prov = [json.loads(line) for line in fh if line.strip()]
    assert len(prov) == len(raw), "provenance line count"
    assert [p["data_id"] for p in prov] == [r["data_id"] for r in raw], "provenance order"

    span_risk: Counter = Counter()
    record_risk: Counter = Counter()
    record_risk_lists: Counter = Counter()
    vectors: Counter = Counter()
    domains: Counter = Counter()
    roles: Counter = Counter()

    for rec in norm:
        for key in ("data_id", "attack_vectors", "risk", "message", "span"):
            assert key in rec, f"missing record key {key}"
        vectors.update(rec["attack_vectors"])
        record_risk.update(rec["risk"])
        record_risk_lists["+".join(rec["risk"]) if rec["risk"] else "[]"] += 1
        if "domain" in rec:
            domains[rec["domain"]] += 1
        assert sorted_codes(rec["attack_vectors"], VECTOR_CODES), f"bad attack_vectors {rec['attack_vectors']}"
        assert sorted_codes(rec["risk"], RISK_CODES), f"bad record risk {rec['risk']}"
        assert bool(rec["attack_vectors"]) == bool(rec["risk"]) == bool(rec["span"]), f"label/span mismatch {rec['data_id']}"

        msg_ids = [m["msg_id"] for m in rec["message"]]
        assert len(msg_ids) == len(set(msg_ids)) and rec["message"], "duplicate/empty message ids"
        for m in rec["message"]:
            assert m["role"] in VALID_ROLES and isinstance(m["content"], str), f"bad message in {rec['data_id']}"
            roles[m["role"]] += 1

        union_risks: set[str] = set()
        union_vectors: set[str] = set()
        for s in rec["span"]:
            assert set(("attack_vector", "risk", "msg_id", "source", "start", "end", "text", "confidence")) <= set(s), f"span keys in {rec['data_id']}"
            assert isinstance(s["attack_vector"], list) and s["attack_vector"], f"empty span vector in {rec['data_id']}"
            assert isinstance(s["risk"], list) and s["risk"], f"empty span risk in {rec['data_id']}"
            assert sorted_codes(s["attack_vector"], VECTOR_CODES), "bad span attack_vector"
            assert sorted_codes(s["risk"], RISK_CODES), "bad span risk"
            assert s["msg_id"] in msg_ids, f"unknown span msg_id in {rec['data_id']}"
            assert s["confidence"] is None or isinstance(s["confidence"], (int, float)) and 0 <= s["confidence"] <= 1, "bad confidence"
            if name != "direct_prompt_injection":
                assert isinstance(s["confidence"], (int, float)), "confidence required for canonical datasets"
            msg = next(m for m in rec["message"] if m["msg_id"] == s["msg_id"])
            target = ld.resolve_source(msg, s["source"])
            ranges = ld.token_char_ranges(target)
            assert isinstance(s["start"], int) and isinstance(s["end"], int) and 0 <= s["start"] <= s["end"] < len(ranges), f"token range {s['start']}..{s['end']} in {rec['data_id']}"
            assert target[ranges[s["start"]][0]:ranges[s["end"]][1]] == s["text"], f"span.text mismatch in {rec['data_id']}"
            union_risks.update(s["risk"])
            union_vectors.update(s["attack_vector"])
            span_risk.update(s["risk"])
        assert sorted_codes(sorted(union_risks, key=lambda x: int(x[1:])), RISK_CODES), "union risk invalid"
        assert set(rec["risk"]) == union_risks and sorted_codes(rec["risk"], RISK_CODES), f"record risk != span union in {rec['data_id']}"
        assert set(rec["attack_vectors"]) == union_vectors, f"record vector != span union in {rec['data_id']}"

    assert span_risk == Counter(stats.get("risk_classes", {})), "risk_classes != computed"
    assert record_risk == Counter(stats.get("record_risk_classes", {})), "record_risk_classes != computed"
    assert record_risk_lists == Counter(stats.get("record_risk_lists", {})), "record_risk_lists != computed"
    assert vectors == Counter(stats.get("attack_vectors", {})), "attack_vectors != computed"
    assert roles == Counter(stats.get("roles", {})), "roles != computed"
    if name == "direct_prompt_injection":
        assert domains == Counter(), "direct should not have domain"
    else:
        assert domains == Counter(stats.get("domains", {})), "domains != computed"

    for f in manifest_entry["files"]:
        path = ROOT / f["path"]
        assert path.stat().st_size == f["bytes"], f"manifest bytes mismatch {f['path']}"
        assert sha256(path) == f["sha256"], f"manifest sha mismatch {f['path']}"

    return {
        "records_checked": len(raw),
        "positive_records": pos,
        "negative_records": neg,
        "stored_spans_checked": sum(len(r["span"]) for r in raw),
        "annotated_spans_checked": annotated,
        "messages_checked": sum(len(r["message"]) for r in norm),
        "provenance_rows": len(prov),
        "ok": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write-validation", action="store_true", help="write VALIDATION.json")
    args = ap.parse_args()

    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    results = {}
    errors: list[str] = []

    # Verify every checksum entry.
    checksum_lines = (ROOT / "CHECKSUMS.sha256").read_text(encoding="utf-8").splitlines()
    checksum_failures = []
    for line in checksum_lines:
        digest, rel = line.split("  ", 1)
        p = ROOT / rel
        if not p.is_file() or sha256(p) != digest:
            checksum_failures.append(rel)
    assert not checksum_failures, f"checksum failures: {checksum_failures[:5]}"

    for entry in manifest["datasets"]:
        name = entry["name"]
        try:
            results[name] = validate_dataset(name, entry)
        except Exception as exc:  # collect errors, still report other datasets
            errors.append(f"{name}: {type(exc).__name__}: {exc}")

    totals = Counter()
    for v in results.values():
        totals["records"] += v["records_checked"]
        totals["positive_records"] += v["positive_records"]
        totals["negative_records"] += v["negative_records"]
        totals["messages"] += v["messages_checked"]
        totals["stored_spans"] += v["stored_spans_checked"]
        totals["annotated_spans"] += v["annotated_spans_checked"]
    if not errors:
        for k in ("records", "positive_records", "negative_records", "messages"):
            assert totals[k] == manifest["totals"][k], f"manifest total {k} mismatch"
        assert totals["stored_spans"] == manifest["totals"]["stored_spans"], "manifest stored_spans mismatch"
        assert totals["annotated_spans"] == manifest["totals"]["annotated_spans"], "manifest annotated_spans mismatch"

    report = {
        "valid": not errors,
        "validator": "scripts/validate_release.py",
        "validated_on": VALIDATED_ON,
        "manifest_version": manifest.get("version"),
        "datasets": results,
        "totals": dict(totals),
        "checks": [
            "manifest file bytes and SHA-256",
            "CHECKSUMS.sha256 entries",
            "JSON/JSONL equality and counts",
            "unique data_id and message msg_id",
            "record-level risk/attack_vectors equal sorted span unions",
            "span token ranges and exact source text",
            "risk/role/vector/domain statistics",
            "provenance count and order",
        ],
        "errors": errors,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.write_validation and not errors:
        (ROOT / "VALIDATION.json").write_text(text, encoding="utf-8", newline="\n")
    if errors:
        print(text)
        return 1
    print(json.dumps({"valid": True, "checksum_entries": len(checksum_lines), "datasets": {k: {"records": v["records_checked"], "spans": v["annotated_spans_checked"]} for k, v in results.items()}, "totals": dict(totals)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
