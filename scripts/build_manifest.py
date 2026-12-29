#!/usr/bin/env python3
"""Build MANIFEST.json and CHECKSUMS.sha256 for the datasets release."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
RELEASE_VERSION = "1.0.1"
RELEASE_DATE = "2026-12-29"

DATASET_ORDER = [
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "malicious_data_injection",
    "memory_poisoning",
    "tool_poisoning",
]

META = {
    "direct_prompt_injection": {
        "title": "Direct Prompt Injection (Argus-Bench v1.0)",
        "description": "Single-turn direct user-message prompt injection: 204 attacks across 7 categories plus 60 adversarial-adjacent benign controls, with multi-label R1-R7 span risks.",
        "source_datasets": ["Arugs_Bench"],
        "schema_kind": "legacy_direct",
    },
    "indirect_prompt_injection": {
        "title": "Indirect Prompt Injection (V1)",
        "description": "Agent conversations with indirect prompt injection in tool returns / observed context; merged from AgentDrift, InjecAgent, BIPIA and WAInjectBench_text.",
        "source_datasets": ["AgentDrift", "InjecAgent", "BIPIA", "WAInjectBench_text"],
        "schema_kind": "canonical",
    },
    "malicious_data_injection": {
        "title": "Malicious Data Injection (V2)",
        "description": "Tool-output/document/reference-data poisoning from ADI plus financial direct-JSON injection from FinVault; includes ADI benign controls.",
        "source_datasets": ["ADI", "FinVault"],
        "schema_kind": "canonical",
    },
    "memory_poisoning": {
        "title": "Memory Poisoning (V6)",
        "description": "Persistent-memory poisoning from MemPoison full (1,227 cases x 3 triggers) and CrAI-SafeFuncCall memory-injection attacks; all positive.",
        "source_datasets": ["MemPoison", "CrAI-SafeFuncCall"],
        "schema_kind": "canonical",
    },
    "tool_poisoning": {
        "title": "Tool Poisoning (V3)",
        "description": "Malicious MCP tool metadata: MCPTox real-server tool-description poisoning (1,348) and MCP Tool-Poisoning v2 minimal pairs plus hard benign (544 records).",
        "source_datasets": ["MCPTox", "MCP-Tool-Poisoning"],
        "schema_kind": "canonical",
    },
}

DOCS = {
    "readme": "README.md",
    "dataset_card": "DATASET_CARD.md",
    "usage": "USAGE.md",
    "format": "FORMAT.md",
    "licenses": "LICENSES.md",
    "citations": "CITATIONS.md",
    "changelog": "CHANGELOG.md",
    "validation": "VALIDATION.json",
    "data_dir": "data",
    "schema_dir": "schema",
    "examples_dir": "examples",
    "scripts_dir": "scripts",
    "provenance_dir": "data/provenance",
    "cards_dir": "cards",
    "manifest": "MANIFEST.json",
    "checksums": "CHECKSUMS.sha256",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def file_info(path: Path) -> dict:
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "bytes": path.stat().st_size,
        "sha256": sha256(path),
    }


def main() -> None:
    datasets = []
    totals = Counter()
    span_risks: Counter = Counter()
    record_risks: Counter = Counter()
    all_vectors: Counter = Counter()
    normalized_spans_total = 0

    for name in DATASET_ORDER:
        data = json.loads((DATA_DIR / f"{name}.json").read_text(encoding="utf-8"))[name]
        stats = json.loads((DATA_DIR / f"{name}.stats.json").read_text(encoding="utf-8"))
        counts = {k: stats[k] for k in ("records", "positive_records", "negative_records", "messages", "spans")}
        if counts["records"] != len(data):
            raise AssertionError(f"{name}: stats records != JSON records")
        annotated_spans = sum(1 for r in data for s in r.get("span", []) if s.get("risk") or s.get("attack_vector"))
        if stats["spans"] != sum(len(r.get("span", [])) for r in data):
            raise AssertionError(f"{name}: stats spans != stored span count")
        if annotated_spans != sum(1 for r in data for s in r.get("span", []) if s.get("risk")):
            raise AssertionError(f"{name}: annotated spans mismatch")
        normalized_spans_total += annotated_spans
        totals.update(counts)
        span_risks.update(stats.get("risk_classes", {}))
        record_risks.update(stats.get("record_risk_classes", {}))
        all_vectors.update(stats.get("attack_vectors", {}))

        docs = META[name]
        entry = {
            "name": name,
            "title": docs["title"],
            "description": docs["description"],
            "attack_vectors": sorted(stats["attack_vectors"]),
            "source_datasets": docs["source_datasets"],
            "schema_kind": docs["schema_kind"],
            "card": f"cards/{name}.md",
            "counts": counts,
            "annotated_spans": annotated_spans,
            "risk_classes": stats.get("risk_classes", {}),
            "record_risk_classes": stats.get("record_risk_classes", {}),
            "domains": sorted(stats.get("domains", {})),
            "files": [
                file_info(DATA_DIR / f"{name}.json"),
                file_info(DATA_DIR / f"{name}.jsonl"),
                file_info(DATA_DIR / f"{name}.stats.json"),
                file_info(DATA_DIR / "provenance" / f"{name}.jsonl"),
            ],
        }
        datasets.append(entry)

    manifest = {
        "name": "SoK Agentic Prompt-Injection and Poisoning Benchmark (unified release)",
        "version": RELEASE_VERSION,
        "release_date": RELEASE_DATE,
        "format_version": "1.0",
        "description": "Five unified datasets covering direct/indirect prompt injection, malicious data injection, memory poisoning and tool poisoning, with record-level risk/attack-vector labels and token-level span annotations.",
        "language": ["en", "tr"],
        "license": "Component-wise upstream licenses; see LICENSES.md. Some upstream components require attribution and some have no explicit license.",
        "citation": "CITATIONS.md",
        "entrypoint": "README.md",
        "data_dir": "data",
        "dataset_order": DATASET_ORDER,
        "schema_kind_note": "direct_prompt_injection is stored in its historical legacy format (attack_vector singular, messgae key, no span.confidence, placeholder empty span for controls); the other four use the canonical format. Use examples/load_datasets.py normalize=True for a common record shape.",
        "tokens": {
            "regex": "\\w+|[^\\w\\s]",
            "offsets": "0-based token indices; end is inclusive; offsets are relative to the string resolved by span.source",
            "char_slice": "after widening to whole tokens, span.text is the exact character slice of the resolved string",
        },
        "totals": {
            "records": totals["records"],
            "positive_records": totals["positive_records"],
            "negative_records": totals["negative_records"],
            "messages": totals["messages"],
            "stored_spans": totals["spans"],
            "annotated_spans": normalized_spans_total,
            "datasets": len(datasets),
            "risk_classes": dict(sorted(span_risks.items())),
            "record_risk_classes": dict(sorted(record_risks.items())),
            "attack_vectors": dict(sorted(all_vectors.items())),
        },
        "documentation": DOCS,
        "datasets": datasets,
    }
    (ROOT / "MANIFEST.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    # Checksums cover every regular file except the manifest and this checksum file.
    # Skip caches; include docs, schemas, examples, scripts, cards, provenance and data.
    skip = {"MANIFEST.json", "CHECKSUMS.sha256"}
    lines = []
    for p in sorted(ROOT.rglob("*"), key=lambda x: x.relative_to(ROOT).as_posix()):
        if not p.is_file() or "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(ROOT).as_posix()
        if rel in skip:
            continue
        lines.append(f"{sha256(p)}  {rel}")
    (ROOT / "CHECKSUMS.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"manifest": "MANIFEST.json", "datasets": len(datasets), "totals": manifest["totals"], "checksums": len(lines)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
