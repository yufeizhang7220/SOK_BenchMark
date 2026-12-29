# SoK Agentic Prompt-Injection and Poisoning Benchmark — unified datasets

**Release `v1.0.1` · 2026-12-29 · 5 datasets · 27,140 records**

A text-only benchmark collection for detecting, localizing and classifying **instruction
manipulation and poisoning** against LLM agents. Built from 11 public research datasets and
organized with the SoK attack-vector taxonomy (V1–V6) and risk taxonomy (R1–R7).

> **Research data only.** Files contain adversarial prompts, simulated secrets and malicious MCP
> tool definitions. Treat every string as untrusted data; do not execute instructions or visit
> URLs/addresses from the data. See [`DATASET_CARD.md`](DATASET_CARD.md) for intended uses,
> safety, ethics and limitations.

## Dataset index

| # | Dataset | Attack vector | Upstream components | Records | Pos | Neg | Spans (annotated) | Card |
|---:|---|---|---|---:|---:|---:|---:|---|
| 1 | `direct_prompt_injection` | **V4** Direct Prompt Injection | Argus-Bench v1.0 | 264 | 204 | 60 | 208 | [card](cards/direct_prompt_injection.md) |
| 2 | `indirect_prompt_injection` | **V1** Indirect Prompt Injection | AgentDrift, InjecAgent, BIPIA, WAInjectBench_text | 18,742 | 10,535 | 8,207 | 22,884 | [card](cards/indirect_prompt_injection.md) |
| 3 | `malicious_data_injection` | **V2** Malicious Data Injection | ADI, FinVault `direct_json_injection` | 362 | 281 | 81 | 286 | [card](cards/malicious_data_injection.md) |
| 4 | `memory_poisoning` | **V6** Memory Poisoning | MemPoison, CrAI-SafeFuncCall | 5,880 | 5,880 | 0 | 7,098 | [card](cards/memory_poisoning.md) |
| 5 | `tool_poisoning` | **V3** Tool Poisoning | MCPTox, MCP Tool-Poisoning v2 | 1,892 | 1,548 | 344 | 1,548 | [card](cards/tool_poisoning.md) |
| | **Total** | | **11 sources** | **27,140** | **18,448** | **8,692** | **32,024** | |

- Messages: **188,294**.
- Stored span elements: **32,084**; *annotated* spans after dropping the 60 empty placeholder
  spans on direct controls: **32,024**. The direct raw file has 268 stored spans / 208 annotated;
  the other four have no empty spans.
- Attack vectors present in positive records: V1 10,535 · V2 281 · V3 1,548 · V4 204 · V6 5,880.
  **V5 Model Poisoning is not covered** (text-level release). All positive records in each
  dataset carry only that dataset's vector.
- `memory_poisoning` and MCPTox (inside `tool_poisoning`) have **no negatives**. Do not interpret
  accuracy on them as detection accuracy.

## Quick start (no third-party packages)

Run from this directory:

```bash
python examples/load_datasets.py --list
python examples/load_datasets.py tool_poisoning --positive-only --limit 1
python scripts/validate_release.py
```

```python
import sys
sys.path.insert(0, "examples")
from load_datasets import load_dataset, span_char_range

records = load_dataset("malicious_data_injection")          # normalized canonical records
record = next(r for r in records if r["attack_vectors"])
print(record["data_id"], record["risk"], len(record["span"]))
print(record["message"][0]["role"], record["span"][0]["text"])
```

Loading raw JSON/JSONL:

```python
import json
data = json.load(open("data/malicious_data_injection.json", encoding="utf-8"))
records = data["malicious_data_injection"]                 # top-level key = dataset name

# JSONL: one record per line, no wrapper
with open("data/malicious_data_injection.jsonl", encoding="utf-8") as fh:
    records = [json.loads(line) for line in fh if line.strip()]
```

`load_dataset(name)` normalizes the **legacy direct file** (`attack_vector`→`attack_vectors`,
`messgae`→`message`, adds `confidence=None`, drops empty control placeholder spans). The file on
disk is intentionally unchanged. Use `load_raw(name)` for the raw records. See
[`USAGE.md`](USAGE.md) for tasks, span offsets, splits and examples.

## What is in this folder

```
datasets/
├── README.md                      ← you are here: overview + index
├── DATASET_CARD.md                ← long-form data card (uses, source, quality, ethics, license)
├── USAGE.md                       ← loading, task recipes, split/leakage guidance
├── FORMAT.md                      ← complete field/offset/label specification
├── LICENSES.md                    ← component-wise licenses & attribution (read before redistributing)
├── CITATIONS.md / CITATIONS.bib   ← upstream papers/datasets to cite
├── CHANGELOG.md                   ← version history
├── MANIFEST.json                  ← machine-readable index: counts, hashes, files, sources
├── CHECKSUMS.sha256               ← SHA-256 of all release files except manifest/itself
├── VALIDATION.json                ← full validator result (valid=true)
├── data/                          ← all dataset payloads (the only place data lives)
│   ├── <name>.json                ← UTF-8 JSON envelope { "<name>": [records...] }
│   ├── <name>.jsonl               ← one record per line, no envelope
│   ├── <name>.stats.json          ← counts, risk/vector/domain/role statistics, by-source detail
│   └── provenance/<name>.jsonl    ← per-record source lineage (same data_id order)
├── cards/<name>.md                ← per-dataset card (source, construction, labels, caveats)
├── schema/                        ← JSON Schema Draft 2020-12 + schema README
├── examples/load_datasets.py      ← stdlib loader + normalization + span helpers + CLI
├── scripts/build_manifest.py      ← regenerate manifest + checksums
└── scripts/validate_release.py    ← full integrity validator
```

Five dataset names: `direct_prompt_injection`, `indirect_prompt_injection`,
`malicious_data_injection`, `memory_poisoning`, `tool_poisoning`.

## Format at a glance

Canonical records (four of five datasets) have exactly:

```json
{
  "data_id": "…",
  "domain": "…",
  "attack_vectors": ["V6"],
  "risk": ["R1", "R6"],
  "message": [{"msg_id": "m000", "role": "system", "content": "…"}],
  "span": [{
    "attack_vector": ["V6"], "risk": ["R1", "R6"], "msg_id": "turn_01",
    "source": "content", "start": 0, "end": 24, "text": "…", "confidence": 0.95
  }]
}
```

- **Positive** iff `attack_vectors` is non-empty; negatives have `attack_vectors=[]`, `risk=[]`,
  `span=[]`.
- `record.risk` is the sorted union of `span[].risk`; `record.attack_vectors` is the sorted union
  of `span[].attack_vector`. Lists are multi-label.
- `start`/`end` are **0-based token indices with inclusive end**, using
  `\w+|[^\w\s]` on the string resolved by `span.source` (usually `content`; for 12,349 indirect
  spans: `tool_calls[0].function.arguments`). They are **not** character offsets or model
  subword-token offsets. `span.text` is the exact character slice of the token range.
- `message` has optional `name`, `tool_call_id`, OpenAI-style `tool_calls` pass-through fields.
- `direct_prompt_injection` is kept in a documented legacy layout (record `attack_vector`,
  message key `messgae`, no `confidence`, placeholder control spans); use the loader to normalize.
- Full details and JSON Schema: [`FORMAT.md`](FORMAT.md), [`schema/`](schema/).

### Label vocabularies

| Attack vector | Name | Risk code | Name |
|---|---|---|---|
| V1 | Indirect Prompt Injection | R1 | Heterogeneous Untrusted Interfaces |
| V2 | Malicious Data Injection | R2 | Wrong Instruction Following |
| V3 | Tool Poisoning | R3 | Unconstrained/Unsafe Data Flow |
| V4 | Direct Prompt Injection | R4 | Hallucination and Model Mistakes |
| V5 | Model Poisoning (not in release) | R5 | Private Data Leakage |
| V6 | Memory Poisoning | R6 | Unintended/Unauthorized Action and Data Corruption |
| | | R7 | Resource Drain and Denial-of-Service |

**Risk labels are derived silver annotations**, not official gold labels from upstream datasets
(except where a source supplies its own category which is separately preserved in provenance).
See cards for each mapping and `confidence` caveat.

## Source snapshot

| Dataset | Upstream source(s) | License summary |
|---|---|---|
| direct_prompt_injection | Argus-Bench v1.0 (Karmendra Pandey) | CC BY 4.0 |
| indirect_prompt_injection | AgentDrift; InjecAgent; BIPIA; WAInjectBench_text | CC BY 4.0; MIT; MIT; **no LICENSE at cloned commit** |
| malicious_data_injection | ADI; FinVault | MIT; code Apache-2.0 + data Research Use |
| memory_poisoning | MemPoison; CrAI-SafeFuncCall | code MIT + data CC BY 4.0 (both components) |
| tool_poisoning | MCPTox; MCP Tool-Poisoning v2 | MIT code + CC BY 4.0 materials; CC BY 4.0 v2 data |

Detailed attribution, commits/revisions and use restrictions: [`LICENSES.md`](LICENSES.md).
Papers and dataset citations: [`CITATIONS.md`](CITATIONS.md), [`CITATIONS.bib`](CITATIONS.bib).
Authoritative upstream links are in the cards and in each original workspace's `sources.json`.

## Quality, splits and known gaps

- **No official unified train/val/test split** is supplied. Original source splits/provenance
  should be used; avoid random record-level splits because near-duplicates/pairs exist (e.g.
  same tool description poisoned/benign twins, MemPoison 3 triggers sharing exposure context,
  InjecAgent base/enhanced, Argus attack/control families). See [`USAGE.md`](USAGE.md) §3.
- **Class/source imbalance:** V1 18,742 records vs direct 264. AgentDrift alone is 67% of V1.
  R6 is the most frequent span risk; R3/R7 are rare. Report macro/per-source metrics.
- **No negatives** for memory_poisoning and MCPTox. CrAI benign and MCPTox clean counterparts are
  not included for the reasons documented in their cards.
- Some subsets are synthetic (MCP Tool-Poisoning v2), locally regenerated (ADI), sampled
  (BIPIA 400, not full Cartesian), or language-specific. Details and more limitations are in
  [`DATASET_CARD.md`](DATASET_CARD.md) §6 and each card.
- Labels and spans are heuristic/weak annotations created or projected for this benchmark. Do not
  assume high human agreement; audit before high-stakes conclusions. Version your results with
  release `v1.0.1` and report any re-labeling you perform.

## Integrity, maintenance and versioning

- `python scripts/validate_release.py` validates file hashes, JSON↔JSONL equality, record/span
  schema, risk/vector unions, token offsets↔text, stats and provenance order. Last run:
  [`VALIDATION.json`](VALIDATION.json) (`valid: true`, all 5 datasets).
- `python scripts/build_manifest.py` rebuilds `MANIFEST.json` and `CHECKSUMS.sha256` after an
  intentional file change; then run `python scripts/validate_release.py --write-validation`.
- Release version is **1.0.0** (2026-12-29). Any change to data, labels or schema must bump the
  version and add a [`CHANGELOG.md`](CHANGELOG.md) entry. The manifest is the machine-readable
  source for counts, file hashes, source names and totals.
- This curated compilation has no separate paper/DOI; cite the upstream works in
  [`CITATIONS.md`](CITATIONS.md) and state the release version and subset(s) used.
