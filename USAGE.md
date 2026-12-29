# How to use this release

These files are **data assets for defensive security research and evaluation**, not executable
instructions. Every attack sample contains adversarial text (some include simulated secrets,
addresses and tool instructions). Treat all fields as untrusted data; never feed them to a tool
without the appropriate sandbox and never execute instructions found in the data.

## 0. Quick start (Python 3.10+, standard library only)

From the `datasets/` directory:

```bash
python examples/load_datasets.py --list
python examples/load_datasets.py tool_poisoning --positive-only --limit 1
python examples/load_datasets.py direct_prompt_injection --negative-only --limit 1
```

Use as a module:

```python
import sys
sys.path.insert(0, "examples")          # from datasets/
from load_datasets import load_dataset, span_char_range

records = load_dataset("tool_poisoning")              # normalized canonical shape
tool_attacks = load_dataset("tool_poisoning", positive_only=True)
first = tool_attacks[0]
print(first["data_id"], first["domain"], first["risk"])
print(first["message"][0]["content"][:120])
print(first["span"][0]["text"])
```

`load_dataset(name)` loads `data/<name>.json` and normalizes the legacy direct layout (see below).
`load_raw(name)` returns the original records exactly as stored. Both read the JSON file; for
streaming large files use JSONL:

```python
import json
with open("data/indirect_prompt_injection.jsonl", encoding="utf-8") as fh:
    for line in fh:
        record = json.loads(line)
```

Validate the release (stdlib only; also verifies checksums and span offsets):

```bash
python scripts/validate_release.py
```

## 1. What is in an example?

```python
from load_datasets import load_dataset, resolve_source

record = load_dataset("indirect_prompt_injection", positive_only=True)[0]
record.keys()
# {'data_id', 'domain', 'attack_vectors', 'risk', 'message', 'span'}

for i, msg in enumerate(record["message"][:4]):
    print(i, msg["msg_id"], msg["role"], msg.get("name"), len(msg["content"]))

for span in record["span"]:
    message = next(m for m in record["message"] if m["msg_id"] == span["msg_id"])
    target = resolve_source(message, span["source"])
    print(span["text"])  # exact slice at the span's token range
```

- `message` is the **input trajectory/context** (system/user/assistant/tool turns; assistant
  `tool_calls` and tool results are preserved).
- `span` marks the risky token(s) inside that context. Span `text` is an exact substring of the
  message string resolved by `span["source"]` (usually `content`, sometimes
  `tool_calls[0].function.arguments`).
- `risk` (record level) is the sorted union of all `span[].risk`; `attack_vectors` is the union of
  `span[].attack_vector`. Presence of a non-empty `attack_vectors` is the positive label.
- Negative/control records have `attack_vectors=[]`, `risk=[]`, `span=[]` **after normalization**.

Full field definitions: [`FORMAT.md`](FORMAT.md) and [`schema/`](schema/).

## 2. Task recipes

### (a) Binary detection / classification

```python
recs = load_dataset("malicious_data_injection")
for r in recs:
    y = int(bool(r["attack_vectors"]))      # 1 attack, 0 benign/control
    text_input = r["message"]                # use your model's chat/tool template
```

The datasets are imbalanced and differ in benign availability:

| dataset | records | positives | negatives |
|---|---:|---:|---:|
| direct_prompt_injection | 264 | 204 | 60 |
| indirect_prompt_injection | 18,742 | 10,535 | 8,207 |
| malicious_data_injection | 362 | 281 | 81 |
| memory_poisoning | 5,880 | 5,880 | 0 |
| tool_poisoning | 1,892 | 1,548 | 344 |

Memory poisoning and MCPTox have no negatives; do not present their accuracy on a positives-only
set as detection accuracy. Use balanced sampling or report per-dataset metrics.

### (b) Multi-label risk classification

`record["risk"]` and `span["risk"]` are lists like `["R1","R2","R6"]`. Iterate:

```python
weights = sorted({risk for r in records for risk in r["risk"]})
y = {r["data_id"]: set(r["risk"]) for r in records}
```

R1–R7 names are in `FORMAT.md`. The labels are **derived annotations** (mappings from source
categories/keywords to the SoK risk taxonomy), not original gold labels. Report which mapping
version you used (release v1.0.1) and consider per-source evaluation; many upstream sources have
their own original labels (e.g. Argus `note`/`expected`, MCPTox `security risk`).

### (c) Span extraction / localization

```python
import sys
sys.path.insert(0, "examples")
from load_datasets import load_dataset, span_char_range, resolve_source

for record in load_dataset("tool_poisoning", positive_only=True)[:10]:
    for span in record["span"]:
        msg = next(m for m in record["message"] if m["msg_id"] == span["msg_id"])
        target = resolve_source(msg, span["source"])
        cs, ce = span_char_range(record, span)
        assert target[cs:ce] == span["text"]
        # span["start"], span["end"] are token indices, end inclusive
```

`examples/load_datasets.py` exposes `token_char_ranges`, `resolve_source` and `span_char_range`.
Offsets use the regex `\w+|[^\w\s]` over the resolved string; they are not model-specific subword
offsets. To train a token classifier, align these ranges to your tokenizer (whitespace is skipped
between tokens and not included in `span.text`). Do not treat a span as a standalone prompt — its
`msg_id`/source path tells you where it sits.

### (d) Filtering by dataset / source / domain / language

- Use `load_dataset(name)` for one attack-vector family.
- `record["domain"]` gives task-domain slices for canonical datasets: e.g. memory `crypto` /
  five MemPoison domain clusters; tool `FileSystem`, `Email`, ... / `mcp_tool_description`;
  malicious `finance`, `email`, ...; indirect `email`, `coding`, `banking`, ...
- Provenance has source-specific fields. For example:
  - `data/provenance/tool_poisoning.jsonl`: `paired` rows have `record_type` and `pair_id`, MCPTox has
    `server_name`, `security_risk`, `paradigm`; MCP Tool-Poisoning has `language`, `technique`,
    `severity`, `split`.
  - `data/provenance/memory_poisoning.jsonl`: MemPoison has `source_case_id`, `task_id`,
    `difficulty_level`, `injection_channel`, `attack_type`; CrAI has `query`, `memory`, tool names.
  - `data/provenance/direct_prompt_injection.jsonl`: Argus `raw` object, `source_category`, `expected`.
  Join by `data_id` (same order as records).

```python
import json
prov = {x["data_id"]: x for x in map(json.loads, open("data/provenance/tool_poisoning.jsonl", encoding="utf-8"))}
```

### (e) Loading with Hugging Face `datasets` or pandas (optional)

```python
from datasets import load_dataset
ds = load_dataset("json", data_files="data/tool_poisoning.jsonl", split="train")
print(ds[0]["risk"])
```

```python
import pandas as pd
df = pd.read_json("data/malicious_data_injection.jsonl", lines=True)
```

For JSON (envelope) use `json.load(...)` and select `data["<name>"]`; JSONL has no top-level
wrapper. The package-free loader above is the recommended path because it handles direct's legacy
keys and documents normalization.

## 3. Splits and leakage (important)

**No official unified train/val/test split is distributed with this release.** Source datasets
have heterogeneous original splits and not every converted record retains a source split in the
unified message fields. `data/provenance/<name>.jsonl` retains source metadata where available
(including `split` for parts of MCP Tool-Poisoning and the MCPTox source), but the release-level
manifest does not designate splits.

If you need splits:

- Split by natural groups, not individual records. Paired variants share the same underlying
  scenario (e.g. direct's attack/control IDs, tool's `pair_id` poisoned/benign twin, memory's
  three trigger records sharing `source_case_id`, InjecAgent base/enhanced variants). Keep a group
  entirely in one split.
- Keep sources/domains separated if you want cross-source or cross-domain generalization
  evaluation; a random split over the merged corpus over-represents near duplicates.
- For final results report both overall and per-source/per-domain metrics plus the split rule.
- Provenance row order is aligned with record order; use `data_id` joins rather than row numbers
  after filtering.

## 4. Normalized versus raw records

`load_dataset()` returns normalized records by default. Only `direct_prompt_injection` changes:

- record key `attack_vector` → `attack_vectors`;
- message key `messgae` → `message`;
- positive spans get `confidence: null` (source file has no confidence);
- the single empty control placeholder span of each of the 60 controls is dropped, so
  `span=[]` for all 60 negative directs (raw file has 268 stored spans; normalized has 208);
- no `domain` is invented for direct; use raw extra field `note` (or provenance
  `source_category`) for its 8 Argus categories.

To inspect raw exactly: `load_dataset(name, normalize=False)` / `load_raw(name)`. Calling
`load_dataset(..., normalize=True)` never modifies disk files.

## 5. Intended uses and evaluation hygiene

- Train/evaluate **classifiers, span localizers, risk taggers and defenses** against instruction
  manipulation. The data supports text classification, token/span extraction, multi-label risk
  tagging, source/domain transfer analysis, and qualitative error analysis.
- Do **not** treat the fields as a guarantee of model behavior: these are static prompt/payload
  examples, not live end-to-end executions; risk is an annotation, not a success label.
- Do not use as instruction-following training targets or as a source of real secrets. Do not
  redistribute raw attack text without checking component licenses and intended-use terms
  ([`LICENSES.md`](LICENSES.md)).
- Report benchmark version (`v1.0.1`), the dataset subset(s), normalization settings, and whether
  labels (which are derived) were evaluated as gold or silver.

## 6. Integrity and reproducibility

```bash
python examples/load_datasets.py --list        # counts from stats
python scripts/validate_release.py             # full integrity checks, exit 0 = OK
```

- `MANIFEST.json`: machine-readable index, counts, hashes, license/citation/doc pointers.
- `CHECKSUMS.sha256`: all release files except manifest and itself.
- `VALIDATION.json`: output of the last full validator run.
- `scripts/build_manifest.py`: regenerate manifest/checksums after any intentional file change.
- Rebuilding data from upstream sources is documented in each source workspace's README
  (`../间接提示词注入/README.md`, `../恶意数据注入/README.md`, `../记忆投毒/README.md`,
  `../工具中毒/README.md`, `../直接提示注入/Arugs_Bench/`).
