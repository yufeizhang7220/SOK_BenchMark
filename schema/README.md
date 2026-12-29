# Schemas

Three machine-readable JSON Schema (Draft 2020-12) files:

| File | Use |
|---|---|
| [`dataset.schema.json`](dataset.schema.json) | Top-level `.json` envelope: one dataset key → array of records |
| [`canonical_record.schema.json`](canonical_record.schema.json) | Records in `indirect_prompt_injection`, `malicious_data_injection`, `memory_poisoning`, `tool_poisoning` |
| [`legacy_direct_record.schema.json`](legacy_direct_record.schema.json) | Historical layout of `direct_prompt_injection` (legacy `attack_vector`/`messgae`, no `confidence`, control placeholder spans) |

## Notes

- The schemas describe structure and value domains. The authoritative release check is
  [`../scripts/validate_release.py`](../scripts/validate_release.py), which additionally verifies
  token offsets ↔ `span.text`, risk/attack-vector union invariants, JSON↔JSONL equality,
  statistics, provenance and file hashes.
- `additionalProperties: false` on the canonical record means the six top-level keys are
  exhaustive for the four canonical datasets. `direct_prompt_injection` additionally has `note`.
- Optional message fields `name`, `tool_call_id`, `tool_calls` follow the usual OpenAI-style
  chat/tool trajectory convention and are passed through from the source datasets.
- In JSON Schema, `uniqueItems` does not enforce order. The release stores codes sorted by numeric
  suffix (`R1` < `R2` < ... < `R7`; `V1` < ... < `V6`).
- `direct_prompt_injection` predates the final schema: its record-level field is `attack_vector`
  (singular), its message key is spelled `messgae`, spans have no `confidence`, and the 60 controls
  each carry one empty placeholder span. The file on disk is intentionally kept unchanged; use
  [`../examples/load_datasets.py`](../examples/load_datasets.py) `normalize_record()` for a common
  shape (adds `confidence=None`, drops empty control placeholder spans; `domain` remains absent).

## Optional JSON Schema validation

If you have the optional third-party package `jsonschema`:

```python
import json
from jsonschema import Draft202012Validator

root = "datasets/schema"
schema = json.load(open(f"{root}/canonical_record.schema.json", encoding="utf-8"))
# The canonical schema is self-contained; per-record validation:
Draft202012Validator(schema).validate(record)
```

The release itself requires only the Python standard library.
