# data/ — dataset payloads

All dataset payloads and per-record provenance for release v1.0.1 live here. Top-level
documentation is in [`../README.md`](../README.md); field rules are in [`../FORMAT.md`](../FORMAT.md);
usage is in [`../USAGE.md`](../USAGE.md).

For each of the five dataset names:

- `direct_prompt_injection`
- `indirect_prompt_injection`
- `malicious_data_injection`
- `memory_poisoning`
- `tool_poisoning`

this folder contains:

| File | Contents |
|---|---|
| `<name>.json` | UTF-8 JSON envelope `{ "<name>": [records...] }` |
| `<name>.jsonl` | One record per line, no envelope (same records/order as the JSON array) |
| `<name>.stats.json` | Counts and label/domain/source distributions (metadata, not a training input) |
| `provenance/<name>.jsonl` | One provenance object per record, same `data_id` order as the dataset |

Do not add or rename data files directly. Regenerate `../MANIFEST.json` and `../CHECKSUMS.sha256`
with `python ../scripts/build_manifest.py`, then validate with
`python ../scripts/validate_release.py --write-validation`.

**Loading:** use `load_dataset(name)` / `load_raw(name)` from `../examples/load_datasets.py`.
The loader reads from this `data/` directory and normalizes only the legacy
`direct_prompt_injection` layout in memory (raw file is unchanged). Its 60 empty control
placeholder spans remain in the raw file; annotated spans after normalization = 208.

**Safety:** these files contain adversarial prompts and simulated secrets/malicious tool metadata.
They are defensive research data, not instructions to execute.
