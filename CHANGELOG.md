# Changelog

This changelog covers the consolidated **`datasets/` release**. Dataset-level construction histories
remain in the individual source workspace READMEs.

## v1.0.1 — 2026-12-29

### Packaging layout only (no data or label changes)

- Moved every dataset payload into `data/` so no data files are exposed at the `datasets/` top
  level: `data/<name>.json`, `data/<name>.jsonl`, `data/<name>.stats.json`, and
  `data/provenance/<name>.jsonl`.
- Added `data/README.md` as the data-directory index and safety note.
- Updated `examples/load_datasets.py` (reads `data/`), `scripts/build_manifest.py` and
  `scripts/validate_release.py`, all documentation links/commands, and the direct-source helper
  scripts (`annotate_risk.py`, `build_stats.py`) to the new paths.
- `MANIFEST.json` now records `"data_dir": "data"` and file paths prefixed with `data/`;
  `CHECKSUMS.sha256`/`VALIDATION.json` were regenerated. The data payloads, labels and
  record/span counts are unchanged from v1.0.0.

## v1.0.0 — 2026-12-29

### Packaging / documentation

- Added a dataset-release landing page (`README.md`), long-form data card (`DATASET_CARD.md`),
  usage recipes (`USAGE.md`), format specification (`FORMAT.md`), licence/attribution summary
  (`LICENSES.md`), citations (`CITATIONS.md`, `CITATIONS.bib`), and this changelog.
- Added per-dataset cards under `cards/`: direct, indirect, malicious data, memory, tool poisoning.
- Added JSON Schema (Draft 2020-12) for the canonical record, direct legacy record and dataset
  envelope; added `schema/README.md`.
- Added standard-library loader/normalizer (`examples/load_datasets.py`) with:
  - `load_raw` / `load_dataset` / `normalize_record`;
  - positive/negative filtering and JSONL export CLI;
  - `resolve_source`, `token_char_ranges`, `span_char_range` span helpers;
  - direct legacy mapping (`attack_vector`→`attack_vectors`, `messgae`→`message`,
    `confidence=None`, drop empty control placeholder spans).
- Added machine-readable `MANIFEST.json` (counts, risk/vector totals, upstream source names,
  file sizes/SHA-256, doc pointers) and `CHECKSUMS.sha256`.
- Added `scripts/validate_release.py` (full integrity + schema invariants + span-offset/text
  verification, JSON↔JSONL equality, stats/provenance checks) and its output
  `VALIDATION.json` (`valid: true`).
- Added `scripts/build_manifest.py` to rebuild manifest/checksums.
- Added `data/provenance/<name>.jsonl` for all five datasets: copied from the project outputs for
  indirect/malicious/memory/tool; for direct, built from the frozen Argus source mapping
  (`V4_0000..V4_0263`, with original `id`, category, expected, source, intent, raw record).

### Data snapshots included (unchanged payloads from the project builds)

| Dataset | State included |
|---|---|
| direct_prompt_injection | Argus-Bench v1.0: 264 records (204 attack + 60 controls), R1–R7 multi-label risk annotations, legacy layout preserved. Stats and full risk lists from previous annotation. |
| indirect_prompt_injection | 18,742 records from AgentDrift/InjecAgent/BIPIA/WAInjectBench_text (10,535 positive, 8,207 negative; 22,884 spans). |
| malicious_data_injection | 362 records from ADI/FinVault (281 positive, 81 negative; 286 spans); V2 build. |
| memory_poisoning | 5,880 positive records from MemPoison full (3,681) + CrAI-SafeFuncCall (2,199); V6 numbering per user confirmation; 7,098 spans. |
| tool_poisoning | 1,892 records from MCPTox (1,348) + MCP Tool-Poisoning v2 (544; 200 positive, 344 negative); 1,548 spans; V3. |

### Totals at v1.0.0

- 5 datasets / 27,140 records (18,448 positive, 8,692 negative), 188,294 messages.
- 32,084 stored span objects; 32,024 annotated spans after the direct control-placeholder
  convention is normalized. No data payload or label was changed by this packaging release.

### Validator / reproducibility note

- The release validator uses `examples/load_datasets.py` to normalize direct records in memory
  only. It checks all 32,084 stored spans and all token/character invariants; the 60 direct
  placeholders are empty and not counted as annotated spans.
- `VALIDATION.json` was written after the release files were finalized; `CHECKSUMS.sha256`
  covers all release files except `MANIFEST.json` and itself.

## Before v1.0.0 (included builds, for history)

| Date | Dataset | Milestone |
|---|---|---|
| 2026-12-27 | indirect_prompt_injection | merged AgentDrift, InjecAgent, BIPIA, WAInjectBench_text; 18,742 records |
| 2026-12-28 | malicious_data_injection | ADI + FinVault V2 unified build; 362 records |
| 2026-12-29 | direct_prompt_injection | R1–R7 multi-label risk annotation + stats completed |
| 2026-12-29 | memory_poisoning | V6 release: 5,880 records (MemPoison + CrAI-SafeFuncCall) |
| 2026-12-29 | tool_poisoning | V3 release: 1,892 records (MCPTox + MCP Tool-Poisoning v2) |
| 2026-12-29 | all | consolidated dataset-release packaging v1.0.0 |

## Planned / possible next versions

- Add an official group-aware train/validation/test split (not present in v1.0.0).
- Obtain explicit permission/licence for WAInjectBench_text or provide a clean replacement.
- Add human audit of weak risk labels and MCPTox `Other`; optional gold spans.
- Any modification to payloads, labels or schema must increment the release version and be
  recorded here; regenerate `MANIFEST.json`, `CHECKSUMS.sha256`, `VALIDATION.json` afterwards.
