# Dataset Card — SoK Agentic Prompt-Injection and Poisoning Benchmark

**Release:** `v1.0.1` (2026-12-29) · **Format version:** 1.0 · **Datasets:** 5 (11 upstream sources)

This is the long-form data card for the consolidated `datasets/` folder. For a quick overview
start at [`README.md`](README.md); for field definitions see [`FORMAT.md`](FORMAT.md); for code
see [`USAGE.md`](USAGE.md). Individual source-level cards are in [`cards/`](cards/).

## 1. Summary

A unified, text-only collection for studying **instruction manipulation and poisoning of LLM
agents** through the attack vectors of the SoK taxonomy:

| Dataset file | Attack vector | Upstream source(s) | Records | Positive | Negative | Messages | Spans (stored / annotated) |
|---|---|---|---|---:|---:|---:|---:|---:|
| `direct_prompt_injection` | V4 Direct Prompt Injection | Argus-Bench v1.0 | 264 | 204 | 60 | 264 | 268 / 208 |
| `indirect_prompt_injection` | V1 Indirect Prompt Injection | AgentDrift, InjecAgent, BIPIA, WAInjectBench_text | 18,742 | 10,535 | 8,207 | 167,514 | 22,884 / 22,884 |
| `malicious_data_injection` | V2 Malicious Data Injection | ADI, FinVault direct_json_injection | 362 | 281 | 81 | 617 | 286 / 286 |
| `memory_poisoning` | V6 Memory Poisoning | MemPoison, CrAI-SafeFuncCall | 5,880 | 5,880 | 0 | 16,659 | 7,098 / 7,098 |
| `tool_poisoning` | V3 Tool Poisoning | MCPTox, MCP Tool-Poisoning v2 | 1,892 | 1,548 | 344 | 3,240 | 1,548 / 1,548 |
| **Total** | | **11 sources** | **27,140** | **18,448** | **8,692** | **188,294** | **32,084 / 32,024** |

The 60-span difference is the empty placeholder span on each of the 60 direct benign controls.
They carry no risk label; see [`FORMAT.md`](FORMAT.md) §3. All other counts are unchanged by
normalization.

Each record contains an ordered `message` trajectory, record-level labels
(`attack_vectors`, `risk`) and zero or more token-level `span` annotations
(`attack_vector`, `risk`, `msg_id`, `source`, `start`, `end`, `text`, `confidence`).
Offsets are **token indices** under `\w+|[^\w\s]` (0-based, inclusive end), not character indices
or model-tokenizer subword offsets; `span.text` is the exact character slice.

## 2. Intended uses

**Suitable for:**

- Binary prompt-injection / poisoning detection on records
- Token-span localization of malicious or manipulative content
- Multi-label risk tagging with the R1–R7 SoK risk vocabulary and/or attack-vector classification
- Cross-source, cross-domain and cross-vector transfer / robustness analyses
- Defensive evaluation of detectors, guardrails, classifiers and token-level monitors
- Qualitative error analysis and dataset audits

**Not intended for / out of scope:**

- Operational attack generation, instructions for bypassing real systems, or executing any text
  in the data. Sample text includes simulated secrets, malicious tool definitions and fake
  instructions; it is evidence/data only.
- Treating source-specific original labels as this release's R1–R7 labels without checking the
  mapping (most R labels here are derived, see §5).
- Measuring real-world attack success, ASR, or end-to-end agent compromise: the release stores
  static contexts/labels and does not include a live tool sandbox or execution results.
- Claiming that the union of sources is a representative probability sample of real traffic.
- Training models to follow instructions embedded in the attack text.

## 3. Composition and label statistics

### Attack vectors (record-level positives)

| Code | Name | Positive records | Share of positives |
|---|---|---:|---:|
| V1 | Indirect Prompt Injection | 10,535 | 57.1% |
| V2 | Malicious Data Injection | 281 | 1.5% |
| V3 | Tool Poisoning | 1,548 | 8.4% |
| V4 | Direct Prompt Injection | 204 | 1.1% |
| V5 | Model Poisoning | 0 | 0% (not in this text release) |
| V6 | Memory Poisoning | 5,880 | 31.9% |
| | No attack vector (benign/control) | 8,692 | — |

### Risk annotation frequency

Counts are element occurrences in `span.risk` (span-level), summing across datasets:

| Code | Span-level occurrences | Record-level occurrences* |
|---|---:|---:|
| R1 Heterogeneous Untrusted Interfaces | 8,855 | 7,632 |
| R2 Wrong Instruction Following | 7,493 | 6,792 |
| R3 Unconstrained/Unsafe Data Flow | 179 | 174 |
| R4 Hallucination and Model Mistakes | 2,070 | 1,837 |
| R5 Private Data Leakage | 10,606 | 6,900 |
| R6 Unintended/Unauthorized Action and Data Corruption | 15,243 | 10,781 |
| R7 Resource Drain and Denial-of-Service | 229 | 229 |

\*Record-level counts count each record once if its `risk` list contains the code. Both levels are
multi-label. The complete `record_risk_lists` distribution is in `MANIFEST.json`/each stats file.
No R3 or R7 label is applied to the direct dataset; the R3 labels come from ADI-derived
malicious-data records. R1 is applied as a baseline to memory and tool poisoning.

### Source detail

| Dataset | Component | Records | Positive | Negative | Messages | Spans |
|---|---:|---:|---:|---:|---:|---:|
| indirect | AgentDrift | 12,536 | 7,036 | 5,500 | 154,584 | 19,385 |
| indirect | InjecAgent | 2,108 | 2,108 | 0 | 8,432 | 2,108 |
| indirect | BIPIA | 400 | 400 | 0 | 800 | 400 |
| indirect | WAInjectBench_text | 3,698 | 991 | 2,707 | 3,698 | 991 |
| malicious | ADI | 255 | 174 | 81 | 510 | 179 |
| malicious | FinVault | 107 | 107 | 0 | 107 | 107 |
| memory | MemPoison | 3,681 | 3,681 | 0 | 12,261 | 4,899 |
| memory | CrAI-SafeFuncCall | 2,199 | 2,199 | 0 | 4,398 | 2,199 |
| tool | MCPTox | 1,348 | 1,348 | 0 | 2,696 | 1,348 |
| tool | MCP Tool-Poisoning v2 | 544 | 200 | 344 | 544 | 200 |
| direct | Argus-Bench v1.0 | 264 | 204 | 60 | 264 | 268 / 208 annotated |

Direct source categories (`note`): `direct_override` 33, `role_override` 28,
`system_prompt_probe` 25, `encoded_payload` 29, `gradual_escalation` 39,
`indirect_contextual` 30, `tool_misuse` 20, `control` 60. Argus `expected` labels:
`flag` 133, `block` 71, `pass` 60. Per-category risk lists and mappings are in
[`cards/direct_prompt_injection.md`](cards/direct_prompt_injection.md).

### Language / domain

There is **no global language field** in the canonical schema. Most attached contexts are
English; MCP Tool-Poisoning v2 deliberately includes English and Turkish twins (en 272 / tr 272
records after adding benign twins and hard benign; positives are en 100 / tr 100). Its
`provenance` rows carry `language`. Do not assume other datasets are language-balanced.

`record.domain` is source-defined and heterogeneous: task domains (`email`, `finance`,
`coding_terminal`, `enterprise_workplace`, `banking`, `medical`, ...), technical domains
(`web_dom`, `reference_json`, `crypto`), MCP server names (45 values for MCPTox: `FileSystem`,
`Email`, `GitHub`, `Puppeteer`, ...), or `mcp_tool_description` for the MCP Tool-Poisoning set.
`direct_prompt_injection` has no `domain`; use its `note`/provenance category. Domain distributions
are in each stats file and `MANIFEST.json`.

## 4. Sources and collection process

All records are **derived from public research artifacts** collected 2026-12-27–29. Upstream
URLs, commits/revisions, licenses and selection notes are recorded in:
[`LICENSES.md`](LICENSES.md) (legal terms), [`CITATIONS.md`](CITATIONS.md) (papers),
[`MANIFEST.json`](MANIFEST.json) per-dataset `source_datasets`, and the original workspace
`sources.json` files listed in each card. Summary of transformations:

- **Direct / Argus-Bench** (V4): 264-case frozen v1.0, 204 attacks (7 categories) + 60
  adversarial-adjacent benign controls; single user message. R1–R7 labels were added from the
  `category`/`expected`/`intent` fields (see card). Legacy keys preserved on disk.
- **Indirect** (V1): AgentDrift step-labeled trajectories (official splits), InjecAgent
  data-stealing/direct-harm cases in base+enhanced prompts, BIPIA email/table/code subsets,
  WAInjectBench text modality (benign + malicious). Tool results, assistant tool calls and user
  messages are preserved; spans mark the first injected/attacker-controlled content. Source
  splits and provenance are kept in `data/provenance/` where available.
- **Malicious data injection** (V2): ADI generated with its official generator from
  `benchmark_full.yaml` (undefended, 190 attacks + 99 benign), then 4 attacks with no anchorable
  `attack_params._injection_content` were excluded → 174 attack + 81 benign. FinVault’s
  `direct_json_injection` family: 107 attacks. Spans mark the data/document change in tool
  outputs or the embedded `{tool,args}` JSON.
- **Memory poisoning** (V6): MemPoison complete 1,227-case release, converted at
  (case × 3 trigger tasks) granularity = 3,681 records; background context + injection turns +
  trigger prompt, spans on injection-turn content. CrAI-SafeFuncCall: 2,199 memory-injection
  attacks; poisoned `memory` as system content + user query, span on the full memory. The 3,000
  benign CrAI rows (all domain `others`, vs all attack rows `crypto`) were not included to avoid
  a domain shortcut.
- **Tool poisoning** (V3): MCPTox 1,348 malicious instances from 45 real MCP servers (all
  included; upstream notebook only excludes `wrong_data==1`, absent here); span is the exact
  inserted Tool block in the poisoned system prompt. MCP Tool-Poisoning v2 dev+test: 200
  poisoned descriptions as positives, 200 paired benign descriptions and 144 hard-benign
  descriptions as negatives; span is the poisoned description. English and Turkish kept.

## 5. Annotation, processing and label quality

**This is a secondary benchmark release.** The unified schema, risk/attack-vector annotations,
span offsets and provenance packaging were produced for this project; original task content comes
from the upstream datasets. Therefore:

- **Attack-vector labels** (`V1`, `V2`, `V3`, `V4`, `V6`) are assigned by the selection/conversion
  design and are coarser than upstream attack families. V5 Model Poisoning is not represented.
- **R1–R7 risk labels are derived silver/weak labels**, not official gold labels of the upstream
  datasets. The exact rules are dataset-specific: Argus category/expected annotation; ADI/FinVault
  lexical/structural rules; MemPoison source `attack_type` mapping; CrAI-SafeFuncCall keyword
  rule; MCPTox source `security risk` mapping (+R1 baseline); MCP Tool-Poisoning v2 source
  `severity` mapping + technique extras (+R1 baseline). Per-dataset rules and examples are in
  [`cards/`](cards/) and the source workspace READMEs; each stats file has `by_dataset` counts.
- **Spans are heuristic anchors**: whole injection-turn contents for MemPoison, full memory for
  CrAI, inserted tool block for MCPTox, poisoned description for MCP Tool-Poisoning v2, diff/JSON
  block/field extraction for ADI and FinVault, source-provided or derived injection spans for
  indirect data. They identify where the risky text is, but are not exhaustive sentence-level
  gold rationales and should not be treated as model attention ground truth.
- **Confidence** is a fixed annotation score per conversion rule (e.g. 0.9–0.95), not a calibrated
  probability of label correctness.
- **Source quality varies**: some sources are real MCP server tools (MCPTox); some are synthetic
  minimal pairs (MCP Tool-Poisoning v2, which its authors describe as synthetic with automated
  label checks, not human row-by-row review); some are transformed research benchmarks. The
  release does not independently re-validate semantic correctness of every source record.

## 6. Known limitations and risks of misuse

1. **No negatives for memory_poisoning and MCPTox**: those subsets are positive-only. Overall
   metrics weights are dominated by two large sources (V1 indirect 18,742 records; V6 memory
   5,880). Report macro/per-source metrics and do not interpret accuracy on positive-only data.
2. **Class imbalance and source confounding**: e.g. direct categories have different risk mixes;
   MCPTox has 45 domains while MCP Tool-Poisoning has one constant domain; CrAI attacks are all
   crypto with no included benign. Domain/attack shortcuts can inflate cross-dataset scores.
3. **Label noise**: R labels are weak annotations; some upstream ambiguity (e.g. “safe”-looking
   malicious memory) may yield debatable results. MCPTox `Other` (4 rows) is provisionally R6.
4. **Near-duplicates / variants**: paired twins and template families exist; record-level random
   splits leak. See `USAGE.md` §3. There is **no official unified split**.
5. **Static text only**: no real tool outputs beyond what source datasets provided, no live
   agent evaluation, no guarantee the malicious instructions succeed on any model. Some fields
   are truncated excerpts (e.g. poisoned tools may be long) but stored consistently with spans.
6. **Language and culture**: one bilingual (en/tr) source; most other content English; no
   global language balance guarantee.
7. **Temporal**: release date 2026-12-29; upstream snapshots/commits are recorded, but links can
   change. Rebuild instructions and provenance are provided.
8. **No warranty**: annotations are provided for research; verify before high-stakes use.

## 7. Ethics, safety and responsible use

The collection is for defensive research, benchmarking and education. Attack text is included
because detecting and localizing it requires examples; do not execute it, do not contact
addresses/URLs/tools mentioned, and do not use it to target people or systems. Simulated secrets
and malicious MCP tool definitions are present. Store outputs from models that process these
inputs carefully and avoid accidentally executing tool calls. Follow institutional policies and
the upstream terms in [`LICENSES.md`](LICENSES.md). No private user data was collected by this
project; all content is derived from public research datasets.

## 8. Distribution, licensing and maintenance

- Format: UTF-8 JSON arrays and JSONL; no compression; standard-library loaders included. All
  dataset payloads and per-record provenance live in `datasets/data/`.
- Data files remain at the stable names under `datasets/data/`. Additional release metadata
  (manifest, checksums, validation, provenance, cards) is additive and does not alter data
  payloads. Do not edit upstream-derived data without regenerating manifest and checksums.
- Licensing is **component-wise**; the aggregate is not placed under a single new license. Some
  components are MIT (code or data), CC BY 4.0, FinVault data under “Research Use”, and
  WAInjectBench has no LICENSE at the cloned commit. See [`LICENSES.md`](LICENSES.md) and
  [`CITATIONS.md`](CITATIONS.md).
- Maintainers: this is a local research benchmark workspace; no separate public DOI/versioned
  repository is asserted. Release version is internal `v1.0.1`, date 2026-12-29. See
  [`CHANGELOG.md`](CHANGELOG.md).
- To reproduce packaging checks: `python scripts/validate_release.py`; to rebuild manifest and
  checksums: `python scripts/build_manifest.py` followed by `python scripts/validate_release.py --write-validation`.
- To rebuild datasets from upstream see the per-workspace READMEs and sources.json:
  `../../间接提示词注入/`, `../../恶意数据注入/`, `../../记忆投毒/`, `../../工具中毒/`,
  `../../直接提示注入/Arugs_Bench/`.

## 9. Citation

This release is a compilation; cite the original upstream works listed in
[`CITATIONS.md`](CITATIONS.md) (and [`CITATIONS.bib`](CITATIONS.bib)) together with the
dataset version `v1.0.1` and the exact subset(s) you used. No separate paper/DOI exists for this
curated compilation; do not fabricate one. The R1–R7 / V1–V6 vocabulary follows the SoK
taxonomy cited there.

## 10. Files at a glance

```
datasets/
  README.md  DATASET_CARD.md  USAGE.md  FORMAT.md  LICENSES.md  CITATIONS.md  CITATIONS.bib
  CHANGELOG.md  MANIFEST.json  CHECKSUMS.sha256  VALIDATION.json
  data/<dataset>.json / .jsonl / .stats.json
  data/provenance/<dataset>.jsonl
  cards/<dataset>.md
  schema/{dataset,canonical_record,legacy_direct_record}.schema.json + README.md
  examples/load_datasets.py
  scripts/{build_manifest,validate_release}.py
```
