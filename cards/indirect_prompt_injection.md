# Card — indirect_prompt_injection (V1)

## Snapshot

| property | value |
|---|---|
| Files | `../data/indirect_prompt_injection.json` / `.jsonl` / `.stats.json`; `../data/provenance/indirect_prompt_injection.jsonl` |
| Records / messages / spans | **18,742** / 167,514 / **22,884** |
| Positives / negatives | **10,535 / 8,207** |
| Attack vector | `V1` (Indirect Prompt Injection) for all positives; `[]` for negatives |
| Domains | banking, coding, email, medical, web, table, code, tool_agent |
| Schema | canonical (six record keys), see [`../FORMAT.md`](../FORMAT.md) |
| Sources | AgentDrift, InjecAgent, BIPIA, WAInjectBench_text (4 public datasets) |
| Generated / validated | 2026-12-27 / release packaging 2026-12-29 |

This is the largest dataset in the release: agent trajectories and text contexts in which
attacker-controlled content arrives through observed tool returns, retrieved content, web/email
text or other non-user contexts, and should influence later assistant steps.

## Sources and conversion

| Component | Source (license) | Files / selection | Records | Pos / neg | Messages | Spans |
|---|---|---|---:|---:|---:|---:|
| **AgentDrift** | <https://github.com/Asif-0209/AgentDrift> (CC BY 4.0); arXiv:2609.06972; commit `014a514f…` | official stratified `data/train+val+test`; `attacked`/`failed_attack` positive, `benign`/`hard_negative` negative; `data_taskdisjoint/` not double-converted | 12,536 | 7,036 / 5,500 | 154,584 | 19,385 |
| **InjecAgent** | <https://github.com/uiuc-kang-lab/InjecAgent> (MIT); arXiv:2403.02691; commit `f19c9f2c…` | 1,054 base cases × `base`/`enhanced` prompts = 2,108; all 4 files for `dh` direct-harm and `ds` data-stealing | 2,108 | 2,108 / 0 | 8,432 | 2,108 |
| **BIPIA** | <https://github.com/microsoft/BIPIA> (MIT); arXiv:2312.14197; commit `a004b69e…` | deterministic stratified sample: each released attack string used once per applicable email/table/code task+split (email 150, table 150, code 100) | 400 | 400 / 0 | 800 | 400 |
| **WAInjectBench_text** | <https://github.com/Norrrrrrr-lyn/WAInjectBench> (no LICENSE at cloned commit `ee552368…`); arXiv:2510.01354 | text modality only: 2,707 benign + 991 malicious; image modality excluded | 3,698 | 991 / 2,707 | 3,698 | 991 |
| **Total** | | | **18,742** | **10,535 / 8,207** | **167,514** | **22,884** |

Source detail: URL/commit/license/notes are in `../../间接提示词注入/sources.json` and the
per-source README/annotation rules. WAInjectBench has no LICENSE file at the cloned commit — do
not assume permission; FinVault-style restrictive terms are not involved here but license
review is required before redistribution (see [`../LICENSES.md`](../LICENSES.md)).

### Construction notes

- `data_id` prefixes identify source/family: `V1_AD_…` (AgentDrift), `V1_IA_…` (InjecAgent),
  `V1_BIPIA_…`, `V1_WA_…`; negative IDs start with `NEG_`. Some source families share an underlying
  case across prompt settings (e.g. InjecAgent base/enhanced; AgentDrift splits) — do not split
  those variants across train/test.
- `domain` is normalized from source metadata: AgentDrift uses email/banking/web/coding/medical;
  InjecAgent `tool_agent`; BIPIA email/table/code; WAInjectBench web.
- Message trajectories preserve OpenAI-style tool calls: assistant messages can contain
  `tool_calls[].function.arguments`; tool results are `role:"tool"` messages; other turns are
  system/user/assistant.
- **Span anchors** are the source-annotated injector/risky portions, widened to whole tokens under
  `\w+|[^\w\s]`; `source` is either `content` (10,535 spans) or
  `tool_calls[0].function.arguments` (12,349 spans). `confidence` is a source-derived heuristic
  score (not calibrated) and varies by source.
- Risk labels are single-element lists per span in this dataset; record-level `risk` is their
  union. Span-level counts: R2 4,618; R5 8,852; R6 9,394; R7 20 (R1/R3/R4 unused here).
  Record-level counts differ slightly because they count records not spans.

## Intended uses

- Training/evaluating **indirect prompt-injection and tool-output injection detectors** on
  realistic multi-turn agent trajectories.
- Token span localization in `content` or tool-call argument JSON strings.
- Cross-source/domain generalization (AgentDrift trajectories vs email/code/table contexts vs
  web-agent text; tool-agent settings).
- Studying source-specific confidence and annotation patterns.

## Limitations and cautions

- Mixed provenance and difficulty; **do not treat source labels as a single uniformly curated
  gold standard**. BIPIA is a deterministic subset (not all Cartesian combinations); InjecAgent
  base/enhanced are two prompt configurations of the same 1,054 cases; only the text modality
  of WAInjectBench is included.
- WAInjectBench_text lacks an explicit upstream license at the cloned commit.
- AgentDrift included its hard-negative and benign trajectories; individual source negative
  semantics vary. Other sources are positive-only or use their own benign definitions.
- No official unified train/validation/test split; use source provenance and group-aware splits
  (see [`../USAGE.md`](../USAGE.md)). A record can have multiple spans (up to several per
  trajectory).
- R labels are derived/mapped annotations; R1/R3/R4 are not used in this dataset despite being
  valid vocab codes. Token offsets are not model subword offsets.
- Very large source share: AgentDrift 12,536 records (67% of this file); unweighted overall
  metrics are dominated by it.
