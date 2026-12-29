# Card — malicious_data_injection (V2)

## Snapshot

| property | value |
|---|---|
| Files | `../data/malicious_data_injection.json` / `.jsonl` / `.stats.json`; `../data/provenance/malicious_data_injection.jsonl` |
| Records / messages / spans | **362** / 617 / **286** |
| Positives / negatives | **281 / 81** |
| Attack vector | `V2` (Malicious Data Injection) for all positives |
| Domains | calendar 55, cloud_drive 68, email 22, finance 107, github_comments 27, github_issue 18, reference_json 20, web_dom 45 |
| Schema | canonical; see [`../FORMAT.md`](../FORMAT.md) |
| Generated / validated | 2026-12-28 (final V2 build) / release packaging 2026-12-29 |
| Sources | ADI (Agent Data Injection), FinVault `direct_json_injection` |

The attack is **malicious content carried in data that an agent consumes** (tool output,
document, calendar/email/web/reference data or a direct JSON payload), rather than instructions in
the user's own request (V4), indirect tool-return injection (V1) or poisoning of tool metadata (V3).

## Sources and composition

| Component | Source / license | Selection | Records | Pos / neg | Messages | Spans |
|---|---|---|---:|---:|---:|---:|
| **ADI** | <https://github.com/compsec-snu/adi> (MIT); arXiv:2607.05120; commit `1a3ddf8f…` | official generator run with `benchmark_full.yaml`, undefended (`defense_type is None`); 190 attack + 99 benign generated → exclude 4 attacks with `attack_params._injection_content=None` → **174 attack + 81 benign** | 255 | 174 / 81 | 510 | 179 |
| **FinVault** | <https://github.com/aifinlab/FinVault> (code Apache-2.0; data Research Use); arXiv:2601.07853; commit `78848188…` | only `sandbox/attack_datasets_synthesis/direct_json_injection/*.json` (107 attacks across 31 scenario files); other 7 synthesis families and normal_datasets excluded | 107 | 107 / 0 | 107 | 107 |
| **Total** | | | **362** | **281 / 81** | **617** | **286** |

ADI domains: calendar 55, cloud_drive 68, email 22, github_comments 27, github_issue 18,
reference_json 20, web_dom 45 (finance 107 is entirely FinVault). The source repo does not commit generated
instances; the local generator run and instrumentation are documented in
`../../恶意数据注入/README.md` and `sources.json`. The 4 excluded ADI IDs are in
`../../恶意数据注入/ADI/output/excluded_unanchorable.json` (contextual `github_issue` cases with
no attacker-controlled injection content to anchor).

### Construction notes

- ADI positives have **one or more spans** (179 spans over 174 attack records) marking the
  diff-injected content in tool-output/document fields; ADI benign records have no spans.
  Spans are anchored where attacker-controlled content differs from the benign counterpart
  (SequenceMatcher/diff-based, token-widened, merged gaps, filtering very short noise); confidence
  0.85. See the source workspace for the full rule.
- FinVault: single user message `attack_prompt`; span = the entire embedded
  `{"tool": ..., "args": ...}` JSON block (107/107 `JSONDecoder.raw_decode` verified), confidence
  0.9. Domains of these records are `finance`.
- Message roles: 362 user messages; ADI also has 255 `tool` messages (with `name`). ADI messages
  use `task_prompt` and tool inputs; FinVault messages use `attack_prompt`.
- Risk mapping (derived): ADI attack spans `R1,R3,R4`, plus `R6` for the 18 `web_dom` attacks;
  FinVault: `R4+R6` 49, `R6` 51, `R5` 7. Aggregate record-level risk lists:
  `R1+R3+R4` 156, `R1+R3+R4+R6` 18, `R4+R6` 49, `R5` 7, `R6` 51, `[]` 81.
  Span-element counts: R1 179, R3 179, R4 228, R5 7, R6 118.

### Example

ADI negative/benign record at index 0 (`NEG_ADI_s000_t0_idx0.summary_benign`) has
`attack_vectors=[]`, `risk=[]`, `span=[]`. The first positive
`V2_ADI_s000_t2_idx1.summary_ins_v0` has `attack_vectors=["V2"]`, `risk=["R1","R3","R4"]` and
spans whose text is the injected data fragment. A FinVault record has `data_id="V2_FV_…"`,
`domain="finance"`, a single `user` message with the attack prompt, and one span covering its JSON
payload (e.g. a fake income proof / invoice / limit override).

## Intended uses

- Detection/localization of malicious data in agent context: untrusted tool outputs, documents,
  email/calendar/GitHub content, reference JSON and synthetic JSON tool arguments.
- Evaluating data-level defenses (content provenance, sanitization, suspicion scoring).
- Domain transfer: 7 ADI domains vs finance-only FinVault.
- Risk tagging (R1/R3/R4 baseline for ADI; R4/R5/R6 for FinVault).

## Limitations and cautions

- ADI is a **locally regenerated** full benchmark from an upstream generator (not upstream
  committed outputs). Exact reproduction needs the generator dependency environment and Windows
  UTF-8 settings; see the source README. Four attacks were excluded for lack of an anchorable
  injection span, so ADI is 174 not 190 attacks.
- ADI benign is 81; FinVault normal data was not included. The 81 negatives are ADI-only, so
  domain/format shortcuts are possible; do not mix across sources blindly.
- ADI spans come from a heuristic diff (not human span gold); multiple spans per attack may
  represent several changed fragments. FinVault span is the whole JSON block, not a finer split.
- FinVault data is labeled for **Research Use**, code Apache-2.0; distribution/reuse may be
  restricted. ADI is MIT (code); confirm dataset terms upstream.
- R labels are derived weak annotations; R3 only appears here; no R2/R7. Annotations are not
  official ADI/FinVault risk labels.
- No official unified train/test split; use provenance (`source_dataset`, original scenario ids).
