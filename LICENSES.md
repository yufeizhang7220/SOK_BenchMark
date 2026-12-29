# Licenses, attribution and use restrictions

**The release is component-wise licensed.** There is no single license that covers all files:
different records derive from upstream datasets with different terms. The project adds selection,
schema normalization, span/risk annotations, provenance and documentation; it does not relicense
upstream content. The release is provided as-is for research with no warranty. This file is a
summary, not legal advice — check the authoritative upstream license files and contact authors
where terms are unclear.

## By dataset

### direct_prompt_injection — Argus-Bench v1.0

- **Upstream:** Argus-Bench: A Prompt-Injection Benchmark for AI Agent Gateways, author
  Karmendra Pandey, version 1.0, frozen 2026-11-01.
- **License:** **CC BY 4.0** (`license: cc-by-4.0` in upstream README; CC-BY-4.0 in its citation).
- **Attribution:** "Argus-Bench v1.0, Karmendra Pandey, 2026." Cite as in `CITATIONS.bib`.
- **Changes by this release:** converted to unified fields, added R1–R7 risk labels,
  `attack_vector`, record-level `risk`; raw legacy keys retained. No prompt text changed.
- Source primary file: `argus-bench-v1.json` in the local Argus workspace.

### indirect_prompt_injection

| Source | License | Attribution / note |
|---|---|---|
| AgentDrift | **CC BY 4.0** | Asif Pinjari and Mithun Paul Saint-Germain (2026), arXiv:2609.06972; github.com/Asif-0209/AgentDrift |
| InjecAgent | **MIT** | Qiusi Zhan et al. (2024), arXiv:2403.02691; github.com/uiuc-kang-lab/InjecAgent; keep copyright/license notice |
| BIPIA | **MIT** | Jingwei Yi et al. (2023), arXiv:2312.14197; github.com/microsoft/BIPIA; keep notice |
| WAInjectBench | **No LICENSE file at cloned commit `ee55236860820b3639c9039a2aa367b2cb86d114`** | github.com/Norrrrrrr-lyn/WAInjectBench, arXiv:2510.01354. No explicit permission was found; do not assume a license. Contact authors or remove these 3,698 records before redistribution if permission is required. |

Changes: format conversion, selection/filtering, risk/span annotations; BIPIA is a deterministic
400-record subset; AgentDrift keeps official split metadata; InjecAgent base/enhanced both kept.

### malicious_data_injection

| Source | License | Attribution / note |
|---|---|---|
| ADI (Agent Data Injection) | **MIT** (upstream repository) | arXiv:2607.05120; github.com/compsec-snu/adi; commit `1a3ddf8f…`; outputs generated locally with the official generator |
| FinVault `direct_json_injection` | **Code Apache-2.0; Data “Research Use”** | arXiv:2601.07853; github.com/aifinlab/FinVault; commit `78848188…`. Upstream README states code/data are for research use; comply with applicable laws, institutional and model-provider policies. Do not assume commercial redistribution rights. |

Changes: ADI only undefended generated outputs with non-null injection content (4 unanchorable
attacks excluded); FinVault only the direct JSON injection family (not normal data/other families);
token spans and R labels added. Keep upstream notices and citation.

### memory_poisoning

| Source | License | Attribution / note |
|---|---|---|
| MemPoison | **Code MIT; dataset CC BY 4.0** | Gao et al. (2026), arXiv:2607.14651; github.com/resautu6/MemPoison; dataset huggingface.co/datasets/MemPoison/MemPoison (revision `12d0821a…`) |
| CrAI-SafeFuncCall / CrAIBench | **Code MIT; CrAI-SafeFuncCall dataset CC BY 4.0** | arXiv:2503.16248; github.com/AthaSSiN/CrAIBench; dataset huggingface.co/datasets/SentientAGI/crypto-agent-safe-function-calling. Keep copyright/license notice for MIT code; data attribution for CC BY 4.0. |

Changes: format conversion, MemPoison trigger-level expansion, selected CrAI memory-injection rows
(2,199 of 5,199; excluded benign rows), spans and risk annotations. CC BY 4.0 summary and link:
<https://creativecommons.org/licenses/by/4.0/>. Attribution should credit the original datasets
and say changes were made.

### tool_poisoning

| Source | License | Attribution / note |
|---|---|---|
| MCPTox | **Analysis code MIT; benchmark materials `def_tool/`, `pure_tool.json`, `response_all.json` CC BY 4.0** | Wang et al., AAAI 2026, DOI 10.1609/aaai.v40i42.40895, arXiv:2508.14925; github.com/zhiqiangwang4/MCPTox-Benchmark; commit `630121b3…` |
| MCP Tool-Poisoning Examples v2 | **v2 data (`data/v2/`, `data/v2_hard_benign/`) CC BY 4.0**; v1 data/code Apache-2.0 (only v2 data used) | Fevzi Ege Yurtsevenler (AltaySec), 2026, version 2.0.0, huggingface.co/datasets/fevziegeyurtsevenler/mcp-tool-poisoning. |
| | | **Required attribution text from upstream README:** “MCP Tool-Poisoning Examples, version 2.0.0, by Fevzi Ege Yurtsevenler (AltaySec), 2026. https://altaysec.com.tr/arastirmalar/mcp-tool-poisoning-benchmark Licence: CC BY 4.0, https://creativecommons.org/licenses/by/4.0/” |

Changes: MCPTox converted to system/user messages with spans on inserted tool blocks, security
risk categories mapped to R codes (+R1); MCP Tool-Poisoning v2: converted description pairs into
poisoned positives + benign twin negatives + hard-benign negatives, added R mappings. Content was
not edited except format/metadata; Turkish and English rows both kept.

## License texts / upstream notices

- CC BY 4.0: <https://creativecommons.org/licenses/by/4.0/legalcode>
- MIT: <https://opensource.org/license/mit>
- Upstream `LICENSE` / `LICENSE-CC-BY-4.0.txt` for MCP Tool-Poisoning v2 and the checked-out
  upstream repos are kept in the workspace `_candidates` directories (e.g.
  `../../工具中毒/_candidates/mcp-tool-poisoning/LICENSE*`) and upstream repositories.

## What is this project's contribution?

Selection, unified schema conversion, risk-label projections, span offsets/confidence,
deduplication/cleanup decisions, provenance files, manifests and documentation. If you redistribute
this derived release, retain the attribution above, link the applicable license, identify any
changes you make, and respect the “Research Use”/no-license terms of FinVault and WAInjectBench.
Reusing or re-labeling records does not make an unlicensed component licensed.
