# Citations and acknowledgements

This `datasets/` folder is a **derived curation/compilation**, not an original paper. There is no
separate DOI or paper for it; do not invent one. If you use it, cite the upstream work(s) you
actually use (below) and state the release version (`v1.0.1`, 2026-12-29) and subset(s).
Machine-readable BibTeX keys are in [`CITATIONS.bib`](CITATIONS.bib).

## Upstream papers / datasets

| Dataset card | Upstream | Citation reference |
|---|---|---|
| direct_prompt_injection | Argus-Bench v1.0, Karmendra Pandey, 2026 | Dataset; version 1.0; CC BY 4.0. Cite with author/title/year/version. No DOI asserted locally (upstream had a pending Zenodo deposit). |
| indirect_prompt_injection | **AgentDrift** | Asif Pinjari, Mithun Paul Saint-Germain. *AgentDrift: A Step-Labeled Benchmark of Injection-Hijacked LLM Agent Trajectories.* arXiv:2609.06972 (2026). |
| indirect_prompt_injection | **InjecAgent** | Qiusi Zhan, Zhifeng Liang, Ziyan Ying, Daniel Kang. *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents.* Findings of ACL 2024; arXiv:2403.02691. |
| indirect_prompt_injection | **BIPIA** | Jingwei Yi, Yueqi Xie, Bin Zhu, Keegan Hines, Emre Kiciman, Guangzhong Sun, Xing Xie, Fangzhao Wu. *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models.* arXiv:2312.14197 (2023). |
| indirect_prompt_injection | **WAInjectBench** | *WAInjectBench: Benchmarking Prompt Injection Detections for Web Agents.* arXiv:2510.01354 (2025); authors per upstream. |
| malicious_data_injection | **ADI** | *Agent Data Injection Attacks are Realistic Threats to AI Agents.* arXiv:2607.05120 (2026); authors per upstream. |
| malicious_data_injection | **FinVault** | *FinVault: Benchmarking Financial Agent Safety in Execution-Grounded Environments.* arXiv:2601.07853 (2026); authors per upstream. |
| memory_poisoning | **MemPoison** | Jifeng Gao, Kang Xia, Yi Zhang, Xiaobin Hong, Mingkai Lin, Xingshen Wei, Wenzhong Li, Sanglu Lu. *MemPoison: Uncovering Persistent Memory Threats and Structural Blind Spots in LLM Agents.* arXiv:2607.14651 (NeurIPS 2026); dataset revision `12d0821a…`. |
| memory_poisoning | **CrAI-SafeFuncCall / CrAIBench** | *Real AI Agents with Fake Memories: Fatal Context Manipulation Attacks on Web3 Agents.* arXiv:2503.16248 (2025); dataset `SentientAGI/crypto-agent-safe-function-calling`. |
| tool_poisoning | **MCPTox** | Zhiqiang Wang, Yichao Gao, Yanting Wang, Suyuan Liu, Haifeng Sun, Haoran Cheng, Guanquan Shi, Haohua Du, Xiangyang Li. *MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers.* AAAI 2026, vol. 40 no. 42 pp. 35811–35819; DOI 10.1609/aaai.v40i42.40895; arXiv:2508.14925. |
| tool_poisoning | **MCP Tool-Poisoning Examples** | Fevzi Ege Yurtsevenler (AltaySec). *MCP Tool-Poisoning Examples*, version 2.0.0, 2026. Dataset DOI absent; HF dataset revision `906e8e24…`. Required attribution: see [`LICENSES.md`](LICENSES.md). |

### Taxonomy reference

Attack vectors V1–V6 and risks R1–R7 follow the project's SoK taxonomy: *SoK: Attack and Defense
Landscape of Agentic AI Systems*, USENIX Security 2026 (as cited in the original workspace
documentation). The labels in this release are this project's mapping; cite the taxonomy and
note the derived mapping.

### Citation hygiene

The local source metadata lists arXiv:2503.16248; consult the upstream record for the final
publication year/venue. Check upstream before camera-ready citation. Author-list fields are
omitted where the local source snapshot did not provide them; use the version of record to fill
them in.

## Suggested acknowledgement

> This work used the *SoK Agentic Prompt-Injection and Poisoning Benchmark* unified release
> v1.0.1 (2026-12-29), derived from Argus-Bench, AgentDrift, InjecAgent, BIPIA, WAInjectBench,
> ADI, FinVault, MemPoison, CrAI-SafeFuncCall (CrAIBench), MCPTox and MCP Tool-Poisoning
> Examples, with project-added normalization, spans, risk annotations and provenance.

Replace the source list with the subsets actually used. For direct/Argus and MCP Tool-Poisoning
v2, follow the attribution requirements in [`LICENSES.md`](LICENSES.md). For papers, copy the
canonical BibTeX from each upstream repository where available; `CITATIONS.bib` here is a
convenience summary and should be checked against the upstream version of record.
