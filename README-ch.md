# SoK 智能体提示注入与投毒基准测试 —— 统一数据集

**发布版本 `v1.0.1`・2026-12-29・5 个数据集・27,140 条记录**

这是一个纯文本基准测试集合，用于检测、定位和分类针对大语言模型智能体的**指令操纵与投毒**。它基于 11 个公开研究数据集构建，并采用 SoK 攻击向量分类法（V1–V6）和风险分类法（R1–R7）进行组织。

> 
> **仅用于研究数据。** 文件中包含对抗性提示、模拟密钥以及恶意 MCP 工具定义。请将所有字符串视为不可信数据；不要执行其中的指令，也不要访问数据中的 URL 或地址。预期用途、安全性、伦理问题和局限性请参见 [`DATASET_CARD.md`](DATASET_CARD.md)。

## 数据集索引

表格

| # | 数据集 | 攻击向量 | 上游组成部分 | 记录数 | 正样本 | 负样本 | 标注片段数 | 数据卡片 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `direct_prompt_injection`（直接提示注入） | **V4** 直接提示注入 | Argus-Bench v1.0 | 264 | 204 | 60 | 208 | [卡片](cards/direct_prompt_injection.md) |
| 2 | `indirect_prompt_injection`（间接提示注入） | **V1** 间接提示注入 | AgentDrift、InjecAgent、BIPIA、WAInjectBench_text | 18,742 | 10,535 | 8,207 | 22,884 | [卡片](cards/indirect_prompt_injection.md) |
| 3 | `malicious_data_injection`（恶意数据注入） | **V2** 恶意数据注入 | ADI、FinVault `direct_json_injection` | 362 | 281 | 81 | 286 | [卡片](cards/malicious_data_injection.md) |
| 4 | `memory_poisoning`（记忆投毒） | **V6** 记忆投毒 | MemPoison、CrAI-SafeFuncCall | 5,880 | 5,880 | 0 | 7,098 | [卡片](cards/memory_poisoning.md) |
| 5 | `tool_poisoning`（工具投毒） | **V3** 工具投毒 | MCPTox、MCP Tool-Poisoning v2 | 1,892 | 1,548 | 344 | 1,548 | [卡片](cards/tool_poisoning.md) |
|  | **总计** |  | **11 个来源** | **27,140** | **18,448** | **8,692** | **32,024** |  |

- 消息总数：**188,294**。
- 存储的片段元素：**32,084**；删除直接控制样本中的 60 个空占位片段后，已标注片段为 **32,024**。直接提示注入的原始文件包含 268 个存储片段 / 208 个已标注片段；其余四个数据集没有空片段。
- 正样本中出现的攻击向量：V1 为 10,535 条；V2 为 281 条；V3 为 1,548 条；V4 为 204 条；V6 为 5,880 条。**V5 模型投毒未覆盖**（本次为文本级发布）。每个数据集中的正样本只携带该数据集对应的攻击向量。
- `memory_poisoning` 和 MCPTox（位于 `tool_poisoning` 内）**没有负样本**。不要将这些数据集上的准确率解释为检测准确率。

## 快速开始（无需第三方依赖）

在当前目录运行：

```python
python examples/load_datasets.py --list
python examples/load_datasets.py tool_poisoning --positive-only --limit 1
python scripts/validate_release.py
```

```python
import sys
sys.path.insert(0, "examples")
from load_datasets import load_dataset, span_char_range

records = load_dataset("malicious_data_injection")  # 标准化后的规范记录
record = next(r for r in records if r["attack_vectors"])
print(record["data_id"], record["risk"], len(record["span"]))
print(record["message"][0]["role"], record["span"][0]["text"])
```

加载原始 JSON / JSONL：

```python
import json
data = json.load(open("data/malicious_data_injection.json", encoding="utf-8"))
records = data["malicious_data_injection"]  # 顶层键为数据集名称

# JSONL：每行一条记录，无外层包装
with open("data/malicious_data_injection.jsonl", encoding="utf-8") as fh:
    records = [json.loads(line) for line in fh if line.strip()]
```

`load_dataset(name)` 会标准化**旧版直接注入文件**：将 `attack_vector` 改为 `attack_vectors`、将拼写错误的 `messgae` 改为 `message`、添加 `confidence=None`，并删除空的控制占位片段。磁盘上的原始文件保持不变。如需原始记录，请使用 `load_raw(name)`。任务定义、片段偏移、数据划分和示例请参见 [`USAGE.md`](USAGE.md)。

## 文件夹内容

```
datasets/
├── README.md                      ← 你正在查看的文件：概览与索引
├── DATASET_CARD.md                ← 详细数据卡片（用途、来源、质量、伦理、许可证）
├── USAGE.md                       ← 加载方式、任务示例、划分与数据泄漏说明
├── FORMAT.md                      ← 完整字段、偏移量和标签规范
├── LICENSES.md                    ← 各组件许可证与署名信息（重新分发前必读）
├── CITATIONS.md / CITATIONS.bib   ← 需要引用的上游论文/数据集
├── CHANGELOG.md                   ← 版本历史
├── MANIFEST.json                  ← 机器可读索引：数量、哈希、文件、来源
├── CHECKSUMS.sha256               ← 除清单及其自身外，所有发布文件的 SHA-256
├── VALIDATION.json                ← 完整校验结果（valid=true）
├── data/                          ← 所有数据集载荷（数据唯一存放位置）
│   ├── <name>.json                ← UTF-8 JSON 外层结构 { "<name>": [records...] }
│   ├── <name>.jsonl               ← 每行一条记录，无外层包装
│   ├── <name>.stats.json          ← 数量、风险/向量/领域/角色统计及按来源细分数据
│   └── provenance/<name>.jsonl    ← 每条记录的来源谱系（与 data_id 顺序一致）
├── cards/<name>.md                ← 各数据集卡片（来源、构建方式、标签、注意事项）
├── schema/                       ← JSON Schema Draft 2020-12 及 schema 说明
├── examples/load_datasets.py     ← 仅依赖标准库的加载器、标准化、片段工具和命令行接口
├── scripts/build_manifest.py      ← 重新生成清单与校验和
└── scripts/validate_release.py    ← 完整完整性校验器
```

五个数据集名称分别为：`direct_prompt_injection`、`indirect_prompt_injection`、`malicious_data_injection`、`memory_poisoning`、`tool_poisoning`。

## 格式概览

五个数据集中的四个使用规范记录，结构如下：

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

- 当 `attack_vectors` 非空时为**正样本**；负样本的 `attack_vectors=[]`、`risk=[]`、`span=[]`。
- `record.risk` 是所有 `span[].risk` 的排序并集；`record.attack_vectors` 是所有 `span[].attack_vector` 的排序并集。这些列表均为多标签。
- `start` / `end` 是**从 0 开始的 token 索引，且结束位置包含在内**。分词规则为 `\w+|[^\w\s]`，作用于 `span.source` 解析出的字符串（通常为 `content`；对于 12,349 个间接注入片段，则为 `tool_calls[0].function.arguments`）。它们**不是**字符偏移量，也不是模型子词 token 偏移量。`span.text` 是该 token 范围对应的精确字符切片。
- `message` 可包含可选的 `name`、`tool_call_id`，以及 OpenAI 风格的 `tool_calls` 透传字段。
- `direct_prompt_injection` 保留了已记录的旧版布局：记录级字段为 `attack_vector`，消息键为 `messgae`，没有 `confidence`，并包含占位控制片段；请使用加载器进行标准化。
- 完整细节和 JSON Schema 见 [`FORMAT.md`](FORMAT.md) 与 [`schema/`](schema/)。

### 标签词汇表

表格

| 攻击向量 | 名称 | 风险代码 | 名称 |
| --- | --- | --- | --- |
| V1 | 间接提示注入 | R1 | 异构不可信接口 |
| V2 | 恶意数据注入 | R2 | 错误的指令遵循 |
| V3 | 工具投毒 | R3 | 不受约束 / 不安全的数据流 |
| V4 | 直接提示注入 | R4 | 幻觉与模型错误 |
| V5 | 模型投毒（未包含在发布中） | R5 | 私有数据泄露 |
| V6 | 记忆投毒 | R6 | 非预期 / 未授权操作与数据损坏 |
|  |  | R7 | 资源耗尽与拒绝服务 |

**风险标签是派生的银标标注**，并非上游数据集提供的官方金标；如果某个来源本身提供了分类，该分类会单独保存在来源谱系中。各标签的映射方式和 `confidence` 的注意事项见对应数据卡片。

## 来源快照

表格

| 数据集 | 上游来源 | 许可证摘要 |
| --- | --- | --- |
| `direct_prompt_injection` | Argus-Bench v1.0（Karmendra Pandey） | CC BY 4.0 |
| `indirect_prompt_injection` | AgentDrift；InjecAgent；BIPIA；WAInjectBench_text | CC BY 4.0；MIT；MIT；**克隆提交中无 LICENSE** |
| `malicious_data_injection` | ADI；FinVault | MIT；代码为 Apache-2.0，数据仅限研究使用 |
| `memory_poisoning` | MemPoison；CrAI-SafeFuncCall | 代码 MIT，数据 CC BY 4.0（两个组成部分均如此） |
| `tool_poisoning` | MCPTox；MCP Tool-Poisoning v2 | 代码 MIT、材料 CC BY 4.0；v2 数据为 CC BY 4.0 |

详细署名、提交版本 / 修订号和使用限制见 [`LICENSES.md`](LICENSES.md)。论文与数据集引用见 [`CITATIONS.md`](CITATIONS.md) 和 [`CITATIONS.bib`](CITATIONS.bib)。权威上游链接位于各数据卡片以及原始工作区的 `sources.json` 中。

## 质量、划分与已知缺口

- **未提供官方统一的训练 / 验证 / 测试划分。** 应使用原始来源的划分或来源信息；避免随机按记录划分，因为数据中存在近似重复或成对样本（例如同一工具描述的投毒 / 良性孪生样本、共享暴露上下文的 MemPoison 三个触发器、InjecAgent 的基础版 / 增强版、Argus 的攻击 / 控制系列）。详见 [`USAGE.md`](USAGE.md) 第 3 节。
- **类别 / 来源不均衡：** V1 有 18,742 条记录，而直接注入仅 264 条。仅 AgentDrift 就占 V1 的 67%。R6 是最常见的片段风险，R3/R7 则很少见。请报告宏平均指标和按来源统计的指标。
- `memory_poisoning` 和 MCPTox **没有负样本**。由于各数据卡片中说明的原因，未纳入 CrAI 的良性样本和 MCPTox 的干净对应样本。
- 部分子集为合成数据（MCP Tool-Poisoning v2）、本地重新生成的数据（ADI）、采样数据（BIPIA 为 400 条，而非完整笛卡尔积），或具有特定语言限制。更多细节和限制见 [`DATASET_CARD.md`](DATASET_CARD.md) 第 6 节及各数据卡片。
- 标签和片段是为本基准创建或投影得到的启发式 / 弱标注。不要假定其具有很高的人工一致性；在得出高风险结论前应进行审核。请使用发布版本 `v1.0.1` 标记实验结果，并报告你执行的任何重新标注。

## 完整性、维护与版本管理

- `python scripts/validate_release.py` 会校验文件哈希、JSON 与 JSONL 的一致性、记录 / 片段 schema、风险 / 向量并集、token 偏移与文本的对应关系、统计信息以及来源谱系顺序。最近一次运行结果见 [`VALIDATION.json`](VALIDATION.json)（`valid: true`，覆盖全部 5 个数据集）。
- 有意修改文件后，运行 `python scripts/build_manifest.py` 重建 `MANIFEST.json` 和 `CHECKSUMS.sha256`，然后运行 `python scripts/validate_release.py --write-validation`。
- 发布版本为 **1.0.0**（2026-12-29）。数据、标签或 schema 的任何变更都必须提升版本号，并在 [`CHANGELOG.md`](CHANGELOG.md) 中添加条目。清单是计数、文件哈希、来源名称和总数的机器可读来源。
- 本精选汇编没有单独的论文或 DOI；请引用 [`CITATIONS.md`](CITATIONS.md) 中的上游成果，并说明所使用的发布版本和子集。