# PIDS Research Knowledge Base & Empirical Handoff Index

本目录与配套脚本汇总了当前项目会话的全部研究成果，供后续会话或其他智能体从 GitHub `main` 分支直接拉取并无缝续接。

## 1. 目录结构与产物清单

- **`notes/papers/`（全部 21 篇核心论文的 8 模块深度精读报告 + 云端索引）**：
  - `manifest.json`：关联 Google Drive `PIDS-papers` 文件夹（ID: `1guOFAIV1XKoc6nmoLImiHTRF1oC0vGgs`）中全部 21 篇 PDF 的元数据清单（可使用 `scripts/sync-pids-papers.sh` 只读同步到本地 `/home/antigravity/PIDS-papers`）。
  - **Batch 1（统一基准与数据集批判）**：
    - `01_pidsmaker.md` — PIDSMaker (KDD 2026)
    - `02_sometimes_simpler_is_better_velox.md` — Sometimes Simpler is Better / Velox (USENIX Sec 2025)
    - `03_next_gen_datasets.md` — Building Next-Generation Datasets for PIDS (NDSS PRISM 2026)
  - **Batch 2（经典 GNN / 图快照 / 在线调查代表作）**：
    - `04_threatrace.md` — THREATRACE (IEEE TIFS 2022)
    - `05_shadewatcher.md` — SHADEWATCHER (IEEE S&P 2022)
    - `06_prographer.md` — ProGrapher (USENIX Sec 2023)
    - `07_magic.md` — MAGIC (USENIX Sec 2024)
    - `08_nodlink.md` — NODLINK (NDSS 2024)
  - **Batch 3（时序图记忆、语义嵌入与根因归因 SOTA）**：
    - `09_kairos.md` — KAIROS (IEEE S&P 2024)
    - `10_flash.md` — FLASH (IEEE S&P 2024)
    - `11_rcaid.md` — R-CAID (IEEE S&P 2024)
    - `12_orthrus.md` — ORTHRUS (USENIX Sec 2025)
  - **Batch 4（LLM、预训练与基础模型新范式）**：
    - `13_ocrapt.md` — OCR-APT (ACM CCS 2025)
    - `14_spider.md` — SPIDER (NeurIPS 2026)
    - `15_cybergfm.md` — CyberGFM (arXiv 2026)
    - `16_provplug.md` — PROVPLUG (IEEE TDSC 2026)
    - `17_dupin.md` — DUPIN (USENIX Sec 2026)
  - **Batch 5（免训练极简基线、长期持续演化、持久化威胁与智能上下文规避）**：
    - `18_mitrace_sometimes_less_is_more.md` — MiTrace (RAID 2026)
    - `19_tumbler.md` — TUMBLER (IEEE TDSC 2026)
    - `20_cyber_persistence_threats.md` — CPD / Cyber Persistence Threats (IEEE TDSC 2026)
    - `21_context_distortion_evasion.md` — Contorter / Context Distortion Evasion (IEEE S&P 2026)

- **`notes/RESEARCH_PROPOSALS_ISSTA_ICML_ACL.md`（三阶段文献-代码映射与 4 个顶会研究方案）**：
  - 第一阶段：21 篇文献共性理论缺陷 $\leftrightarrow$ `PIDSMaker` 源码精确行号映射表；
  - 第二阶段：4 组只读实证探针核心量化统计摘要；
  - 第三阶段：面向 **ISSTA**（差分蜕变测试 + 无标签保形阈值校准）、**ACL**（命令行 5 元语义角色意图解析 + 免幻觉锚定研判）、**ICML**（抗上下文稀释与抗超级枢纽淹没的极值保留 `EV-GNN`）、**ICML/ISSTA**（跨重启伪因果缝合 + 正交 Procrustes 持续溯源学习）的 4 套完整研究方案。

- **`notes/ACL_RESEARCH_PLAN_CMDSRL.md` & `notes/plans/`（科研计划多版本完整保留）**：
  - `notes/plans/ACL_RESEARCH_PLAN_v1.md`（V1 初稿：四维审稿叙事与 `CmdSRL + CF-SPIDER + CiteProv` 初步蓝图）
  - `notes/plans/ACL_RESEARCH_PLAN_v2.md`（V2 一轮审稿快修简版：逐条吸收一轮审稿重构要点）
  - `notes/plans/ACL_RESEARCH_PLAN_v3.md`（V3 完整详尽版：恢复并深化四大痛点、四类前人实证与完整实验子表）
  - `notes/plans/ACL_RESEARCH_PLAN_v4.md`（**V4 最终定稿**：模块 A 升级为标准锚定的异质实体五元框架 `ProvFrame` [DARPA CDM / OCSF / FHS / RFC / MITRE / Shannon 熵 + Fillmore 框架语义]，切断教师 `log_sig` 输入-目标捷径、规则外 $\mathcal{L}_{\text{Equiv}}$ + 有向原型排斥 $\mathcal{L}_{\text{Sens}}$、<12 GB 跨 OS Disjoint 预训练池、分级脱敏 `Tiered De-lex CiteProv`、实例级对数频次签名、显式前向填充门控池化与两步摸底算力计划）
  - `notes/plans/SDD_TDD_IMPLEMENTATION_PLAN_v4.md`（**V4 配套 SDD + TDD 工程实施计划**：精确到 M0–M5 文件路径、类/函数签名、张量与配置契约、6 阶段测试先行用例清单及 RQ1–RQ4 验收标准）

- **`empirical_probe/`（可复现实证诊断探针脚本与原始 JSON/文本输出）**：
  - `probe_1_leaderboard_thresholds.py` / `probe_1_results.json`：162 组官方评测 JSON（774 组超参配置）与 5 随机种子稳定性、双峰阈值崩溃审计；
  - `probe_2_semantic_and_gt_audit.py` / `probe_2_results.json`：多版本 Ground Truth 标签膨胀对比与 8,480 个真实 APT 实体上的 SPIDER/Word2Vec 语义抹除与分类 Bug 审计；
  - `probe_3_graph_bugs_heterophily_evasion.py` / `probe_3_results.json`：`CLEARSCOPE_E3` 样本上的 `GraphReindexer` 双重均值翻倍 Bug、TGN 历史邻居抹零 Bug、超级枢纽垄断度与行为签名坍缩实测；
  - `probe_4_extract_badcases.py` / `probe_4_results.json` / `probe_4_badcases.txt`：具体 Bad Case 样本提取与中等度数实体上下文对齐规避（`94.4%` vs. 朴素模仿 `5.6%`）实测。

- **环境与技能配置**：
  - `.agents/environment.json`：云端开发环境配置；
  - `.agents/skills/pids-papers/SKILL.md` & `scripts/sync-pids-papers.sh`：Google Drive `PIDS-papers` 论文库只读同步与分析技能。
