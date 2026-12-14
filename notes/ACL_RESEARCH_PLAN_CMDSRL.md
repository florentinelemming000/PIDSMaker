# COMPASS 科研计划版本目录（ACL 主投 / 两轮红队审稿完整演进记录）

为方便追踪每次迭代差异与两轮红队审稿意见吸收过程，本仓库完整保留所有历史版本的科研计划（互不覆盖）：

| 版本 | 文件路径 | 核心特征与变更说明 |
| :---: | :--- | :--- |
| **V1** | [notes/plans/ACL_RESEARCH_PLAN_v1.md](plans/ACL_RESEARCH_PLAN_v1.md) | 初始完整版：建立 ACL / ICML / ISSTA / 安全四维审稿叙事、三路线缺陷源码锚定与 `CmdSRL + CF-SPIDER + CiteProv` 初步蓝图。 |
| **V2** | [notes/plans/ACL_RESEARCH_PLAN_v2.md](plans/ACL_RESEARCH_PLAN_v2.md) | 一轮审稿快修简版：逐条回应一轮审稿的 4 项致命缺陷、5 项重要改进与 5 项高频拷问，但篇幅压缩导致痛点与技术细节变薄。 |
| **V3** | [notes/plans/ACL_RESEARCH_PLAN_v3.md](plans/ACL_RESEARCH_PLAN_v3.md) | 完整详尽加固版：恢复并深化 V1 的跨社区切入点、四大领域痛点与四类前人路线实证，并完整写入三模态 `EntitySRL` 样例、Algorithm 1 与 8 张实验子表。 |
| **V4（当前冻结定稿）** | [notes/plans/ACL_RESEARCH_PLAN_v4.md](plans/ACL_RESEARCH_PLAN_v4.md) | **两轮红队审稿 + 模块 A 标准锚定最终定稿版**：在完整保留 V3 深度与全部细节的基础上，① 将模块 A 精修定名为 **`ProvFrame`**（摒弃“三模态”歧义，规范为对齐 **DARPA TC CDM & OCSF v1.3** 三类异质实体的统一五元框架，并将 `R1–R5` 正式双轨锚定至 **Fillmore 框架语义学 / HPSG / 生成词库**与 **POSIX FHS 3.0 / Windows MIC / RFC 1918 & 6335 & 4648 / MITRE ATT&CK（价值中性原语）/ Shannon 信息熵**）；② 彻底修复二轮审稿指出的 **7 项数学/代码/数据硬伤**（教师纯 `gnn_emb` 切断输入-目标捷径、规则外 $\mathcal{L}_{\text{Equiv}}$ + 有向原型排斥 $\mathcal{L}_{\text{Sens}}$、<12 GB 跨 OS Disjoint 预训练池彻底分离 Table 1/3、分级脱敏 `Tiered De-lex CiteProv`、剔除非静态 `MULTI_PORT_FANOUT`、实例级对数频次签名、显式前向填充 `RoleGatedSlotPooling` + 自动均值回退）及 **3 项实验严谨性补强**。 |
| **V4 配套 SDD+TDD 实施计划** | [notes/plans/SDD_TDD_IMPLEMENTATION_PLAN_v4.md](plans/SDD_TDD_IMPLEMENTATION_PLAN_v4.md) | **规格驱动 + 测试先行编码蓝图**：基于仓库 14 个核心源码文件的 AST 审计结果，精确规定 M0–M5 模块的文件路径、类/函数签名、张量契约、配置项改动、5 处隐藏集成点、分阶段（1A–2D）前置单测/边界回退测/蜕变测/CPU 端到端冒烟测用例清单，以及与 V4 RQ1–RQ4 实验表一一对齐的验收门禁。 |

> 提示：可用 `git diff --no-index notes/plans/ACL_RESEARCH_PLAN_v3.md notes/plans/ACL_RESEARCH_PLAN_v4.md` 查看 V3 $\to$ V4 逐行演进差异。
