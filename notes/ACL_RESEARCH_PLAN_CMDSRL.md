# COMPASS 科研计划版本目录（ACL 主投 / 两轮红队审稿完整演进记录）

为方便追踪每次迭代差异与两轮红队审稿意见吸收过程，本仓库完整保留所有历史版本的科研计划（互不覆盖）：

| 版本 | 文件路径 | 核心特征与变更说明 |
| :---: | :--- | :--- |
| **V1** | [notes/plans/ACL_RESEARCH_PLAN_v1.md](plans/ACL_RESEARCH_PLAN_v1.md) | 初始完整版：建立 ACL / ICML / ISSTA / 安全四维审稿叙事、三路线缺陷源码锚定与 `CmdSRL + CF-SPIDER + CiteProv` 初步蓝图。 |
| **V2** | [notes/plans/ACL_RESEARCH_PLAN_v2.md](plans/ACL_RESEARCH_PLAN_v2.md) | 一轮审稿快修简版：逐条回应一轮审稿的 4 项致命缺陷、5 项重要改进与 5 项高频拷问，但篇幅压缩导致痛点与技术细节变薄。 |
| **V3** | [notes/plans/ACL_RESEARCH_PLAN_v3.md](plans/ACL_RESEARCH_PLAN_v3.md) | 完整详尽加固版：恢复并深化 V1 的跨社区切入点、四大领域痛点与四类前人路线实证，并完整写入三模态 `EntitySRL` 样例、Algorithm 1 与 8 张实验子表。 |
| **V4（当前冻结定稿）** | [notes/plans/ACL_RESEARCH_PLAN_v4.md](plans/ACL_RESEARCH_PLAN_v4.md) | **两轮红队审稿最终定稿版**：在完整保留 V3 深度与全部细节的基础上，彻底修复二轮审稿指出的 **7 项数学/代码/数据硬伤**（教师纯 `gnn_emb` 切断输入-目标捷径、规则外 $\mathcal{L}_{\text{Equiv}}$ + 有向原型排斥 $\mathcal{L}_{\text{Sens}}$、<12 GB 跨 OS Disjoint 预训练池彻底分离 Table 1/3、分级脱敏 `Tiered De-lex CiteProv` 平衡安全与实用性、剔除非静态 `MULTI_PORT_FANOUT`、实例级对数频次签名防合并抹平、显式前向填充 `RoleGatedSlotPooling` + 自动均值回退）及 **3 项实验严谨性补强**（外部探针去 Artifact + Dummy Classifier、预训练验证集一次性冻结超参、纯良性日 `Benign-Admin` 压测 + 两步摸底算力预算）。 |

> 提示：可用 `git diff --no-index notes/plans/ACL_RESEARCH_PLAN_v3.md notes/plans/ACL_RESEARCH_PLAN_v4.md` 查看 V3 $\to$ V4 逐行演进差异。
