# COMPASS 科研计划版本目录（ACL 主投 / 跨社区加固演进记录）

为方便追踪迭代差异与审稿意见吸收过程，本仓库完整保留所有历史版本的科研计划（不做覆盖删除）：

| 版本 | 文件路径 | 核心特征与变更说明 |
| :---: | :--- | :--- |
| **V1** | [notes/plans/ACL_RESEARCH_PLAN_v1.md](plans/ACL_RESEARCH_PLAN_v1.md) | 初始完整版：建立 ACL / ICML / ISSTA / 安全四维审稿切入、三路线缺陷源码锚定与 `CmdSRL + CF-SPIDER + CiteProv` 初步蓝图。 |
| **V2** | [notes/plans/ACL_RESEARCH_PLAN_v2.md](plans/ACL_RESEARCH_PLAN_v2.md) | 红队审稿快修简版：逐条回应模拟审稿指出的 4 项致命缺陷、5 项重要改进与 5 项高频拷问，但篇幅过度压缩导致痛点分析与方法/实验细节变薄。 |
| **V3（当前推荐主版本）** | [notes/plans/ACL_RESEARCH_PLAN_v3.md](plans/ACL_RESEARCH_PLAN_v3.md) | **完整详尽加固版**：全面恢复并深化 V1 的跨社区叙事、四大领域本质痛点、四类前人路线源码实证，同时 100% 保留 V2 的全部红队审稿重构（三模态 `EntitySRL` 完整词表与 5 个真实解析样例、四路一致 `RoleGatedSlotPooling`、图行为软对比 `Beh-SoftSupCon` + Algorithm 1 伪代码、`De-lex CiteProv` 脱敏句柄机制、Strict Disjoint 划分、8 级消融、外部语料探针及单卡 4090 ~40 GPU 小时详细算力预算）。 |

> 提示：可在本地使用 `git diff --no-index notes/plans/ACL_RESEARCH_PLAN_v1.md notes/plans/ACL_RESEARCH_PLAN_v3.md` 查看逐行演进变化。
