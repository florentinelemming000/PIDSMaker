# 深度学术精读报告：《Building Next-Generation Datasets for Provenance-Based Intrusion Detection》

---

## 1. 元信息与研究定位

- **标题**：Building Next-Generation Datasets for Provenance-Based Intrusion Detection
- **作者与单位**：Qizhi Cai\*§ (Zhejiang University)、Lingzhi Wang†§ (Northwestern University)、Yao Zhu\* (Zhejiang University)、Zhipeng Chen\* (Zhejiang University)、Xiangmin Shen‡ (Hofstra University)、Zhenyuan Li\* (Zhejiang University)（§表示共同第一作者）
- **会议与年份**：NDSS 2026 附属 Workshop — *Workshop on Attack Provenance, Reasoning, and Investigation for Security in the Monitored Environment (PRISM) 2026*（2026 年 2 月 23 日，San Diego, CA, USA；DOI: `10.14722/prism.2026.23021`，正文 6 页 + 参考文献 2 页，共 8 页，p. 1）
- **PDF 原文**：[prism2026-21.pdf](file:///home/antigravity/PIDS-papers/prism2026-21.pdf)
- **任务画像**：PIDS 数据集反思、下一代评估指标设计、自动化数据集构建框架原型（**PROVATTACK**）与初步基准测试（Workshop 阶段性工作报告，Section I, pp. 1–2）
- **一句话核心定位**：针对现有 PIDS 数据集过时、标注粗粒度、良性背景单一且缺乏时效性与技战术覆盖评估的问题，作者提出了两项面向实时 APT 防御的新指标（Time-Weighted Detection Accuracy 与 TTP Coverage@threshold），结合 AURORA 自动化攻击仿真与“人类志愿者 + LLM 计算机操作代理（CUA）”双路良性负载生成框架构建了小规模原型数据集 `ProvAttack1`/`ProvAttack2`，并接入 PIDSMaker 对 8 个 SOTA PIDS 进行了节点级实证评估，暴露出严重的高误报与零精度崩溃现象。

---

## 2. 动机与对现有数据集缺陷的实证诊断

作者在 Abstract (p. 1)、Section I (p. 1) 与 Section II-C (pp. 2–3) 中系统梳理了现有 PIDS 数据集的缺陷（注：本文主要围绕早期系统、DARPA TC、OpTC、ATLAS/ATLASv2、PROVSYN 及对抗样本研究展开定性综述与文献引用，**并未提供对现有数据集的横向定量统计表，也未将 StreamSpot 或 Unicorn 作为数据集单独诊断**——Unicorn [24] 仅在 Section II-B, p. 2 作为 histogram vectorization 检测器被提及）：

1. **早期概念验证型数据集（PASS 2006 [34]、Hi-Fi 2012 [35]、SPADE 2012 [36]）**：规模小且不公开（not publicly available），无法支持真实环境下的入侵检测评估（Section II-C, p. 2）。
2. **DARPA Transparent Computing (TC) [1, 2]**：
   - **良性负载过度简化**：严重依赖脚本化、重复性的良性工作负载（scripted and repetitive benign workloads），导致模型容易过拟合到受限的良性模式（Section I, p. 1; Section II-C, p. 2）。
   - **攻击技术过时与链条不完整**：记录的攻击场景已不再代表当代威胁态势（outdated），时间跨度短且攻击链不完整或碎片化（Abstract, p. 1; Section I, p. 1）。
3. **OpTC [3]**：虽然在运维层面更具真实感（more operationally realistic），但包含大量背景噪声（substantial background noise），且**训练集与测试集之间存在未记录的分布偏移**（undocumented distribution shifts between training and testing data）（Section II-C, p. 2）。
4. **ATLAS [4] 与 ATLASv2 [5]**：虽然聚焦于定义明确的攻击演练（well-defined attack engagements），但跨数据集的攻击显眼度（conspicuousness）和 Ground Truth 标注粒度差异极大（Section I, p. 1; Section II-C, p. 2）。
5. **现有公开数据集的共性系统性缺陷**：
   - **实验伪影与分布不连续性**（引用 Liu et al., IEEE S&P 2025 [37]）：普遍存在日志丢失间隔（logging gaps）、工作负载重新配置（workload reconfiguration）、机器宕机（machine downtime）等伪影，引入分布不连续性（distributional discontinuities）（Section II-C, p. 2）。
   - **标注粗糙且缺乏细粒度语义**：缺乏事件/对象级精确 Ground Truth、对象级时间戳与 MITRE ATT&CK 多标签标注，导致难以诊断失败案例或做细粒度归因分析（Abstract, p. 1; Section I, p. 1; Section III-C, pp. 3–4）。
   - **过拟合与泛化失效**（引用 Bilot et al., USENIX Sec'25 [6]）：由于数据集规模有限、攻击覆盖不全、良性行为代表性不足，许多 ML/GNN 方法在旧基准上虚高，却无法泛化到新场景或复杂攻击（Section I, p. 1）。
6. **合成增强与对抗逃逸数据集的缺口**：
   - **PROVSYN [38]**（2025）虽可合成溯源图以缓解类别不平衡，但因其仅基于已有数据进行增强，**无法引入新的攻击模式或新的良性行为模式**（Section II-C, p. 2）。
   - **对抗攻击（Adversarial Attacks）轨迹缺失**：现有对抗逃逸研究（如 Mimicry 注入良性结构 [39]、Gadget chains 替换可疑事件 [40]）均通过**事后修改现有数据集**来模拟执行轨迹；作者指出，**目前尚无任何数据集包含针对 PIDS 的真实执行级对抗攻击轨迹**（Section II-C, pp. 2–3）。

---

## 3. 方法论深度拆解

论文的方法论分为**“新评估指标与标注规范（Section III）”**和**“下一代数据集生成与形式化流水线（Section IV）”**两大支柱。

### 3.1 两项新评估指标与细粒度标注需求（Section III, pp. 3–4）

1. **Time-Weighted Detection Accuracy（时间加权检测精度，Section III-A, p. 3）**：
   - **动机**：传统无权 Precision/Recall 隐含假设攻击链上所有目标同等重要，违背实时 APT 防御“早期阻断止损价值远高于晚期告警”的运维现实。
   - **形式化定义（Eq. 1–2, p. 3）**：对目标集合 $I$ 中每个带时间戳 $t_i$、真值 $y_i \in \{0,1\}$、预测 $\hat{y}_i \in \{0,1\}$ 的实体，引入非递增权重函数 $w(t_i) \ge 0$：
     $$R_w = \frac{\sum_{i \in I} w(t_i)\mathbb{I}[y_i=1 \wedge \hat{y}_i=1]}{\sum_{i \in I} w(t_i)\mathbb{I}[y_i=1]}, \quad P_w = \frac{\sum_{i \in I} w(t_i)\mathbb{I}[y_i=1 \wedge \hat{y}_i=1]}{\sum_{i \in I} w(t_i)\mathbb{I}[\hat{y}_i=1]}$$
   - **权重实例化**：线性衰减 $w(t)=1-\tau(t)$（$\tau(t) \in [0,1]$ 为归一化时间索引）或指数衰减 $w(t)=\exp(-\lambda\tau(t))$（赋予“半衰期”响应窗口含义）。
2. **TTP Coverage at a Quality Threshold（质量阈值下的 TTP 覆盖率，Section III-B, p. 3）**：
   - **动机**：全局聚合指标会掩盖检测器“仅在少数高频 TTP 上刷高召回、但在大量其他 TTP 上完全失明”的盲区。
   - **形式化定义（Eq. 3–6, p. 3）**：对 ATT&CK 技术/子技术集合 $T$，为每个目标 $i$ 赋予 TTP 标签，计算单 TTP 精度 $P_t$（Eq. 3）与召回 $R_t$（Eq. 4），在阈值 $\tau \in [0,1]$ 下定义单指标覆盖率 $\text{Coverage}@\tau = \frac{1}{|T|}\sum_{t\in T}\mathbb{1}\{Q_t \ge \tau\}$（$Q_t \in \{P_t, R_t\}$，Eq. 5），以及防退化的双约束覆盖率：
     $$\text{Coverage}@(\tau_P, \tau_R) = \frac{1}{|T|}\sum_{t\in T}\mathbb{1}\{P_t \ge \tau_P \wedge R_t \ge \tau_R\} \quad \text{(Eq. 6)}$$
3. **对数据集的三项硬性标注要求（Section III-C, pp. 3–4）**：
   - (i) 具有稳定标识符的对象级（节点/边）攻击活动结构化表示；
   - (ii) 对象级攻击时间线元数据（per-object temporal metadata）；
   - (iii) 对象级 MITRE ATT&CK 多标签集合（$T_i \subseteq T$）。

### 3.2 数据集生成与形式化框架（Section IV, pp. 4–5）

作者提出高质量 PIDS 数据集需满足三大原则：**完整且因果一致的事件采集**（无丢弃、无采样、无过滤）、**真实良性负载与最新多阶段攻击**、**精确的细粒度 Ground Truth**（Section IV, p. 4），具体实现如下：

1. **攻击轨迹自动生成（Section IV-A, p. 4）**：
   - 采用自动化网络攻击仿真系统 **AURORA** [43]，从 MITRE ATT&CK 与 Atomic Red Team [42] 收集 TTP 实现并转化为最小可执行单元 **Attack Actions**。
   - 基于 **Attack Action Linking Model**（可扩展的 PDDL 谓词集合）形式化描述动作的前置条件（preconditions）与效果（effects），通过规划驱动编排自动链接成合法的多步骤攻击链，输出 YAML 攻击链描述与可复现的 Python 执行脚本（Section IV-A, p. 4; Section V-A, p. 5）。
2. **双路互补良性轨迹生成（Section IV-B, p. 4）**：
   - **路径一：人类志愿者受控采集**：涵盖刷 TikTok、文件下载、浏览网页、收发邮件、玩视频游戏、文档编辑、软件安装/更新、Web 通信、本地文件管理与媒体播放等日常工作流。
   - **路径二：LLM 计算机操作代理（CUA / OpenCUA [44]）**：自主执行网页浏览、办公软件操作等例行任务，以低成本、可扩展、可复现的方式补充人类轨迹。
3. **Windows ETW 数据采集与流式 JSON 形式化（Section IV-C, pp. 4–5）**：
   - **过滤与规范化**：读取原始 ETW CSV 日志，仅保留带 `ProtoBuf` 标记的结构化记录，规范化为 `(Time, EventType, processID, threadID, Timestamp, EventDetails)`；通过外部 `format.json` 将 ETW provider/object name 与 opcode 映射为紧凑的安全语义事件类型（如 `ProcessStart`, `ProcessEnd`, `FileIoRead`, `FileIoWrite`, `ImageLoad` 及网络/注册表事件）。
   - **实体去重与唯一标识**：维护内存索引将规范实体键映射为全局 UUID 节点：进程按 `PID:pid`、文件按全路径 `File:path`、注册表按 `Key:path`、网络流按 5-tuple 键控。首次出现时发射 `NODE` 记录（含 PID/PPID/进程名/命令行、路径或 IP/端口属性）。
   - **事件图谱编码与初始化**：每条记录转为带新 UUID 的 `EVENT`：`(id, time, type, s, d, d2)`（支持 `FileIoRenamePath` 等双客体事件）；将 `ProcessDCStart` 和 `ImageDCStart` 视为图初始化信号以保留采集开始前已存在进程及其 `ImageLoad` 依赖；最终以 append-friendly 的行分隔 JSON（line-delimited JSON）输出。
4. **保守式精确 Ground Truth 标注策略（Section V-A, p. 5）**：
   - 直接从 AURORA 攻击链 YAML 文件派生标注，**仅标注直接参与攻击动作执行的实体（进程、文件、注册表键、网络对象）**，明确**不标注**整个因果邻域或传递受影响实体（transitively affected entities），以消除歧义并确保精确归因评估。

### 3.3 显式与隐式设计假设清单

| 类型 | 假设内容 | 原文锚点 | 潜在风险 |
| :--- | :--- | :--- | :--- |
| **显式假设** | 实时检测中早期告警价值严格高于晚期告警，且可用单调非递增函数 $w(t)$ 刻画 | Section III-A, p. 3 | 忽略了某些晚期关键动作（如数据外传前夕）在阻断资产损失上的非线性价值 |
| **显式假设** | 保守标注（仅标直接参与攻击的实体、不标传递因果邻域）可保证评估无歧义 | Section V-A, p. 5 | 若 PIDS 告警了被攻击者污染的下游衍生节点，在此标准下会被计为 FP |
| **显式假设** | 在 PIDSMaker 中采用默认超参数评估可保证跨系统一致性并避免测试集数据泄露 | Section V-B, pp. 5–6; Section VI-A, p. 6 | 对阈值敏感型系统（如 KAIROS/R-CAID/VELOX）可能过于严苛，导致零告警 |
| **隐式假设** | 进程可用 `PID:pid` 作为内存索引唯一去重键 | Section IV-C, p. 4 | **Windows PID 复用（PID reuse）** 在长周期日志中会造成不同进程实体被错误合并为同一节点，污染因果链 |
| **隐式假设** | 消费级单机日常操作（TikTok、游戏、CUA 办公）足以代表企业级 APT 目标环境的良性背景 | Section IV-B, p. 4 | 缺少企业域控、横向移动基础设施、服务器守护进程与多主机协同背景 |
| **隐式假设** | AURORA 编排的隔离单链原子 TTP 组合可近似真实 APT 的隐蔽性与对抗性 | Section IV-A, p. 4; Section V-A, p. 5 | 缺乏真实 APT 的长潜伏期、低慢渗（low-and-slow）与针对检测器的自适应逃逸 |

---

## 4. 实验/调研分析与关键实证结果

### 4.1 实验设置（Section V-A, p. 5）
- **原型数据集**：构建 `ProvAttack1`（注入 AURORA 仓库第 11 号攻击链）与 `ProvAttack2`（注入第 21 号攻击链），二者共享相同系统配置与相同良性负载，每条攻击链单独执行一次以避免干扰。
- **评估框架与基线**：集成至 Bilot et al. (USENIX Sec'25) [6] 的统一开源基准框架 **PIDSMaker**，使用其默认超参数对 **8 个 SOTA PIDS**（FLASH, KAIROS, MAGIC, NODLINK, ORTHRUS, R-CAID, THREATRACE, VELOX）执行**节点级（node-level）**检测评估。
- **隐含 Ground Truth 规模**（由 Table I 中 Recall 与 TP 反推验证）：`ProvAttack1` 含 20 个恶意节点（TP=20 时 Recall=100.0%，TP=11 时 55.00%，TP=1 时 5.000%）；`ProvAttack2` 含 44 个恶意节点（TP=44 时 Recall=100.0%，TP=42 时 95.46%，TP=4 时 9.091%）。

### 4.2 核心定量结果（Table I, p. 5）

| 系统 | ProvAttack1 Precision (%) | ProvAttack1 Recall (%) | ProvAttack1 TP / FP | ProvAttack2 Precision (%) | ProvAttack2 Recall (%) | ProvAttack2 TP / FP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **FLASH** | 0.020 | 55.00 | 11 / 55,080 | 0.266 | 34.09 | 15 / 5,632 |
| **KAIROS** | 0.000 | 0.000 | 0 / 0 | 0.000 | 0.000 | 0 / 0 |
| **MAGIC** | 0.080 | 100.0 | 20 / 24,843 | 1.985 | 95.46 | 42 / 2,074 |
| **NODLINK** | 0.011 | 5.000 | 1 / 9,219 | 0.986 | 29.55 | 13 / 1,306 |
| **ORTHRUS** | 0.000 | 0.000 | 0 / 9 | **36.36** | 9.091 | 4 / 7 |
| **R-CAID** | 0.000 | 0.000 | 0 / 0 | 0.000 | 0.000 | 0 / 0 |
| **THREATRACE** | 0.023 | 100.0 | 20 / 88,235 | 0.332 | 100.0 | 44 / 13,202 |
| **VELOX** | 0.000 | 0.000 | 0 / 0 | 0.000 | 0.000 | 0 / 0 |

### 4.3 关键实证发现（Section V-B, pp. 5–6）
1. **节点级“零精度”与海量误报是常态而非例外**：结果与 PIDSMaker 在 DARPA/OpTC 上的发现 [6] 高度一致。高召回系统（如 THREATRACE 召回 100%，MAGIC 召回 95.46%–100%）伴随数千至数万条误报（THREATRACE 在 ProvAttack1 上产生 **88,235** 个 FP，精度仅 **0.023%**；MAGIC 产生 **24,843** 个 FP，精度 **0.080%**），在真实取证中完全不可用。
2. **阈值敏感导致“彻底静默”**：KAIROS、R-CAID、VELOX 在两个数据集上均为 `TP=0, FP=0`（完全未触发任何可执行节点级告警），暴露出阈值驱动流水线对特定数据集特征的极端敏感性。
3. **唯一保持紧凑告警的系统**：ORTHRUS 在 ProvAttack2 上达到 **36.36%** 精度（仅 7 个 FP，4 个 TP），但召回仅 9.091%，且在 ProvAttack1 上为 `0 TP / 9 FP`。
4. **归因诊断**：作者将崩溃归因于两点：(i) PIDSMaker 默认超参数未针对新数据集调优（而调优又面临测试集泄露难题）；(ii) **训练集良性行为覆盖不足**——由于溯源采集的会话隔离性（session-based），测试期出现未见过的良性行为被判为高异常，引发海量 FP（Section V-B, p. 6; Section VI-C, p. 6）。

---

## 5. 批判性缺陷与盲区剖析

### (a) 作者自述局限（Section VI-A/B/C, p. 6）
1. **提出的新指标尚未在实验中落地**（Section VI-A, p. 6）：Section III-A（时间加权精度）与 III-B（TTP Coverage@threshold）对应的实验**尚未设计与执行**，当前评估仍停留在静态、事后的传统节点级 Precision/Recall。
2. **超参数敏感性未解**（Section VI-A, p. 6）：全部使用 PIDSMaker 默认超参数，可能导致部分系统未运行在最优工作点，观察到的失效可能混杂了实验配置问题与算法本质缺陷。
3. **攻击规模小、孤立且短周期**（Section VI-B, p. 6）：`ProvAttack1` 与 `ProvAttack2` 各自仅包含**单条**短窗口攻击链，缺乏多条并发/时间重叠攻击链，也缺乏长期演进的隐蔽 APT。
4. **良性数据跨会话碎片化**（Section VI-C, p. 6）：即使来自同一主机，实体 ID 仍是会话级（session-scoped），重启或采集边界会截断因果链；简单按时间拼接良性日志无法恢复跨会话语义连续性，导致训练-测试良性分布失配。

### (b) 独立审视发现的深层缺陷
1. **“文不对题”的指标-实验断层与元数据严重缺失**：
   - 全文花费整整一页（Section III, pp. 3–4）提出两大新指标并强调细粒度时间戳与 ATT&CK 多标签标注，但 Section V 完全未报告任何新指标数值，也未展示 JSON/YAML 标注样例。
   - **缺乏最基本的数据集画像统计**：全文未披露 `ProvAttack1`/`ProvAttack2` 的总节点数、总边数、日志时长、训练集/测试集切分比例、Windows OS 版本、主机数量、人类志愿者与 CUA 的具体占比，以及第 11/21 号 AURORA 攻击链具体包含哪些 MITRE ATT&CK TTP（Section IV–V, pp. 4–5）。
2. **开源可用性与可复现性缺口**：全文未提供数据集下载链接、代码仓库 URL 或许可证信息，尽管声称构建了“large-scale, diverse, and well-annotated dataset”（Abstract, p. 1），实际仅展示了两条小规模原型链的 16 行表格结果（Section I, p. 2 也改口称为 "a small-scale dataset"，与 Abstract 表述存在张力）。
3. **实体去重键设计存在严重图谱污染隐患**：Section IV-C (p. 4) 明确使用 `PID:pid` 作为进程节点唯一键，且仅按路径去重文件。在长周期 Windows 运行中，PID 复用会将毫无关系的良性进程与攻击进程合并为同一节点，制造虚假因果边（false dependencies），反而违背作者在 Section IV 强调的“因果一致性”原则。
4. **合成消费级负载与企业真实环境的鸿沟**：Section IV-B (p. 4) 的良性负载包含刷 TikTok、玩游戏等个人娱乐行为，与 APT 真正攻击的企业内网服务器/工作站（AD 域、CI/CD、数据库、定时运维脚本）差异巨大；同时 CUA 生成的 GUI 交互频率与轨迹特征本身可能存在 LLM 机械规律，能否真正消除良性分布偏移尚无任何消融验证。
5. **未触及跨平台、隐私与对抗样本落地**：采集管线完全绑定 Windows ETW（Section IV-C），未涵盖 Linux eBPF/auditd 或容器/云原生环境；未讨论人类志愿者采集带来的隐私脱敏与合规瓶颈；尽管在 Section II-C (pp. 2–3) 敏锐指出缺乏真实对抗攻击轨迹数据集，但在 Section IV 的生成框架中并未纳入对抗逃逸模块。

---

## 6. 对三大核心研究问题的映射

### 支撑 Q1（这个方向未来的挑战 / 难点 / 缺陷是什么？）
1. **“良性行为空间开放性与跨会话碎片化”导致的高误报死结**：Table I (p. 5) 实证表明，8 个 SOTA PIDS 中，高召回模型（MAGIC/THREATRACE/FLASH）在全新数据上误报高达 **1,306–88,235** 条（Precision < 2%），而 Section VI-C (p. 6) 指出其根源之一是会话级采集截断了跨会话因果与实体身份，导致同主机 train–test 良性分布仍严重失配。
2. **阈值/超参数极端敏感与无泄露调优困境**：KAIROS、R-CAID、VELOX 在默认配置下全部零告警（`TP=0, FP=0`，Table I, p. 5），但针对新数据集调参又极易引入测试集数据泄露（Section V-B, p. 6）。
3. **评估指标与真实防御目标脱节**：传统全局无权 Precision/Recall 既掩盖了“晚期告警无用”的时效性缺陷（Section III-A, p. 3），也掩盖了“只检高频 TTP、漏检关键 TTP”的检测面盲区（Section III-B, p. 3）。
4. **基准数据与现代对抗威胁脱节**：现有数据集存在分布不连续/伪影 [37]、无法覆盖现代多阶段/并发/长潜伏 APT，且完全缺失真实执行级的对抗逃逸轨迹（Section II-C, pp. 2–3; Section VI-B, p. 6）。

### 启发 Q2（这些问题我们怎么解决？可复用思路与避坑指南）
- **可复用思路**：
  1. **自动化规划驱动的攻击编排 + 声明式 Ground Truth 派生**：用 PDDL/YAML 定义攻击动作前置与后置条件（如 AURORA，Section IV-A & V-A），在生成攻击的同时自动产出确定性的节点/边级、时间戳级与 ATT&CK TTP 多标签 Ground Truth，彻底摆脱人工事后肉眼标图。
  2. **人机混合（Human + CUA）可扩展良性生成 + 跨会话实体规范化（Data Editing）**：结合 CUA 代理低成本扩充良性轨迹（Section IV-B），并采纳作者在 Section VI-D (p. 6) 提出的**跨会话实体身份规范化（canonicalizing session-specific entity identifiers）与同主机良性日志选择性合并**思路，缓解良性覆盖不足。
  3. **自适应/可微阈值与规则调优**：借鉴作者引用的 CAPTAIN [21]（differentiable tag propagation，Section II-B & V-B），或建立严格的 train/validation-only 超参选择流水线（Section VI-D），避免依赖静态默认阈值。
- **必须避开的坑**：
  1. **切勿仅用 `PID` 作为进程唯一键**：必须引入 `(PID, CreateTime/StartTimestamp)` 或会话+启动时间复合键防止 PID 复用污染图谱（修正 Section IV-C 的隐患）。
  2. **切勿只做“保守单节点标注”而不考虑因果评估兼容**：标注时应分层记录“直接执行实体（Core GT）”与“直接受污染派生实体（Derived GT）”，以公平区分真误报与归因扩展节点。
  3. **切勿用消费级娱乐负载替代企业场景**：CUA 任务脚本应面向真实企业工作流（开发、运维、办公协作、后台服务）。

### 指导 Q3（通过什么样的实验能验证我们的方法？）
未来实验设计应强制纳入以下维度：
1. **新指标体系**：除传统节点/边/子图级 Precision、Recall、F1 与 FP 绝对数量外，必须报告 **Time-Weighted Precision/Recall ($P_w, R_w$)**（测试线性与指数衰减半衰期敏感性，Section III-A）以及 **$\text{TTP Coverage}@(\tau_P, \tau_R)$**（揭示具体盲区 TTP，Section III-B）。
2. **严格无泄露的超参/阈值消融**：对比“开箱默认配置”与“仅基于纯良性/验证集调优配置”（Section V-B & VI-D），量化系统的零样本跨数据集迁移能力与阈值鲁棒性。
3. **跨会话与长周期漂移压力测试**：测试跨重启、跨多天（存在良性概念漂移与未见合法软件更新）场景下的 FP 增长率，以及跨会话实体规范化前后的消融对比（Section VI-C/D）。
4. **多链并发与对抗逃逸压力测试**：超越单条孤立短链，纳入多攻击链并发/时间重叠、低慢渗长周期链以及真实执行的 Mimicry/Gadget-chain 对抗攻击轨迹（Section II-C & VI-B）。

---

## 7. 原文关键证据索引表

| 锚点（Section / Table / Eq.） | 页码 | 关键数值 / 形式化内容 | 一句话核心结论 |
| :--- | :---: | :--- | :--- |
| Section II-C | pp. 2–3 | PASS/Hi-Fi/SPADE、DARPA TC、OpTC、ATLAS/v2、PROVSYN、对抗攻击 [39,40] | 系统指出旧数据集存在脚本化良性、未记录分布偏移、日志伪影及缺乏真实对抗执行轨迹的缺陷。 |
| Section III-A, Eq. (1)–(2) | p. 3 | $R_w, P_w$；线性 $1-\tau(t)$ 与指数 $\exp(-\lambda\tau(t))$ | 提出时间加权精度/召回，量化实时 APT 防御中早期检测相较晚期告警的非对称价值。 |
| Section III-B, Eq. (3)–(6) | p. 3 | $P_t, R_t$，$\text{Coverage}@\tau$，$\text{Coverage}@(\tau_P, \tau_R)$ | 提出双约束 TTP 覆盖率指标，防止全局高分掩盖对多数 ATT&CK 技术的检测盲区。 |
| Section III-C | pp. 3–4 | 3 项标注要求：稳定对象 ID、时间戳、ATT&CK 多标签 $T_i \subseteq T$ | 明确支持新指标所需的数据集细粒度 Ground Truth 元数据结构。 |
| Section IV-A & IV-B | p. 4 | AURORA (PDDL + Atomic Red Team) + Human Volunteers & OpenCUA | 提出规划驱动自动攻击编排与“人类+LLM 代理”双路良性负载生成方案。 |
| Section IV-C | pp. 4–5 | ETW CSV (`ProtoBuf`) $\rightarrow$ `(id, time, type, s, d, d2)` JSON；`PID:pid` 去重 | 定义了 Windows ETW 到流式溯源图的规范化解析与初始化信号处理机制。 |
| Section V-A & Table I | p. 5 | 8 个 PIDS × 2 数据集（20 / 44 恶意节点）；THREATRACE 88,235 FP (P=0.023%)；KAIROS/R-CAID/VELOX 0 TP / 0 FP；ORTHRUS 最高 P=36.36% (R=9.091%) | 在全新自动化生成数据集上，现有 SOTA PIDS 普遍出现海量误报或零告警崩溃，复现并印证了 PIDSMaker 的悲观结论。 |
| Section VI-A/B/C/D | p. 6 | 新指标未运行、单条短链、会话碎片化、未来做实体规范化与无泄露调参 | 坦承当前仅为早期小规模原型，指明良性跨会话碎片化与超参敏感性是核心瓶颈。 |

---

## 8. 跨篇脉络关联

本文作为 NDSS PRISM 2026 的前瞻性 Workshop 论文，与整个 PIDS 评估生态形成了紧密的呼应与警示：

1. **对 DARPA TC / OpTC / ATLAS 等传统基准的根本性警示**：论文结合 Liu et al. (S&P'25) [37] 与自身实验表明，过去十年 PIDS 论文在 DARPA TC/OpTC 上动辄 99%+ Precision/Recall 的“繁荣”很大程度上建立在**脚本化良性负载、粗粒度/不一致标注与过度拟合**之上；一旦切换到真实人机混合良性背景与最新自动化攻击链，绝大多数模型立刻退化为“零精度”或“零告警”。
2. **与 PIDSMaker (Bilot et al., USENIX Sec'25 [6]) 的直接承接与验证**：本文直接基于 PIDSMaker 评测了完全相同的 8 个 SOTA PIDS（含 ORTHRUS [45] 与 VELOX [6]），并在全新独立的 `ProvAttack` 数据上**独立复现了 PIDSMaker 的核心发现**——即节点级零精度不是偶然故障，而是当前 GNN/嵌入类 PIDS 在默认配置与开放良性环境下的系统性顽疾，同时进一步指出了 PIDSMaker 自身尚未解决的“时效性评估（Time-Weighted）”与“技战术盲区评估（TTP Coverage）”两大方法论缺口。
3. **对下一代 PIDS 基准建设的范式转向信号**：本文标志着 PIDS 数据集建设正从“静态、手工录制、一次性发布、仅报全局 F1”的旧范式，转向**“自动化规划编排（AURORA）+ LLM 代理合成良性（CUA）+ 对象级时序与 ATT&CK 多标签标注 + 面向真实运维的时效与覆盖率评估”**的新范式——尽管本文本身仍停留在小规模原型阶段，但它清晰划定了未来高质量 PIDS Benchmark 必须跨越的技术门槛。
