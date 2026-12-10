# CPD / Cyber Persistence Threats (IEEE TDSC 2026) 深度学术精读报告

> **原文 PDF**：[Accurate_and_Scalable_Detection_and_Investigation_of_Cyber_Persistence_Threats.pdf](file:///home/antigravity/PIDS-papers/Accurate_and_Scalable_Detection_and_Investigation_of_Cyber_Persistence_Threats.pdf)

---

## 1. 元信息与研究定位

| 维度 | 详细信息（含原文锚点） |
| :--- | :--- |
| **论文标题** | *Accurate and Scalable Detection and Investigation of Cyber Persistence Threats*（Page 1, p. 8967） |
| **系统名称** | **CPD**（Cyber Persistence Detector）（Abstract, Page 1） |
| **作者与单位** | Qi Liu（通信作者）、Kaibin Bao、Veit Hagenmeyer（Karlsruhe Institute of Technology, KIT，德国）；Muhammad Shoaib、Mati Ur Rehman、Wajih Ul Hassan（University of Virginia, UVA，美国）。注：作者在 Page 12 Footnote 3 声明与 **FLASH**（IEEE S&P 2024）共享部分作者（Mati Ur Rehman, Wajih Ul Hassan）。 |
| **发表期刊与年份** | *IEEE Transactions on Dependable and Secure Computing (TDSC)*, Vol. 23, No. 4, pp. 8967–8984, July/August 2026（Received 4 June 2024; Revised 15 March 2026; Accepted 29 April 2026; Published 4 May 2026; DOI: `10.1109/TDSC.2026.3689905`）（Page 1） |
| **开源链接** | **未在正文提供独立代码仓或数据集链接**。作者仅在 Section IV-A（Page 5）及 Footnote 2 表示将把持久化检测规则提交至 Sigma、Elastic 等开源规则库。 |
| **任务画像** | **任务类型**：面向企业网的**网络持久化威胁（Cyber Persistence Threats）实时检测、告警分级（Alert Triage）与跨重启攻击图重构/调查**；<br>**检测粒度**：**两阶段事件/进程子图级与伪依赖边级（Pseudo-Edge / Persistence Attack Graph, PAG）**，将持久化部署（Setup）原子图与持久化执行（Execution）原子图因果关联（Section IV, Pages 4–5）；<br>**威胁模型**：遵循传统 PIDS 信任基（TCB 包含固件、OS 内核/内置程序与日志框架 Sysmon/Auditd），但**打破“攻击在 OS 重启前结束”的传统假设**，允许攻击者跨重启、跨凭证变更、长周期“low and slow”潜伏，且允许部分重启早期恶意进程在日志服务启动前运行（通过父进程 GUID/ID 追溯）（Section III, Page 4）；覆盖 MITRE ATT&CK 99 个持久化（子）技术中约 1/3 的核心高危子集（涵盖全部 Top 10），排除 macOS、云基础设施与 Bootkit 等 Pre-OS 持久化（Section III, Page 4）；<br>**适用场景**：典型 Windows 域网络（含 Windows 与 Linux 客户端主机），日志集中汇入 Linux 服务器上的 Elasticsearch 进行近实时检索与溯源分析（Section V, Pages 9–10; Section VII-C, Page 15）。 |
| **一句话核心定位** | **首个专门针对“网络持久化”阶段的免训练溯源分析系统**：基于“持久化必由部署（Setup）与带远程连接的执行（Execution）两阶段构成”的核心洞察，利用**伪依赖边（Pseudo-Edges）**跨重启弥合因果断裂、**专家引导边（Expert-Guided Edges）**免除高开销 IPC/ALPC 日志并修补系统断链，再辅以基于杀伤链上下文的**告警分级算法**大幅压低误报并输出紧凑可解释的持久化攻击图。 |

---

## 2. 动机与对前人缺陷的实证诊断

### 2.1 持久化威胁的现实普遍性与“低慢潜伏”特征
- **现实占比**：CrowdStrike 2023 报告指出 2022 年近 **75%** 的网络攻击包含持久化技术（Section I, Page 1）。作者统计 MITRE ATT&CK 知识库发现：Persistence 战术包含 **99** 个独立（子）技术，**136 个 APT 组织中有 94 个（69%）** 在真实攻击中使用过至少一种持久化技术（Section II-B, Page 3）。Top 10 技术（Table I, Page 4）以 Registry Run Keys / Startup Folder（49 个组织）、Scheduled Task（45）、Web Shell（23）、DLL Side-Loading（21）、External Remote Services（20）、Windows Service（20）居首；Top 10 APT 组织（Table II, Page 4）中 APT29 使用多达 **25** 种持久化技术、APT41 为 16 种、Lazarus Group 为 12 种、Sandworm Team 为 11 种。
- **分段潜伏策略（Fig. 1, Page 1）**：APT 攻击者普遍采用“low and slow”策略——初始入侵后建立持久化即断开连接潜伏，待重启或静默期后再通过持久化通道重连，分阶段执行本地侦察、防御规避、提权、横向移动与数据窃取，刻意打碎攻击生命周期的时间连续性。

### 2.2 现有检测范式为何在持久化威胁上失效（附原文实证与机理剖析）

1. **学术界对“有效持久化”的概念误解与基准数据集缺陷（Section II-C, Page 4）**：
   - 作者指出，一次**有效持久化（Effective Persistence）**必须同时满足三个条件：① **设置触发器**（如写入 Registry Run Key）；② **将远程连接代码绑定到该触发器**；③ **触发器被激活并成功发起/接受远程连接**。
   - 审视现有公开审计数据集（DARPA E3/E5、OpTC、ATLAS）发现：大多数公开数据集要么根本不含持久化（如 DARPA E3 被直接剔除，Section VI, Page 10），要么仅满足条件①而绑定了无关值或攻击提前中止（如 DARPA OpTC 含 3 例持久化，但仅 **1 例**满足全部三条件，另 2 例因攻击提前结束未触发条件③；DARPA E5 仅 Fivedirections 子集含 **2 例**真实持久化，Section VI, Page 10）。

2. **规则型 SIEM/EDR 系统陷入“高误报 vs. 盲目白名单导致漏报”的两难（Section I-B, Page 2; Section VI-A, Pages 10–12）**：
   - **孤立视角的语义盲区**：持久化往往滥用“敏感但合法”的系统功能（如注册表启动项、计划任务、Windows 服务）。传统规则（Elastic、Chronicle、Sigma）只要监测到触发器写入即告警，无法跨时间窗口验证后续是否产生恶意远程连接。SOC 分析师平均每条告警耗时约 **30 分钟**，但高达 **99%** 为误报，导致超 **2/3** 告警被直接忽略（Section I-B, Page 2）。
   - **实证诊断（Table V & VII, Pages 11–12）**：
     - **Sigma**：规则过于宽泛（如 T1574.009 仅凭路径匹配）且多贡献者重复规则堆叠，在 5 个数据集上产生 **11,567–63,760 条 FP**（Table V, Page 11）。
     - **Elastic**：为压低误报而**过度白名单（Over-allowlisting）**且硬编码过细（例如 T1547.001 规则将 `C:\Windows\System32\` 与 `C:\Program Files\` 下所有程序一律放行），结果在 5 个数据集上漏报了 **7/12** 个真实持久化攻击（包括漏掉 DARPA OpTC 全部持久化实例与 EP-APT29-1 的 2/2 实例，Table V & Page 12）。
     - **Google Chronicle**：规则仍产生 1,209–47,584 条 FP，同时存在漏报（EP-APT29-1 漏 1/2，EP-APT29-2 漏 1/3），且过度依赖进程名字段导致在 DARPA E5（重启/日志启动前进程缺失进程名）中完全无法评测（Page 12）。
     - **商业 EDR（VMware CBC）**：在无真实持久化的 ATLASv2 数据集上仍产生 **56 条持久化 FP**，且同样存在盲目白名单隐患（Table VII, Page 12）。

3. **启发式 PIDS（HOLMES / RapSheet 等）因跨重启因果断链被直接规避（Section I-A, Page 2; Section VI-A, Page 12; Section VIII, Page 15）**：
   - 启发式 PIDS 依赖连续因果图上的 APT 阶段累加打分与图分级。由于 OS 重启或断连会切断标准系统日志中的进程/文件因果链，攻击者只需借助持久化将杀伤链切分为多个孤立子图（Fig. 1），每个孤立子图包含的阶段数大幅下降，严重度评分随之骤降并沉底，从而**在构造上即被持久化攻击完全规避**（Section VI-A, Page 12）。此外，这类系统仍需良性训练数据以计算事件稀有度。

4. **学习型/异常检测 PIDS（KAIROS / FLASH / MAGIC / ORTHRUS / VELOX）缺乏持久化语义且速度慢（Section I-A, Page 2; Section VI-A, Pages 12–13）**：
   - 不仅需要代表性良性训练数据、易受概念漂移和对抗模仿攻击（Mimicry Attacks）影响，更致命的是**无法理解持久化两阶段语义**。
   - **实证证据（Table VIII, Page 13，DARPA OpTC Host 0501，经 W&B Sweeps 调参并 5 次运行取均值）**：
     - **KAIROS / FLASH / MAGIC** 虽检出了 Persistence Setup（时间窗或节点级），但**全部漏报 Persistence Execution**（原因在于执行阶段由合法系统进程如 `wmiprvse.exe` / `powershell.exe` 触发，难以脱离良性行为分布，且缺乏与早期 Setup 的跨重启关联）。
     - 更细粒度且放弃“邻域过估计（neighborhood overestimation）”以压低误报的 **ORTHRUS** 与 **VELOX**，在 5 次运行中**同时漏报了 Setup 和 Execution**。
     - 运行开销悬殊：CPD 仅需 **2 分钟**、**2.6 GB** 内存，而 5 个学习型 PIDS 耗时 **78–443 分钟**（慢 39×–221×）、内存 **6.3–58.3 GB**。

---

## 3. 方法论深度拆解

### 3.1 总体架构与四步流水线（Section IV, Fig. 2, Pages 4–5）
CPD 将持久化检测与调查解耦为四个逻辑步骤（实验评估中将步骤 II 与 III 合并为 Stage 2，步骤 I 为 Stage 1，步骤 IV 为 Stage 3，共三个评估阶段）：

1. **Stage 1（步骤 I）：持久化部署检测（Persistence Setup Detection）**
   - 输入系统审计日志（Windows：Sysmon + Windows Security Audit Logs；Linux：Auditd），通过 Elasticsearch 的 **EQL**（单事件匹配或 `sequenced` 跨事件查询）匹配高敏感度（高召回、牺牲特异性）的 Setup 规则，写入 **Persistence Setup Table**（`<E_α, L_α, T_α>`：事件、TTP 标签、时间戳）。
   - **抗规避规则设计（Table III, Page 6）**：摒弃易被混淆的命令行/哈希/IP，转而锚定在 OS 完整性假设下**不可变（immutable）的指示性字符串**——标准注册表 Run 键路径、标准启动目录、Windows 标准 Tasks 目录、WMI 标准事件库、标准系统进程名（`explorer.exe`、`services.exe`、`svchost.exe -k netsvcs -p -s Schedule`、`wmiprvse.exe`、`apache2`）等。在 Top 10 技术中 9 项理论 TPR = 1，Web Shell 为“Almost”（表 III `✓*`）。
   - **Stage 1 保真去噪优化（Section VI-A, Page 12）**：① 对修改敏感路径的关键系统程序，先检查其可执行文件本身是否被篡改，未篡改则放行；② 针对 Windows 临时 DLL 加载后即删的常见行为（T1574.001/002），仅对落地后**未被删除**（可跨重启存活）的 DLL 触发 Setup 告警。

2. **Stage 2（步骤 II + III）：持久化执行检测与伪依赖边构建（Algorithm 1, Page 7）**
   - **逆向触发驱动**：扫描事件流中所有**发起或接受远程连接的进程** $L_{\langle P_\gamma \rangle}$，逐一执行**后向溯源（`TraversalBackward`）**构建其因果子图，并与 **Persistence Execution Detection Rules** 匹配，命中者记入 **Persistence Execution Table**（`<E_γ, L_γ, T_γ>`）。
   - **跨重启表对齐与伪依赖边（Pseudo-Edge）创建（Algorithm 1 Lines 6–13）**：遍历执行表与部署表，若满足三条件——① **TTP 标签一致**（$L_\gamma == L_\alpha$）；② **TTP 特定属性匹配**（如对应同一服务名、同一注册表键/启动文件等）；③ **时序先发生关系**（happens-before，$T_\gamma > T_\alpha$）——则分别提取仅包含核心持久化节点的**部署原子图** $AG_\alpha$ 与**执行原子图** $AG_\gamma$，合并为紧凑的**持久化攻击图** $PAG(\gamma, \alpha) = AG_\gamma \cup AG_\alpha$，并以一条 **Pseudo-Edge** $PE(\gamma, \alpha)$ 将部署发起进程与远程连接（C2）进程直接相连（示例见 Fig. 3 & Fig. 8）。
   - **核心减噪效应**：所有未伴随后续可追溯远程连接的合法系统配置修改，在 Stage 2 即被自然过滤，不产生任何告警。

3. **跨进程/系统断链修补与日志削减：专家引导边（Expert-Guided Edges, Section IV-B & Algorithm 2, Pages 5–7）**
   - **问题根源**：标准日志框架（Sysmon/Auditd）不记录或不完整记录底层 IPC/内核虚拟文件系统语义，导致真实持久化链条断裂：
     - **Windows `T1543.003`（Windows Service）**：攻击者调用 `sc.exe create myService`，但实际修改 `HKLM\SYSTEM\CurrentControlSet\Services\myService` 注册表键的是系统进程 `services.exe`，两者通过 **ALPC** 通信。开启 ETW `NT Kernel Logger` 虽可捕获 ALPC，但会使日志量暴涨（实测占总日志 20%–53%，Table IX）。
     - **Linux `T1543.002`（Systemd Service）**：部署阶段写入 `/etc/systemd/system/*.service`，执行阶段访问的却是内存 cgroup 路径 `/sys/fs/cgroup/system.slice/*.service/*`，按传统“同文件读写”原则无法建边。
   - **机制（Algorithm 2, Page 7）**：在 `TraversalBackward`（Algorithm 1 Line 23）执行过程中，预置关键系统进程列表 $L_{\langle P \rangle}$ 与基于 OS 策略/进程创建机制的专用解析规则（`AddPathToRoutineNodes`）。例如在 `sc.exe` 执行紧随 `services.exe` 修改同名服务注册表键时直接添加专家引导边（Fig. 4）；对 Linux Systemd 亦按同名服务文件建立跨路径边。此举同时实现**修补日志断链、缓解依赖爆炸、免除 ALPC 日志采集（平均缩减 37% 日志存储）与加速溯源**。

4. **Stage 3（步骤 IV）：基于杀伤链上下文的误报消减与告警分级（Section IV-C & Algorithm 3, Pages 7–9）**
   - **动机**：部分良性软件（如 Adobe Updater `armsvc.exe`、Google Chrome、Microsoft OneDrive，见 Fig. 5）本身就具备“写入启动项/服务 + 重启后联网更新”的完整两阶段行为，仍会在 Stage 2 产生误报伪边。
   - **伪边三分类**：
     1. **因果型伪边（Causality-Based PE）**：如启动项、服务、计划任务等具备明确实体因果对应的持久化。上下文指标包括：① 部署与执行原子图中的**间接调用深度（Degree of Indirection）**（如 APT29 启动快捷方式触发 `.bat` → `cmd.exe` → `powershell.exe` → 伪装进程 → `powershell.exe` → `powershell.exe` 达 5 层间接调用）；② 邻近存在 **Credential Access** 战术；③ **多种持久化技术并发部署**；④ 紧邻 **Initial Access 或 Lateral Movement** 之后执行；⑤ 之前存在 **Discovery** 技术（噪声最大，赋予最小权重 $w_i$）。
     2. **关联型伪边 Type 1（Correlation-Based: Persistent Initial Re-access）**：涉及账号/凭证类持久化（T1098、T1136、T1078），因连续登录背后用户身份不确定，统一施加**惩罚权重（$w_i < 1$）**。指标包括：Credential Access 的频次与多样性、访问端无合法域内 FQDN/计算机账户、横向移动后创建本地账户（如 WinRM 会话中）、安装/启用 VNC/RDP 等远程工具。
     3. **关联型伪边 Type 2（Correlation-Based: Persistent Lateral Movement）**：持久化与横向移动的交集。指标包括：发起跨机连接前执行远程系统发现（T1018，如 LDAP 枚举）、跨机工具传输（T1105）、源主机执行 Credential Access（如窃取 SSH 密钥）、横向移动期间创建本地账号、安装/启用 VNC/RDP。
   - **三公式量化伪边强度（Pseudo-Edge Strength, Page 9）**：
     - **PAG 内部指标得分（Eq. 1）**：
       $$AS_{ind-PAG} = N_s^2 \times N_e^2$$
       其中 $N_s, N_e$ 分别为部署原子图与执行原子图中的间接调用层级（Degree of Indirection）。
     - **扩展依赖图（Dependency Graph, $DG(\kappa)$）上下文指标得分（Eq. 2）**：对 $PAG(\gamma, \alpha)$ 双向扩展（`TraversalBackward` 与 `TraversalForward`）得到更详尽的依赖图 $DG(\kappa)$，检索杀伤链关联技术并按跳数距离与发生时序打分：
       $$AS_{ind-DG} = \begin{cases} \max_i \left(\dfrac{D_c}{D_s} \times Freq(teq_i) \times Var(tac)\right), & t_{teq} \le t_e \\[8pt] \max_i \left(\dfrac{D_c}{D_e} \times Freq(teq_i) \times Var(tac)\right), & t_{teq} > t_e \end{cases}$$
       其中 $D_s$（$D_e$）为该指示性攻击步骤与部署（执行）节点间的进程跳数距离；$D_c$ 为预设截断跳数阈值（距离超过 $D_c$ 时系数 $<1$ 起到惩罚作用）；$Freq(teq_i)$ 为同一技术重复尝试频次；$Var(tac)$ 为同一战术下不同技术的多样性；$t_{teq}, t_e$ 分别为该技术与持久化执行的发生时间。同一指标命中多技术时取最大值。
     - **最终威胁/异常总分（Eq. 3）**：
       $$AS_{PE} = \prod_{i=1}^{n} (AS_i)^{w_i}$$
       其中 $n$ 为命中指标数，$w_i$ 为可配置权重。最后按 $AS_{PE}$ 降序排列，依据分析师可配置的**告警预算（Alert Budget $\mathcal{N}$）**截断输出（Algorithm 3 Lines 22–23）。

### 3.2 跨重启/长周期可扩展性与复杂度分析
- **可扩展性机制**：① **免全图驻留内存**——底层全量日志存储于 Elasticsearch，Stage 1 直接用倒排索引与 EQL 近实时检索；② **按需局部建图（On-Demand Provenance Graph）**——仅在 Stage 2 对携带远程连接的进程子集用 NetworkX 按需后向建图，仅在 Stage 3 对极少数通过对齐的伪边进行双向扩展；③ **专家引导边去 IPC 化**——直接消除体量最大的 ALPC 日志；④ **跨重启无状态关联**——不依赖单次开机连续的 PID 树，而依托 Sysmon 进程 GUID、Setup/Execution 持久化表与 TTP 属性/时间戳匹配跨重启建边。
- **复杂度讨论**：原文**未给出显式大 $O$ 时间/空间复杂度公式**，但从 Algorithm 1–3 可看出：Stage 1 取决于规则数 $|R_{setup}|$ 与 Elasticsearch 索引查询开销；Stage 2 复杂度为 $O(|L_{\langle P_\gamma \rangle}| \cdot C_{bwd} + |L_{exec}| \cdot |L_{setup}|)$（对每个联网进程做后向遍历，再对执行表与部署表做双重嵌套循环对齐）；Stage 3 为 $O(|L_{PE}| \cdot (C_{bwd} + C_{fwd}) + |L_{PE}|\log|L_{PE}|)$。由于 Stage 2 已将数万级 Stage 1 告警压缩至数十条（35–117 条，Table V），Stage 3 扩展开销高度可控。

### 3.3 显式与隐式设计假设清单

| 类别 | 编号 | 假设内容 | 原文锚点 / 推断依据 |
| :--- | :--- | :--- | :--- |
| **显式假设** | E1 | **TCB 完整性假设**：固件、OS 内核、内置系统程序（如 `explorer.exe`, `services.exe`, `svchost.exe`, `wmiprvse.exe`）及日志采集代理（Sysmon/Auditd）未被攻破或篡改。 | Section III (Page 4); Section IV-A (Page 5); Section IV-B (Page 7) |
| **显式假设** | E2 | **持久化两阶段与远程连接必然性假设**：任何有效持久化必然包含 Setup（滥用敏感功能）与 Execution（伴随发起/接受远程连接）两个阶段，且满足 $T_\gamma > T_\alpha$。 | Section I-C (Page 2); Section II-C (Page 4); Algorithm 1 (Page 7) |
| **显式假设** | E3 | **持久化嵌入多阶段杀伤链假设**：恶意持久化不会孤立存在，其邻近因果图中通常伴随凭证窃取、侦察、横向移动或多层间接调用等其他 APT 阶段特征。 | Section I-C (Page 3); Section IV-C (Pages 7–9) |
| **显式假设** | E4 | **OS/攻击面边界假设**：聚焦 Windows/Linux 主机上的已知 MITRE 持久化技术（约 1/3 覆盖率，含 Top 10），不覆盖 macOS、云基础设施及 Pre-OS Bootkit。 | Section III (Page 4); Section VII-A/D (Pages 14–15) |
| **隐式假设** | I1 | **规则属性/路径不可变且日志字段完整**：假设攻击者无法在不触发标准注册表/目录/系统进程名的情况下实现持久化，且日志框架能记录文件/注册表读操作（为此 Windows 上必须额外开启高开销的 Windows Security Audit Logs 补足 Sysmon 缺失的读事件）。 | Section IV-A (Page 5); Section V (Page 10) |
| **隐式假设** | I2 | **高间接度与高频度区分恶意与良性**：Eq. (1) 以 $N_s^2 \times N_e^2$ 强奖励多层间接调用，隐含假设攻击者一定会用多层脚本/LOLBins 嵌套，而良性更新程序多为浅层直接调用；反之若攻击者直接注册单一编译型原生 C2 可执行文件（$N_s=1, N_e=1$），其 PAG 得分将与 OneDrive 等良性程序无异。 | Section IV-C (Pages 8–9, Eq. 1) |
| **隐式假设** | I3 | **长期日志留存与跨重启时间同步假设**：若攻击者在 Setup 后潜伏数月甚至半年再激活 Execution，Elasticsearch 必须保留超长周期的全量 Setup 表及历史系统日志（用于 Stage 3 扩展 $DG$），且主机/域控时钟需基本同步以保证 $T_\gamma > T_\alpha$。 | Algorithm 1 Line 9; Algorithm 3 Lines 10–11 |
| **隐式假设** | I4 | **固定参数跨环境迁移假设**：作者在所有数据集上使用同一组未公布的权重 $w_i$ 与截断距离 $D_c$（Section VI-A, Page 12），隐含假设不同企业环境的良性基线分布与杀伤链跳数特征具有高度同质性。 | Section VI-A (Page 12); Eq. (2)–(3) (Page 9) |

---

## 4. 实验设置与关键实证结果

### 4.1 实验环境与数据集构造（Section V–VI, Table IV, Pages 9–10）
- **原型与硬件**：Python 实现（约 **6K LOC**），部署于 Ubuntu 23.04（512 GB RAM, 64-core AMD CPU），后端为 Elasticsearch + EQL，图构建用 NetworkX，可视化用 PyVis（Section V, Pages 9–10）。
- **评测数据集（Table IV, Page 10，共 6 个数据集）**：
  - **公开数据集（3 个）**：
    - `ATLASv2`：2 台 Windows 主机，0 个持久化攻击（用于与 VMware CBC EDR 对比 FP），26 GB，5.6M 事件。
    - `DARPA-E5-Fivedirections`：3 台 Windows 主机，**2 个**持久化攻击，348 GB，1.4B 事件。
    - `DARPA-OpTC`：从 500 台 Windows 主机中选取 **50 台**（含 3 台涉及持久化的主机 + 47 台随机主机），仅 **1 个**满足三条件的有效持久化攻击（Host 0501，另 2 个因攻击未完成未激活），380 GB，338M 事件。
  - **自建 MITRE 完整仿真数据集（3 个）**：因 MITRE 未公开其 11 套仿真计划的审计日志，作者严格复现了 Top 10 持久化组织中 APT29（场景 1 与场景 2）和 Sandworm（场景 1）的完整企业域网跨机仿真：
    - `EP-APT29-1`：3 台 Windows，**2 个**持久化攻击，32 GB，22M 事件。
    - `EP-APT29-2`：3 台 Windows，**3 个**持久化攻击，24 GB，14M 事件。
    - `EP-Sandworm-1`：4 台主机（**Windows + Linux**），**4 个**持久化攻击，68 GB，57M 事件。
- **Ground Truth 口径**：公开数据集依据官方 Ground Truth 核验，且按 Section II-C 三条件筛选“有效持久化”（如 OpTC 的 2 例未激活实例被视为非有效持久化，CPD 在 Stage 1 检出并在 Stage 2 过滤掉，Section VI-A, Page 12）；自建仿真集依据 MITRE 仿真剧本记录精确核验。

### 4.2 对比基线与核心定量结果（Section VI-A, Tables V–VIII, Pages 10–13）

1. **CPD vs. 开源 SIEM 规则（Elastic / Chronicle / Sigma）（Table V, Page 11）**：
   - **检出率（FN/TP）**：CPD 在全部 5 个含攻击数据集上实现 **0 漏报（12/12 全检出）**；Sigma 亦为 0 漏报但 FP 爆炸（11,567–63,760）；Elastic 漏报 **7/12**（DARPA-E5 1/2, OpTC 1/1, EP-APT29-1 2/2, EP-APT29-2 2/3, EP-Sandworm-1 1/4）；Chronicle 在 4 个可测数据集上漏报 **2/10**（且无法运行于 DARPA-E5）。
   - **误报消减（FP）**：
     - DARPA-E5：Stage 1 `21,911` → Stage 2 `117` → Stage 3 `7`（vs. Elastic `5,371`, Sigma `57,869`）
     - DARPA-OpTC：Stage 1 `63,460` → Stage 2 `35` → Stage 3 `4`（vs. Elastic `15,111`, Chronicle `47,584`, Sigma `11,567`）
     - EP-APT29-1：Stage 1 `4,489` → Stage 2 `82` → Stage 3 `23`（vs. Elastic `260`, Chronicle `1,680`, Sigma `15,158`）
     - EP-APT29-2：Stage 1 `3,256` → Stage 2 `62` → Stage 3 `14`（vs. Elastic `351`, Chronicle `1,724`, Sigma `13,305`）
     - EP-Sandworm-1：Stage 1 `3,881` → Stage 2 `48` → Stage 3 `8`（vs. Elastic `527`, Chronicle `1,209`, Sigma `63,760`）
   - 总体上，Stage 3 相比 Stage 2 平均再降 FP **83%**（Page 11），CPD 相比 SOTA 方法平均降低误报率 **93%**（Abstract & Section I-C）。*注意：Table V 中 Stage 3 的 FP 数值是按“最低真实攻击威胁得分作为阈值”统计的（Page 10）。*

2. **Stage 3 威胁得分排序质量（Table VI, Page 11）**：
   - `DARPA-E5`：cPrecision@5 = **1.00**, cPrecision@20 = 0.61, NDCG@5 = **1.00**, NDCG@20 = 0.80。
   - `DARPA-OpTC`：cPrecision@5 = 0.20, cPrecision@20 = 0.20, NDCG@5 = 0.39, NDCG@20 = 0.39。
   - `EP-APT29-1`：cPrecision@5 = 0.33, cPrecision@20 = 0.33, NDCG@5 = 0.50, NDCG@20 = 0.50。
   - `EP-APT29-2`：cPrecision@5 = **0.00**, cPrecision@20 = 0.15, NDCG@5 = **0.00**, NDCG@20 = 0.39（Top 5 中未命中真实攻击）。
   - `EP-Sandworm-1`：cPrecision@5 = 0.25, cPrecision@20 = 0.30, NDCG@5 = 0.43, NDCG@20 = 0.52。

3. **CPD vs. 商业 EDR（VMware CBC on ATLASv2）（Table VII, Page 12）**：
   - 因 ATLASv2 无真实持久化攻击，为公平起见**未运行 Stage 3**。仅凭 Stage 2，CPD 将 FP 从 Stage 1 的 1,602 降至 **11**，相比 CBC EDR 的 **56 FP** 降低 **80%**。

4. **CPD vs. 5 个 SOTA 学习型 PIDS（DARPA OpTC Host 0501）（Table VIII, Page 13）**：
   - 借助 VELOX / PIDSMaker 统一评测框架，使用作者预训练模型经 W&B Sweeps 在 OpTC 上微调，并各运行 **5 次**取均值：
   - **CPD**：Setup ✓ / Execution ✓ / 耗时 **2 min** / 平均内存 **2.6 GB**。
   - **KAIROS**：Setup ✓ / Execution ✗ / 耗时 **443 min** / 平均内存 **29.2 GB**。
   - **FLASH**：Setup ✓ / Execution ✗ / 耗时 **244 min** / 平均内存 **7.6 GB**。
   - **MAGIC**：Setup ✓ / Execution ✗ / 耗时 **81 min** / 平均内存 **6.3 GB**。
   - **ORTHRUS**：Setup ✗ / Execution ✗ / 耗时 **121 min** / 平均内存 **58.3 GB**。
   - **VELOX**：Setup ✗ / Execution ✗ / 耗时 **78 min** / 平均内存 **26.0 GB**。
   - CPD 比最快基线（VELOX）快 **39×**，内存不足最轻基线（MAGIC）的一半。

### 4.3 消融实验与日志/运行时开销（Section VI-B/C/D & VII-E, Tables IX–X, Fig. 7, Pages 13–15）
- **模块级消融（Section VII-E, Page 15）**：由于 Stage 1→2→3 存在严格流水线依赖，无法独立移除 Stage 1 或 Stage 2，其各自贡献已由 Table V 逐阶段 FP 骤降体现（例如 DARPA-OpTC：63,460 → 35 → 4）。同时作者指出若移除专家引导边，Linux `T1543.002`（Systemd Service）在实践中将无法准确检出。
- **专家引导边日志缩减率（Table IX, Page 14）**：避免采集 Windows ALPC 日志后，在 `EP-APT29-1`（12/32 GB）、`EP-APT29-2`（5/24 GB）、`EP-Sandworm-1`（36/68 GB）上分别削减日志体积 **38%、20%、53%**，平均 **37%**（Page 3）。
- **响应时间（Fig. 7, Page 14）**：
  - Stage 1（单条规则匹配全数据集）：>95% 规则耗时 **< 0.5 s**；
  - Stage 2（单个联网进程后向溯源 + 对齐建伪边）：>90% 进程耗时 **< 11 s**；
  - Stage 3（单条 Stage-2 告警双向扩展 + 指标评分）：DARPA-OpTC 中 >95% 告警耗时 **< 140 s**（长尾可达 ~600 s，见 Fig. 7c），其余数据集全部告警 **< 42 s**。
- **内存开销（Table X, Page 14，`mprof` 每 100 ms 采样）**：
  - 均值 247 MB（ATLASv2）至 11,720 MB（DARPA-E5，峰值 18,464 MB）；DARPA-OpTC 均值 4,484 MB（峰值 10,830 MB）；三个自建仿真集均值 573–895 MB（峰值 3,484–3,625 MB）。
- **调查可解释性案例（Section VI-D, Fig. 3 & Fig. 8）**：在 EP-APT29-1（T1547.001 启动目录快捷方式，Fig. 3）与 DARPA-OpTC（T1546.003 WMI 事件订阅，Fig. 8）上均生成了仅包含核心进程/文件/注册表/套接字节点与跨重启伪边的极简持久化攻击图。

---

## 5. 批判性缺陷与盲区剖析

### (a) 作者自述局限（Section III, Page 4; Section IV-B, Page 7; Section VII, Pages 14–15）
1. **技术覆盖与平台边界**：仅覆盖 MITRE 99 个持久化（子）技术中约 1/3（虽含全部 Top 10），未覆盖 macOS（作者认为原理可迁移但未实测）、云基础设施持久化（需重新设计云特定条件）以及 Pre-OS Bootkit（受限于 OS 完整性 TCB 假设）（Section III & VII-A）。
2. **无法保证检测未知/新型持久化技术**：依赖人工维护的 MITRE ATT&CK 规则库（Stage 1）与上下文指标列表（Stage 3），新持久化技术出现时需人工更新规则与指标（Section VII-B & VII-D）。
3. **专家引导边为非数据驱动手工规则**：目前依赖专家对 OS 内部机制（如 ALPC、Systemd cgroup）的手工编码，未来需探索数据驱动自动挖掘以提升可扩展性（Section IV-B, Page 7）。
4. **Stage 3 排序指标评估受限**：所有对比基线仅做二分类不做排序，导致 Table VI 的 cPrecision@k 与 NDCG@k 缺乏基线横向参照（Section VI-A, Page 10）。

### (b) 独立审视发现的深层缺陷、假设脆弱点与评测盲区
1. **“必须伴随远程连接”这一核心公理存在显著盲区（无网络回连/本地延迟载荷/隐蔽信道失效）**：
   - CPD 的 Stage 2 强依赖“从发起/接受远程连接的进程出发进行后向溯源”（Algorithm 1 Line 3）。然而：
     - **纯本地/延迟破坏型持久化**（如勒索软件/擦除器定时炸弹、逻辑炸弹、内网数据篡改）在激活时根本无需建立新的远程网络连接，将被 Stage 2 **100% 漏报**；
     - **进程注入/无文件内存持久化**（如持久化触发器启动合法进程后，通过 `CreateRemoteThread`/APC 注入到已长期联网的浏览器或系统服务进程中，或通过内核根套件/eBPF/内存驻留通信）：由于 Sysmon/Auditd 往往缺失细粒度内存注入因果或远程连接归属进程与持久化触发进程割裂，后向溯源无法抵达 Setup 节点；
     - **共享/中继通道**：如通过共享文件夹、剪贴板、数据库表或已存在的合法代理服务间接外传数据，未在持久化执行进程本身产生直接网络套接字事件。
2. **Stage 3 威胁排序在实际预算下的脆弱性暴露（Table VI 与 Table V 的矛盾隐忧）**：
   - Table V 中 Stage 3 的优异 FP 数值（4–23 条）是**事后以“最低真实攻击得分”作为 Oracle 阈值**统计的（Page 10），但在真实 SOC 中并不知道攻击得分下界，只能设定固定预算 $\mathcal{N}$（Algorithm 3 Line 23）。
   - 查看 **Table VI（Page 11）**：在 `EP-APT29-2` 上 **cPrecision@5 = 0.00、NDCG@5 = 0.00**——意味着该数据集中全部 3 个真实持久化攻击均**未进入 Top 5**！若分析师将预算设为 $\mathcal{N}=5$，将**漏掉全部攻击**；在 `EP-APT29-1` 中即便取 Oracle 阈值仍有 **23 条 FP** 排在最低真实攻击之上。这表明 Eq. (1)–(3) 的启发式打分在面对某些低间接度或上下文稀疏的持久化时，仍难以与 OneDrive/Chrome 等频繁联网更新的良性软件拉开足够分差。
3. **对抗性低噪声/浅层持久化易击穿 Stage 3 评分模型**：
   - Eq. (1) $AS_{ind-PAG} = N_s^2 \times N_e^2$ 对间接深度呈**四次方级敏感**（$N_s=N_e=5$ 得 625，而 $N_s=N_e=1$ 仅得 1）。攻击者只要避免多层 `cmd → powershell → bat` 嵌套（直接用单一原生编译的 C2 二进制写入 Run Key 或服务），并刻意把侦察/凭证窃取与持久化部署在时间或进程树跳数上拉开（使 $D_s, D_e > D_c$），即可将 $AS_{PE}$ 压低至远低于良性自动更新程序，从而跌出告警预算 $\mathcal{N}$。
4. **未公开关键超参数与实现细节，且跨平台/规模验证不充分**：
   - 原文声称 Eq. (2)–(3) 中的所有权重 $w_i$、关联型惩罚因子、截断跳数 $D_c$ 在所有数据集上保持不变（Page 12），但**全文未公布任何具体数值**，也未对 $w_i$ 与 $D_c$ 做敏感性实验，复现性与跨企业泛化性存疑。
   - **Linux 验证极薄弱**：6 个数据集中仅 `EP-Sandworm-1` 含 Linux 主机（且与 Windows 混合在 4 台主机内），公开数据集（E5、OpTC、ATLASv2）全为 Windows；同时与学习型 PIDS 的对比（Table VIII）仅局限在 **DARPA OpTC 单台主机（Host 0501）上的 1 例持久化攻击**，样本量极小，且未在 E5 Fivedirections 或自建仿真集上测试这 5 个 PIDS。
5. **Windows Security Audit Logs 的隐藏部署开销未被计入评估**：
   - Section V（Page 10）承认 Sysmon 不记录文件/注册表**读操作**，因此必须额外开启 **Windows Security Audit Logs** 记录全量文件与注册表访问——这在真实生产 Windows 域环境中是极高 I/O 与存储负担的审计项。Table IX 仅展示了省去 ALPC 日志带来的 37% 缩减，却未量化开启全量文件/注册表读审计本身带来的额外日志膨胀与主机性能损耗。
6. **开源缺失与复现壁垒**：论文未公开 6K 行原型代码、EQL 规则库与 3 套高价值 MITRE 仿真数据集，限制了社区独立验证其对 Elastic/Chronicle/Sigma 规则转换的公平性及 Stage 3 权重设定。

---

## 6. 对三大核心研究问题的映射

### Q1：支撑诊断现有 PIDS 的哪些根本瓶颈（带实证/例证）？
1. **“单周期连续因果”盲区导致跨重启/低慢攻击系统性失效**：启发式 PIDS（HOLMES、RapSheet）依赖单次连续因果图上的阶段聚合打分，OS 重启或断连造成的因果断裂会直接粉碎攻击图并压低分数（Section I-A, Page 2; Section VI-A, Page 12）。
2. **学习型 PIDS 的“语义失明”与“精度-召回困境”**：在 DARPA OpTC Host 0501 的实证评测（Table VIII, Page 13）中，KAIROS/FLASH/MAGIC 全部漏报持久化执行阶段，而试图通过消除邻域过估计来降误报的 ORTHRUS/VELOX 甚至连部署阶段也彻底漏报——直接暴露出通用图异常检测在面对依托合法系统进程（如 `wmiprvse.exe`）激活的持久化行为时，缺乏高层攻击语义约束的根本短板。
3. **底层审计日志的“IPC 语义断链 vs. 存储爆炸”矛盾**：标准审计工具（Sysmon/Auditd）缺失 Windows ALPC（`sc.exe` ↔ `services.exe`）与 Linux Systemd cgroup 映射，而补采 ALPC 会令日志暴涨（占总日志 20%–53%，Table IX, Page 14）。
4. **主流 PIDS 评测基准的“持久化空心化”危机**：DARPA E3 无持久化、E5 仅 2 例、OpTC 500 台主机仅 1 例完整激活（Section II-C & VI, Pages 4, 10），导致过去大量 PIDS 论文在“无真实持久化”的子集上取得了虚高指标。

### Q2：对下一代 PIDS 设计有哪些可复用思路与关键避坑点？
- **可复用思路**：
  1. **两阶段解耦 + 逻辑伪边（Pseudo-Edge）桥接**：通过“敏感准备动作（Setup）+ 实质恶意后果（Execution）+ 跨周期属性/时序对齐”将物理上断裂的跨重启/跨会话子图重新缝合，是应对低慢潜伏 APT 的高杠杆范式。
  2. **“不可变系统语义锚点”替代易混淆 IOC**：规则/特征层优先锚定 OS 内核/架构级不变式（标准注册表根、系统服务管理器、固定父进程链路），显著提高对命令行混淆的鲁棒性（Table III）。
  3. **专家引导边（Expert-Guided Edges）实现“语义补链 + 日志减负”双赢**：与其无休止地开启高噪声内核 IPC 监控（如 ALPC），不如在图构建阶段用轻量 OS 领域知识规则补全已知跨进程语义边（平均省 37% 日志）。
  4. **索引检索 + 按需局部建图（Search-then-Graph）架构**：将全量审计日志留在 Elasticsearch 类引擎中做毫秒级初筛（<0.5 s），仅对高价值候选实体按需构建局部溯源图，实现 39× 提速与 <50% 内存占用（Table VIII）。
- **关键避坑点**：
  1. **避免单一后果假设**：不要把“必须产生直接远程连接”硬编码为唯一执行判据，需扩展覆盖无网络回连的本地破坏/横向提权/进程注入等后果。
  2. **警惕“过度白名单”与“启发式权重脆弱性”**：Elastic/CBC 因盲目放行 `System32`/`Program Files` 导致高漏报（Page 12），而纯手工乘积式评分（Eq. 1–3）在 `EP-APT29-2` 上出现 Top-5 全漏（Table VI），下一代系统应结合程序完整性校验与可校准/自适应的上下文排序机制。
  3. **勿忽视读事件采集成本**：若算法依赖全量文件/注册表读日志（如 Windows Security Audit），必须将其纳入端侧性能与存储预算评估。

### Q3：对实验验证与评测体系（尤其是持久化与跨周期调查评测）有哪些启示？
1. **引入“有效持久化三条件”作为基准校验标准**：评估持久化检测不应再接受“只写注册表不激活”的伪样本，必须强制校验触发器设置、恶意代码绑定与跨重启/跨中断真实激活三条件（Section II-C, Page 4）。
2. **引入 MITRE 完整企业域仿真计划补足公开数据集短板**：以真实 APT 剧本（APT29、Sandworm 等多主机、跨 Windows/Linux、含重启与多持久化并发）构建评测集，才能真正暴露规则漏报与图断裂问题（Section VI, Page 10）。
3. **坚持“预算驱动排序指标 + 多轮调参复测”评测规范**：对学习型基线必须经超参数调优（如 W&B Sweeps）并多次运行取均值以消除随机不稳定性（Page 13）；对告警分级系统不能仅报 Oracle 阈值下的 FP（Table V），必须同时报告固定预算下的 Top-$k$ 排序指标（如 cPrecision@k、NDCG@k，Table VI）以真实反映 SOC 落地效果。
4. **分阶段拆分检测能力评估**：如 Table VIII 将评估拆分为 `Setup` 与 `Execution` 两列，精准揭示了传统 PIDS“只见部署、不见激活”的半盲状态，这种分阶段细粒度评测值得推广至所有跨周期 APT 评测体系。

---

## 7. 原文关键证据索引表

| 原文锚点 | 页码 | 关键数值 / 实证内容 | 一句话核心结论 |
| :--- | :--- | :--- | :--- |
| Section I / II-B, Table I–II | p. 1, 3–4 (8967, 8969–8970) | 2022 年近 75% 攻击含持久化；MITRE 共 99 项持久化技术，94/136（69%）APT 组织使用；Top 3 为 Run Keys (49)、Scheduled Task (45)、Web Shell (23)；APT29 用 25 项居首。 | 持久化是真实 APT 的高频核心环节，聚焦 Top 持久化技术具极高防守性价比。 |
| Section II-C & VI, Table IV | p. 4, 10 (8970, 8976) | DARPA E3 无持久化；DARPA E5 仅 Fivedirections 含 2 例；DARPA OpTC 500 机仅 1 例满足有效持久化三条件（另 2 例未激活）；自建 EP-APT29-1/2、EP-Sandworm-1 共含 9 例。 | 现有主流公开 PIDS 数据集严重缺乏完整激活的持久化攻击，必须结合 MITRE 仿真补足。 |
| Section IV-A, Table III | p. 5–6 (8971–8972) | Top 10 持久化技术中 9 项规则理论 TPR = 1（Web Shell 为 Almost），基于不可变注册表/文件路径与系统进程名构建。 | 锚定 OS 不可变语义字符串的 Stage 1 规则可实现高召回且抵抗命令行混淆规避。 |
| Section IV-C, Eq. (1)–(3), Alg. 3 | p. 7–9 (8973–8975) | $AS_{ind-PAG}=N_s^2 N_e^2$；$AS_{ind-DG}$ 融合跳数衰减 $D_c/D_{s,e}$、频次与多样性；$AS_{PE}=\prod (AS_i)^{w_i}$，按预算 $\mathcal{N}$ 截断。 | 利用间接调用深度与杀伤链上下文可区分恶意持久化与良性软件自动更新。 |
| Section VI-A, Table V | p. 10–11 (8976–8977) | 5 个含攻击数据集上 CPD 全程 0 FN（12/12）；FP 从 Stage 1（3,256–63,460）降至 Stage 2（35–117）再到 Stage 3（4–23）；Elastic 漏报 7/12，Sigma 误报 1.1万–6.4万；Stage 3 较 Stage 2 降 FP 83%，总体降 93%。 | 两阶段伪边对齐与杀伤链分级联用，同时突破了 SIEM 规则“高误报”与“过度白名单漏报”的死结。 |
| Section VI-A, Table VI | p. 10–11 (8976–8977) | Stage 3 排序：DARPA-E5 cPrecision@5=1.00 / NDCG@5=1.00；但 EP-APT29-2 cPrecision@5=0.00 / NDCG@5=0.00（@20 升至 0.15 / 0.39）。 | 威胁排序在部分数据集表现优异，但在低特征密度场景下 Top-5 存在漏排风险。 |
| Section VI-A, Table VII | p. 12 (8978) | ATLASv2（无持久化攻击）上，CPD 仅运行至 Stage 2 产生 11 FP，较商业 VMware CBC EDR（56 FP）降 80%。 | 即使不启用 Stage 3，CPD 的两阶段因果验证也显著优于商业 EDR 的孤立持久化告警。 |
| Section VI-A, Table VIII | p. 12–13 (8978–8979) | DARPA OpTC Host 0501（5 次运行均值）：CPD Setup✓/Exec✓（2 min, 2.6 GB）；KAIROS/FLASH/MAGIC 均 Setup✓/Exec✗（81–443 min, 6.3–29.2 GB）；ORTHRUS/VELOX 均 Setup✗/Exec✗（78–121 min, 26.0–58.3 GB）。 | 现有 SOTA 学习型 PIDS 无法检出持久化执行阶段，且 CPD 快至少 39×、内存不足一半。 |
| Section VI-B, Table IX | p. 13–14 (8979–8980) | 专家引导边免除 Windows ALPC 日志采集，在 EP-APT29-1/2 与 EP-Sandworm-1 上分别削减日志 38%、20%、53%（均值 37%）。 | 专家引导边以极低开销同时解决了跨进程 IPC 断链修复与大规模日志瘦身。 |
| Section VI-C, Fig. 7, Table X | p. 14 (8980) | Stage 1 >95% 规则 <0.5 s；Stage 2 >90% 进程 <11 s；Stage 3 >95% 告警 <140 s（OpTC）/<42 s（其他）；内存均值 247 MB–11.7 GB。 | 按需局部溯源架构使 CPD 在亿级/十亿级事件规模下仍具备近实时响应与实用级内存开销。 |

---

## 8. 跨篇脉络关联

### 8.1 与通用异常检测 PIDS（KAIROS / FLASH / MAGIC / ORTHRUS）的横向对比

| 维度 | 通用异常检测 PIDS（[KAIROS](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/09_kairos.md) / [FLASH](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/10_flash.md) / [MAGIC](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/07_magic.md) / [ORTHRUS](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/12_orthrus.md)） | 垂直持久化专用 PIDS（CPD） |
| :--- | :--- | :--- |
| **核心范式** | 自监督/无监督图表示学习（GNN/TGN/Masked Autoencoder），建模良性行为分布并检测统计偏离 | 领域知识驱动（MITRE 持久化两阶段语义 + 伪边因果对齐 + 杀伤链上下文分级），**零训练数据** |
| **威胁覆盖广度** | **全阶段通用、具潜在零日/未知攻击发现能力**（不限于已知 TTP） | **垂直聚焦 Persistence 阶段**（仅覆盖 ~1/3 已知持久化技术，无法保证检出全新持久化机制） |
| **跨重启持久化能力** | **实证失效**（Table VIII：KAIROS/FLASH/MAGIC 漏报 Execution，ORTHRUS 两者皆漏；无跨重启显式缝合机制） | **原生专精**（Setup/Execution 表对齐 + Pseudo-Edge 跨越 OS 重启与时间间隔，全检出且输出跨重启因果图） |
| **可解释性与调查输出** | 仅输出异常时间窗或异常节点集合，需人工二次拼图，易受邻域过估计噪声干扰（FLASH/MAGIC） | 直接输出紧凑的**持久化攻击图（PAG）**，明确标注部署链、执行链、关键注册表/文件与远程 C2 套接字 |
| **计算与部署开销** | 高（全图嵌入训练与推理，OpTC 单机耗时 81–443 min，内存 6.3–58.3 GB，受概念漂移影响） | 极低（Elasticsearch 检索 + 按需局部溯源，同数据集仅需 2 min、2.6 GB，免训练无漂移） |

### 8.2 与调查重构/告警关联系统（[OCR-APT](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/13_ocrapt.md) / [NODLINK](file:///home/antigravity/florentinelemming000/PIDSMaker/notes/papers/08_nodlink.md) 等）的脉络对照
- **与 NODLINK（在线细粒度攻击调查）的对照**：NODLINK 聚焦在不丢失细粒度节点信息的前提下，通过在线 Steiner 树近似与内存缓存解决全图攻击调查的吞吐瓶颈，擅长**单次连续因果图内的实时子图聚合**；但当攻击者通过 OS 重启或计划任务/WMI/服务等持久化手段**物理切断系统调用因果链**时，传统基于图连通性的在线调查系统会退化为多个孤立碎片。CPD 的 **Pseudo-Edge** 与 **Expert-Guided Edge** 恰好补齐了“跨重启逻辑断链”与“缺失 IPC 日志（ALPC/cgroup）导致的系统断链”两大盲区。
- **与 OCR-APT（攻击图精炼/溯源重构）的对照**：OCR-APT 类重构系统致力于从海量告警与庞杂溯源图中剥离背景噪声、重构可读的高层攻击故事（Attack Story），核心挑战在于依赖爆炸与阶段碎片化。CPD 将调查重构拆分为“极简原子图（PAG，用于快速展示持久化核心证据）”与“按需扩展依赖图（DG，仅在 Stage 3 后台用于杀伤链上下文校验）”两层视图——既避免了直接向分析师展示冗长依赖图，又保证了跨阶段上下文验证的充分性。

### 8.3 “垂直聚焦高价值威胁阶段”与“端到端通用异常检测”两条路线的互补性
1. **为何两条路线不可互相替代**：
   - **端到端通用异常检测（KAIROS/FLASH/MAGIC/ORTHRUS）**的优势在于**广度与未知威胁捕获**（覆盖初始入侵、零日漏洞利用、异常数据渗出等无固定签名的行为），但在面对“借合法系统机制实现跨重启潜伏”的持久化行为时，因缺乏强领域先验而极易陷入“要么高误报、要么漏执行”的困境。
   - **垂直阶段专用检测器（如 CPD 聚焦 Persistence，以及论文 Section VIII 提及的 Hopper/Euler 聚焦 Lateral Movement、UNVEIL 聚焦 Ransomware）**的优势在于**深度、极低延迟、免训练与强可解释性**，但天生无法覆盖不依赖该阶段的短平快攻击或全新未知技术。
2. **下一代企业级 PIDS 的融合架构启示**：
   - **并行协作与双向增强**：在纵深防御体系中，可将 **CPD 作为轻量级前哨/语义插件** 与通用 PIDS 协同部署——① **CPD 赋能通用 PIDS**：CPD 产出的跨重启 Pseudo-Edge 与免 IPC 的 Expert-Guided Edge 可直接注入通用 PIDS 或重构系统（如 KAIROS/NODLINK/OCR-APT）的底层溯源图中，帮助它们缝合被重启打断的长期 APT 杀伤链；② **通用 PIDS 补位 CPD 盲区**：通用异常检测器可捕获 CPD 规则库未覆盖的新型持久化、无网络回连的本地持久化或内存驻留异常，并将其异常节点作为高置信度上下文信号反哺至 CPD Stage 3 的威胁排序中，从而形成“**垂直阶段精准锚定 + 通用异常兜底未知 + 跨重启统一溯源**”的闭环架构。
