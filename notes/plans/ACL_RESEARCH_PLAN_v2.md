# 顶会科研执行计划 V2（经红队审稿全面重构加固版 —— ACL 主投 / 兼顾安全与 ML 交叉审稿）

- **修订后英文标题**：*Beyond Binary Names: Compositional Entity Role Grammar and Sensitivity-Preserving Distillation for Cross-Platform Provenance Representation*
- **修订后中文标题**：超越二进制名称：面向跨平台溯源图表示的组合实体角色语法与敏感度保持蒸馏
- **目标会议与篇幅定位**：
  - **主投会议**：**ACL Main Conference**（8 页正文 + Limitations + Ethics + Appendix）
  - **黄金篇幅聚焦（解决 V1 叙事过载）**：**88% 正文篇幅深耕核心表征主线**（三模态统一实体角色语法 `EntitySRL` + 全链路一致角色门控池化 + 图行为引导与槽位敏感度保持蒸馏 `COMPASS` + 内外禀与自适应对抗评测）；**12% 正文篇幅（Section 6）作为下游价值验证**展示结构化脱敏槽位在告警子图研判与抗闭合标签 Prompt 注入中的直接收益。

---

## 0. V1 $\to$ V2 红队审稿意见逐条吸收对照表（Revision Changelog）

| V1 审稿指出的致命/重要缺陷 | V2 核心重构与落地对策 |
| :--- | :--- |
| **[致命 1] 数据错位**：`CADETS_E3`/`CLEARSCOPE` 进程无命令行参数，`optc_h501/h201` 超 93% 恶意实体为 `netflow`，`carbanakv2` 54% 为无参数进程，仅讲命令行导致因果错配。 | 1. 将 `CmdSRL` 升级为**三模态统一实体微语法 `EntitySRL`**，为 `PROC`、`FILE`、`SOCK` 定义同构 5 元角色槽位（使无参数随机名木马 `None vUgefal`、异常目录文件与可疑端口流均获益）；<br>2. 实验主表显式按 **Group I（Command/Script-Rich）** 与 **Group II（Bare-Entity / Netflow-Dominant）** 分组汇报并做分层切片归因。 |
| **[致命 2] 规则自证循环与良性运维误报**：手工 12 原语 + 手工反事实推远既是规则循环论证，又会把合法 `Temp\*.exe` 安装包与 GPO `powershell -WindowStyle Hidden` 静态推远造成高 FP。 | 1. **废除基于人工黑名单的“静态恶意推远”**！主监督改为**图行为驱动的连续软对比（Behavior-Guided Intra-Role Soft-SupCon）**——同 `HEAD_ROLE` 实体按真实图行为签名余弦相似度拉近/推远；<br>2. 将合成最小编辑重构为**无偏槽位敏感度正则（Bi-Lipschitz Slot-Sensitivity Regularization）**：仅要求任意槽位改变时表征不发生“前缀淹没坍缩”（位移 $\ge \delta$），至于某组合是否异常完全交由下游图检测器结合目标环境上下文判定；<br>3. 增设 **Hold-Out 未知原语/外部语料（LOLBAS/GTFOBins/Atomic Red Team）** 与 **Benign-Admin 良性运维误报压力测试**。 |
| **[致命 3] 推理池化路径断层**：`pretrain_common.py:493`、`pretrain_spider.py:346` 与 `feat_inference_pretrained.py:1698` 均绕过模型池化层硬编码均匀 `Mean Pooling`。 | 1. 利用输入序列中的 `[SLOT_1]..[SLOT_5]` 分隔符在模型内部通过向量化 `cumsum` 自动恢复每个 token 的槽位归属，无需破坏现有 `(input_ids, attention_mask)` 调用签名；<br>2. 将 `ProvenanceGNNDistill.mean_pool` 升级为统一入口 `pool_embeddings()`（内置 `RoleGatedSlotPooling`），强制**学生训练、EMA 教师、kNN 验证、下游特征提取 4 条路径 100% 走同一门控池化空间**，且敏感度/等价损失直接作用在 `pool_embeddings()` 输出上。 |
| **[致命 4] `CiteProv` 平凡 100% 精确率、缺时间戳与叙事过载** | 1. 砍重降维为 Section 6 下游应用研究；修复 `ocrapt_subgraph.py:135` 保留边时间戳 `t` 与边 ID；<br>2. 用**脱敏句柄替换（Placeholder De-lexicalization，`[LITERAL_ARG_#i]`）**替代脆弱的 XML 标签隔离，从信息流上根绝闭合标签越狱（Tag-Breakout）；<br>3. 废除单看删除后精确率的平凡指标，依托仓库现成 `Orthrus` 真值节点/边同时汇报 **Grounded Entity Precision / Recall / F1、Claim Retention Rate 与 NLI 蕴含忠实度**。 |
| **[重要 1] 预训练语料泄露**（`pretrained.yml:43` 含 `CLEARSCOPE_E3`, `optc_h201`） | 确立严格的 **Pretrain-Eval Disjoint Split**：将全部 10 个评测集彻底移出预训练语料池，预训练仅使用不相交语料（`PROVENANCE_BENIGN, TRACE_E3, TRACE_E5, CADETS_E5`），对 `SPIDER-Orig/Clean` 与 `COMPASS` 统一重训公平对比。 |
| **[重要 2] `P×K` 类爆炸与 `max_seq_len=60` 截断尾部槽位** | 1. `P×K` 采样保持按 ~50 个粗粒度 `HEAD_ROLE` 分组，改为**批内连续行为软掩码**；<br>2. `max_seq_len` 扩至 `128`，实施**分槽位 Token 配额预算**（优先保底 `R1, R2, R3, R5`，仅对超长 `R4` 截断），并采用**“先提取混淆熵 `R5`、再执行 `substitution.py` 动态值归一化”**流水线防止唯一标签爆炸。 |
| **[重要 3–5] HF 基线未就绪、缺关键消融、算力低估、定理过度包装、V1 对抗过弱** | 1. 在 `hf_pretrained.py` 接入 `AutoModel` 支持 `CodeBERT-base` / `RoBERTa-base`；<br>2. 消融梯子补齐 **`SPIDER-Clean + Full-Label (Flat BPE)`** 与 **`EntitySRL-Symbolic (No Neural Distill)`**；<br>3. 理论部分降格为平实的 **Proposition + 预训练期实测 FDR 坍缩轨迹曲线**；<br>4. V1 重命名攻击拆为 **V1-a（同目录重命名）** 与 **V1-b（系统目录原地 LotL + 良性参数填充）**；<br>5. 裁剪正交实验矩阵至单张 RTX 4090 **约 36–45 GPU 小时（1.5–2 天）** 可实测跑完的务实规模。 |

---

## 1. 核心问题诊断与真实数据分层画像（Empirical Grounding）

基于只读探针在 162 组官方评测日志与 `ground_truth/orthrus/` 全部真实战役真值实体上的审计，跨平台溯源实体呈现显著的**模态与参数密度异质性**，这也是前人方法顾此失彼的根源：

1. **两类真实攻击实体分布形态**：
   - **Group I —— 命令与脚本密集型战役（Command & Script-Rich）**：如 `carbanakv2_edr`（含 1,120 个带复杂脚本路径/参数的 `wscript/cmd/powershell` 恶意进程及 1,333 个无参数进程）、`atlasv2_edr`、`THEIA_E3/E5`、`FIVEDIRECTIONS_E3/E5`。痛点在于**前缀主导与同类监督坍缩**：Word2Vec `decline_rate=30`（[`feat_inference_word2vec.py:8-15`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/featurization/feat_inference_methods/feat_inference_word2vec.py#L8-L15)）将 72.5%–86.3% 权重赋给良性前缀，而 SPIDER 粗类 `SupCon` 强行将同一解释器下的异质行为拉向单点。
   - **Group II —— 裸进程、文件与网络流主导型战役（Bare-Entity & Netflow-Dominant）**：如 `CADETS_E3`（41 个恶意进程全为 `None nginx` / `None vUgefal` 裸名，另含 `/tmp/pEja72mA` 等随机名文件与外连流）、`CLEARSCOPE_E3/E5`（97% 恶意实体为 `file`）、`optc_h501`（700/749 恶意实体为 `netflow`，伴随 23 个关键恶意宿主进程与 26 个文件）。痛点在于**跨平台词法解析崩溃与端点表征失真**：原版 SPIDER 将 258 个 `'None <cmd>'` Unix 进程解析为字面量 `'None'`，将 864 个 Windows `.exe` 恶意进程（如 `'Temp\ctfhost2.exe'`）硬编码归入 `'win_system'`（[`entity_classes.py:213-214`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/entity_classes.py#L213-L214)），污染了边级检测器 `(x_src, x_dst)` 的源进程表征，导致 `VELOX + SPIDER` 在 `optc_h501` 上从 `ADP = 0.806` 崩塌至 `0.029`（`AUC = 0.4484`）。

2. **实证命题（Proposition 1：前缀稀释与粗类碰撞坍缩，替代过度包装的定理）**：
   - 在长度 $L = L_{\text{pre}} + L_{\text{mod}}$（$L_{\text{mod}} \ll L_{\text{pre}}$）的扁平序列上，均匀池化对修饰语变化的敏感度受限于 $\mathcal{O}(L_{\text{mod}}/L)$；同时以粗功能类 $c_{\text{head}}$ 为正样本的 `SupCon` 随训练推进单调压缩同宿主内不同行为簇的类间余弦距离（我们将在 `SPIDER-Clean` 预训练全过程中实测绘制同 `HEAD_ROLE` 下高/低行为相似度样本对的余弦距离收敛坍缩曲线作为直接视觉证据）。

---

## 2. `COMPASS` 方法论详细设计（Methodology）

```mermaid
flowchart LR
    subgraph M1["模块 A: EntitySRL 三模态统一 5 元角色语法"]
        Raw["原始实体标签<br/>PROC / FILE / SOCK"] --> Lex["跨 OS 词法规范化<br/>(去 None / 引号词法器 / 大小写无关)"]
        Lex --> Ent["提取混淆特征 R5 后<br/>再做动态值替换防标签爆炸"]
        Ent --> Quota["分槽位配额序列化 (max_len=128)<br/>[SLOT_1] HEAD_ROLE .. [SLOT_5] OBFUSC"]
    end

    subgraph M2["模块 B: 全链路一致门控与行为引导蒸馏"]
        Quota --> T5["T5-Mini/Tiny 编码器 +<br/>内置分隔符感知的 RoleGatedSlotPooling"]
        GraphSig["GNN + 对数频次行为签名教师"] <-->|"批内连续行为软对比 + SCE 蒸馏"| T5
        BiLip["无偏槽位编辑 T_edit / 语法等价 T_syn"] -.->|"双 Lipschitz 敏感度与不变性正则"| T5
    end

    subgraph M3["Section 6 下游应用: De-lex CiteProv 研判"]
        T5 -->|"统一 pool_embeddings()"| PIDS["下游检测器<br/>(VELOX / ORTHRUS / MAGIC)"]
        PIDS -->|"带时间戳异常子图"| Delex["不可信字面量脱敏句柄化<br/>([LITERAL_ARG_#i])"]
        Delex --> Cite["边 ID 引用生成 + 因果校验回填"]
    end
```

### 2.1 模块 A：三模态统一 5 元实体语义角色语法（`EntitySRL`）

修复全部跨平台词法缺陷（剥离数据库空字段 `None` 伪前缀、Win32/POSIX 引号感知切分、大小写无关路径/注册表匹配、清除 `PROC_CATEGORIES` 重复键、废除 `.exe -> win_system` 兜底），并将**全部三类系统实体**映射到同构的 5 元角色槽位 $(R_1, \dots, R_5)$：

| 槽位编号与定界符 | Token 配额预算 | `subject` (`[PROC]`) 语义定义 | `file` (`[FILE]`) 语义定义 | `netflow` (`[SOCK]`) 语义定义 |
| :--- | :---: | :--- | :--- | :--- |
| **`R1` `[SLOT_1]`**<br>`HEAD_ROLE`<br>（核心功能身份） | $\le 6$ | 可执行体功能角色（`shell`, `scripting`, `webserver`, `office`, `sys_daemon`, `untrusted_exec` 等 ~35 类） | 文件/注册表客体角色（`shared_lib`, `script_file`, `sys_config`, `cred_store`, `doc_file`, `archive`, `reg_autorun`, `raw_blob`） | 协议/服务端口角色（`http_s`, `remote_admin`, `auth_dir`, `smb_share`, `dns_ntp`, `registered_svc`, `ephemeral_port`） |
| **`R2` `[SLOT_2]`**<br>`TRUST_ZONE`<br>（权限/拓扑信任域） | $\le 6$ | 驻留路径可变性域（`OS_IMMUTABLE_SYS`, `APP_INSTALL`, `USER_WRITABLE_TMP`, `PERSIST_STARTUP`, `WEB_ROOT`, `NO_PATH`） | 目标路径信任域（同左，精准捕获 `/tmp/*`, `AppData\Local\Temp\*`, `AppData\Roaming\*`, `/etc/cron*`） | 网络拓扑边界域（`LOOPBACK`, `RFC1918_LAN`, `MULTICAST_LINK`, `PUBLIC_WAN`, `LAN_TO_WAN_CROSS`） |
| **`R3` `[SLOT_3]`**<br>`MODIFIER_INTENT`<br>（结构与行为修饰） | $\le 20$ | **组合语法结构修饰原语**（`INLINE_CMD`, `ENCODED_STREAM`, `HIDDEN_NONINTERACT`, `NET_IO_ARG`, `PIPE_REDIRECT`, `SENSITIVE_PATH_ARG`；无参数时显式置 `[BARE_PROC]`） | **路径结构异常修饰**（`DOUBLE_EXT` 如 `.doc.exe`, `EXT_ZONE_MISMATCH` 如临时/文档目录可执行脚本, `HIDDEN_DOTFILE`） | **会话方向与绑定模式**（`CLIENT_TO_STD_PORT`, `EPH_TO_EPH_PEER`, `NONSTD_HIGH_PORT_WEB`） |
| **`R4` `[SLOT_4]`**<br>`TARGET_LEXEME`<br>（归一化子词载荷） | $\le 84$<br>（动态裁剪） | **先算 `R5` 再经 `substitution.py` 归一化动态 PID/GUID/时间戳**后的二进制名与目标参数 BPE 子词 | 归一化后的关键目录名与文件名词干 BPE 子词 | 归一化后的子网前缀类别与服务子词 |
| **`R5` `[SLOT_5]`**<br>`OBFUSC_PROFILE`<br>（信息熵与随机度） | $\le 6$ | **归一化前原始字符串**的 Shannon 熵分桶、字符类型跳变率（直接命中 `None vUgefal`!）与编码块长度桶 | 原始文件名的随机性跳变率与熵等级（直接命中 `/tmp/pEja72mA`!） | 端口与地址分布稀有度标记 |

- **工程关键收益**：
  1. **零静默截断**：总 `max_seq_len = 128`，由于 $6+6+20+6 = 38 \ll 128$，决定安全语义的 `R1, R2, R3, R5` **永远不会被截断**，超长命令行仅在 `R4` 内部截断；
  2. **抑制唯一标签膨胀**：因 `R5` 在 `Substitutor` 替换前提取完毕，`R4` 可开启完整 `hash, guid, random, timestamp, number` 替换，使 `feat_inference_pretrained.py:1640` 的唯一标签去重率保持与原版相当，避免全图特征化耗时恶化！

---

### 2.2 模块 B：全链路一致角色门控池化与图行为引导敏感度保持蒸馏

#### 1. 消除推理断层：内置分隔符感知的统一 `pool_embeddings(input_ids, attention_mask)`
- 在 `ProvenanceGNNDistill`（[`gnn_distill.py`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/models/gnn_distill.py)）内部，通过检测 `input_ids` 中 5 个特殊定界符 `[SLOT_1]..[SLOT_5]` 的位置，用纯张量操作自动生成每个位置的槽位索引 `slot_idx` $\in \{1..5\}$，无需修改外部数据加载器签名：
  $$\mathbf{s}_k = \frac{\sum_{t=1}^L \mathbb{I}[\text{slot}_t = k] m_t \mathbf{h}_t}{\max\!\big(1, \sum_{t=1}^L \mathbb{I}[\text{slot}_t = k] m_t\big)}, \quad \boldsymbol{\alpha} = \text{Softmax}\!\big(\mathbf{W}_2 \tanh(\mathbf{W}_1 [\mathbf{s}_1 \| \dots \| \mathbf{s}_5])\big), \quad \mathbf{z} = \text{Norm}\!\left(\sum_{k=1}^5 \alpha_k \mathbf{s}_k\right)$$
- **四路强制统一**：将学生训练前向、`ema_teacher` 邻居编码（[`pretrain_spider.py:346`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/pretrain/pretrain_spider.py#L346)）、预训练期 kNN 验证（[`pretrain_common.py:493`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/pretrain/pretrain_common.py#L493)）以及下游推理特征提取（[`feat_inference_pretrained.py:152,1698`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/featurization/feat_inference_methods/feat_inference_pretrained.py#L1698)）**全部统一调用 `model.pool_embeddings(input_ids, attention_mask)`**，彻底根除训练与推理表征空间错位。

#### 2. 图行为驱动的批内连续软对比（解决 `P×K` 类爆炸与规则自证循环）
- **保留粗类 `P×K` 均衡采样**：仍按 ~50 个粗粒度 `R1 (HEAD_ROLE)` 构建 `P×K` 批次，避免稀有组合类被重复复制 100 次。
- **教师端对数频次行为签名与连续软亲和矩阵**：
  - 将 [`behavior_signatures.py`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/behavior_signatures.py) 的二值集合升级为对数计数向量 $\tilde{v}_{i,l} = \log(1 + \text{count}_{i,l})$；
  - 对批内任意两样本 $(i, j)$，定义行为引导亲和权重 $W_{ij}$：当 $c_i \neq c_j$（不同 `HEAD_ROLE`）时 $W_{ij} = 0$；当 $c_i = c_j$（**同一 `HEAD_ROLE`，例如同为 `powershell` 或同为 `wscript`**）时，使用其真实图行为签名的余弦相似度 $S_{\text{beh}}(i,j) = \cos(\tilde{\mathbf{v}}_i, \tilde{\mathbf{v}}_j)$ 作为软正样本权重（当 $S_{\text{beh}}(i,j) < \tau_{\text{neg}}$ 时自动作为**同角色异行为的真实图驱动硬负样本**推远！）：
    $$\mathcal{L}_{\text{Beh-SoftSupCon}} = -\frac{1}{B}\sum_{i=1}^B \frac{1}{\sum_{j \neq i} W_{ij}^+} \sum_{j \neq i} W_{ij}^+ \log \frac{\exp(\mathbf{p}_i^\top \mathbf{p}_j / \tau)}{\sum_{k \neq i} \exp(\mathbf{p}_i^\top \mathbf{p}_k / \tau)}, \quad W_{ij}^+ = \mathbb{I}[c_i = c_j] \cdot \max(0, S_{\text{beh}}(i,j) - \tau_{\text{neg}})$$
  - **为什么不误报合法运维脚本？** 合法 GPO `powershell -WindowStyle Hidden` 与合法 `Temp\setup.exe` 在良性训练图中各自形成紧凑、可区分的行为子簇，不会被一刀切推成孤立异常点，同时又不会与交互式 `powershell` 坍缩成同一个点，让下游无监督图检测器能够精准刻画“哪种修饰槽位配哪种图交互才是正常的”。

#### 3. 双 Lipschitz 组合敏感度与语法等价正则（直接作用于下游使用的 `pool_embeddings` 空间 $\mathbf{z}$）
- **无黑名单偏向的通用槽位编辑算子 $\mathcal{T}_{\text{edit}}$**：随机替换良性样本的任意非空功能槽位 $R_k \to R_k'$（如随机切换 `TRUST_ZONE`、增删 `MODIFIER_INTENT` 或改变 `OBFUSC_PROFILE` 等级——**不绑定任何特定攻击签名**），施加敏感度下界铰链损失，防止长前缀吞没槽位变化：
  $$\mathcal{L}_{\text{Sens}} = \max\!\big(0, \; m_{\text{edit}} - \|\mathbf{z}(x) - \mathbf{z}(\mathcal{T}_{\text{edit}}(x))\|_2\big)$$
- **语法等价算子 $\mathcal{T}_{\text{syn}}$**：对参数乱序重排、大小写变换、开关长短别名替换（`-EncodedCommand` $\leftrightarrow$ `-enc`）施加不变性拉近损失：
  $$\mathcal{L}_{\text{Equiv}} = \|\mathbf{z}(x) - \mathbf{z}(\mathcal{T}_{\text{syn}}(x))\|_2^2$$
- **总训练目标**：$\mathcal{L} = \lambda_{\text{sup}}\mathcal{L}_{\text{Beh-SoftSupCon}} + \lambda_{\text{dist}}\mathcal{L}_{\text{SCE}}(\text{Proj}(\mathbf{z}), \text{sg}(\mathbf{p}_{\text{tea}})) + \lambda_{\text{sens}}\mathcal{L}_{\text{Sens}} + \lambda_{\text{eq}}\mathcal{L}_{\text{Equiv}}$。

---

### 2.3 Section 6 下游应用：脱敏句柄化与证据约束子图研判（`De-lex CiteProv`）

作为紧凑的 1 页下游价值验证（扩展 [`ocrapt_subgraph.py`](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/triage/tracing_methods/ocrapt_subgraph.py)）：
1. **补齐边时间戳与 IDF 枢纽降噪**：在 `ocrapt_subgraph.py:135` 保留每条异常子图边的精确时间戳 `timestamp` 与唯一边编号 `E#1..E#m`，过滤高 IDF 系统共享库节点。
2. **脱敏句柄替换（Placeholder De-lexicalization —— 彻底免疫闭合标签 Prompt 注入）**：将所有攻击者可控的原始自由文本（`R4` 字面量、未知命令行字符串、文件路径名）抽离至本地键值表，在送入 LLM 的序列中仅保留 `EntitySRL` 受控枚举槽位（`R1, R2, R3, R5`）与无语义句柄 `[ARG_HANDLE_#k]`。**LLM 全程在物理上接触不到攻击者注入的任何自然语言越狱指令**；生成结束后再由确定性代码将 `[ARG_HANDLE_#k]` 回填为真实取证字符串。
3. **非平凡双维事实性校验**：校验器核查引用边 `E#id` 存在性、节点一致性与时间戳偏序后，**同时评测精确率与完整性**（绝不用删光断言换取虚假的 100% 精确率）。

---

## 3. 代码库精确修改清单（Codebase Modification Map）

| 模块 | 目标文件 | 具体改动内容 |
| :--- | :--- | :--- |
| **纯净修复基线 (`SPIDER-Clean`)** | [canonical_tokens.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/canonical_tokens.py)<br>[entity_classes.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/entity_classes.py) | 消除 3 处重复字典键；增设 `clean_parsing` 修复 `'None <cmd>'`、Win32 引号路径、大小写目录匹配及 `.exe -> win_system` 兜底。 |
| **三模态语法 (`EntitySRL`)** | `pidsmaker/pretrained/data/entity_srl.py`（新增）<br>[tokenizer_bpe.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/tokenizer_bpe.py)（扩展） | 实现 `PROC/FILE/SOCK` 统一 5 元槽位解析、先算熵 `R5` 后 `Substitutor` 归一化、128 长度分槽位 Token 配额预算及 `mode="entity_srl"`。 |
| **统一门控池化与软对比蒸馏** | [gnn_distill.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/models/gnn_distill.py)<br>[spider.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/models/spider.py)<br>[pretrain_spider.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/pretrain/pretrain_spider.py)<br>[pretrain_common.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/pretrain/pretrain_common.py)<br>[feat_inference_pretrained.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/featurization/feat_inference_methods/feat_inference_pretrained.py)<br>[behavior_signatures.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/data/behavior_signatures.py) | 在 `ProvenanceGNNDistill` 实现定界符自感知 `RoleGatedSlotPooling` 并接管 4 条训练/验证/推理路径；在 `behavior_signatures.py` 支持对数频次签名；在 `pretrain_spider.py` 实现 $\mathcal{L}_{\text{Beh-SoftSupCon}} + \mathcal{L}_{\text{Sens}} + \mathcal{L}_{\text{Equiv}}$。 |
| **HF 编码器基线补齐 & 对抗扩展** | [hf_pretrained.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/pretrained/models/hf_pretrained.py)<br>[feat_inference_pretrained.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/featurization/feat_inference_methods/feat_inference_pretrained.py) | 在 `hf_pretrained.py` 增加 `AutoModel` 双向编码器分支以支持 `microsoft/codebert-base` 与 `roberta-base`；扩展 `_apply_rename_attack` 支持 V1-a / V1-b / V2 / V3 对抗变换。 |
| **脱敏研判应用 (`De-lex CiteProv`)** | [ocrapt_subgraph.py](file:///home/antigravity/florentinelemming000/PIDSMaker/pidsmaker/triage/tracing_methods/ocrapt_subgraph.py)<br>`pidsmaker/triage/tracing_methods/citeprov_triage.py`（新增） | 补回边时间戳；实现字面量句柄脱敏、OpenAI-compatible / `vLLM` 引用生成与双维事实性评测。 |

---

## 4. 严谨且算力可控的实验设计（RQ1 – RQ4, 单卡 4090 ~40 GPU 小时可完成）

### 4.1 零泄露预训练与分层评测铁律
- **Strict Pretrain-Eval Disjoint Split**：彻底修改 [`pretrained.yml:43`](file:///home/antigravity/florentinelemming000/PIDSMaker/config/pretrained/pretrained.yml#L43)，预训练仅使用**与评测集完全不相交**的语料 `PROVENANCE_BENIGN, TRACE_E3, TRACE_E5, CADETS_E5`（对 `SPIDER-Orig`、`SPIDER-Clean`、`COMPASS` 用同一不相交语料池重训，杜绝 `CLEARSCOPE_E3` 与 `optc_h201` 重叠泄露）。
- **框架纯净度**：全部开启 `training_split: train`、`fix_buggy_graph_reindexer: True`、`fix_buggy_orthrus_TGN: True`，使用 `Orthrus` 精细真值标签，5 随机种子汇报 `mean ± std`。
- **透明分层报告**：
  - *Group I（Command & Script-Rich）*：`carbanakv2_edr`, `atlasv2_edr`, `THEIA_E3`, `THEIA_E5`
  - *Group II（Bare-Entity & Netflow-Dominant）*：`CADETS_E3`, `CLEARSCOPE_E3`, `CLEARSCOPE_E5`, `optc_h051`, `optc_h201`, `optc_h501`
  - 额外在 `carbanakv2_edr` 与 `OpTC` 上单列 **“有参数恶意实体 vs. 无参数裸恶意实体” 分层召回切片**，诚实界定静态文本表征的能力边界。

### 4.2 四大核心实验（RQ1 – RQ4）

1. **RQ1：跨平台端到端检测性能与跨 OS 零样本迁移（正交裁剪算力矩阵）**
   - *全基线横向主表（在快速检测器 `VELOX` 上跑满 10 个评测集 × 8 种特征 × 5 种子）*：对比 `Only-Type`、`Word2Vec`、`FastText`、`CodeBERT-base (125M)`、`GPT-2 (124M)`、`SPIDER-Orig`、**`SPIDER-Clean`**、**`COMPASS (<8M)`**。
   - *跨宿主检测器普适性表（核心 4 特征 × 3 检测器 `VELOX / ORTHRUS / MAGIC` × 6 代表集 [3 Unix + 3 Windows] × 5 种子）*。
   - *Strict Cross-OS Zero-Shot 迁移实验*：仅在纯 Unix 语料预训练 $\to$ 零样本直接提取全部 5 个 Windows 数据集特征评测（以及反向 Windows $\to$ Unix）。
   - *核心指标*：`AP`, `ADP`, `AUROC` + 固定 SOC 告警预算下的 `Recall@50`, `Precision@50`。

2. **RQ2：ACL 内禀组合泛化探针、未知原语留出测试与决定性消融（Intrinsic Probing & Ablations）**
   - **外部独立语料探针 `EntityIntent-Probe`**：融合 **LOLBAS / GTFOBins / Atomic Red Team** 真实攻击命令与企业正常运维脚本（杜绝用自建词典自考），划分为 *Seen-Modifier* 与 **Hold-Out Unseen-Tool / Unseen-Modifier（训练期彻底屏蔽 30% 修饰原语类别）** 两档，测量同 `HEAD_ROLE` 下的类间分离度（FDR）、线性探针 AUROC、语法等价变形余弦一致性 $\cos(f(x), f(x^{\text{syn}}))$，以及预训练期坍缩轨迹对比图。
   - **8 级决定性消融梯子（在 2 Group-I + 2 Group-II 代表集上跑 5 种子）**：
     1. `SPIDER-Orig`
     2. `SPIDER-Clean`（仅修词法/分类 Bug）
     3. **`SPIDER-Clean + Full-Label (Flat BPE, len=128)`**（*新增关键对照*：保留完整命令行但不拆分 5 元槽位，证明语法角色结构的必要性）
     4. **`EntitySRL-Symbolic (Multi-Hot/TF-IDF, No T5)`**（*新增关键对照*：仅用手工槽位符号特征，证明神经行为蒸馏的必要性）
     5. `+ EntitySRL (Mean Pool)`
     6. `+ RoleGatedSlotPooling`（四路统一门控）
     7. `+ Beh-SoftSupCon & LogFreq-Sig`（图行为软对比）
     8. **`COMPASS (Full: + L_Sens + L_Equiv)`**

3. **RQ3：自适应语义规避与良性运维误报压力测试（Security & Robustness）**
   - **两级重命名与填充规避**：
     - *V1-a（非常规目录重命名，如 `/tmp/XIM -> /tmp/nginx`）*：检验 `R2 [TRUST_ZONE]` 防御力；
     - *V1-b（系统可信目录原地 LotL + V2 良性冗余开关填充 5–20 个参数 + V3 参数别名混淆）*：强制令 `R2 = OS_IMMUTABLE_SYS`，专门检验 `R3 + R5 + RoleGatedSlotPooling` 在信任域完全失效时的独立抗稀释能力！
   - **Benign-Admin 良性运维误报压力测试**：在测试集中专门切片统计合法 `Temp\*.exe` 安装进程与带 `-NoProfile / -NonInteractive / -c` 良性运维脚本的误报率（FPR），验证图行为软对比不会引发运维误报爆炸。
   - **系统开销全貌**：同时报告单节点编码延迟、**全图唯一标签膨胀比**以及 `THEIA_E5` / `optc_h201` 端到端特征化总耗时与峰值内存。

4. **RQ4（Section 6 应用研究）：`De-lex CiteProv` 告警研判完整性与抗越狱注入评测**
   - 在代表性战役告警子图上对比 `OCR-APT 裸文本拼接`、`XML 标签隔离` 与 **`De-lex CiteProv`（脱敏句柄化 + 因果校验）**：
   - **非平凡综合指标**：① 基于 `Orthrus` 子图真值的 **Grounded Entity Precision / Recall / F1**；② **Claim Retention Rate**（校验后保留的有效攻击步骤比例，防止删光断言刷精确率）；③ **NLI 语义蕴含忠实度**；④ **自适应闭合标签越狱（Tag-Breakout Prompt Injection）攻击成功率 ASR**（目标：`De-lex CiteProv` 恒为 `0.0%`）。

---

## 5. 云端 CPU 与 GPU 实验服务器分段执行清单

1. **Phase 1（当前云端 CPU，立即可启动）**：
   - 构建多平台回归测试夹具 `tests/fixtures/entity_srl_multios_fixture.json`（涵盖 `ground_truth/orthrus/` 全部 16 个战役的 8,480 条真实 Unix/Windows/Android 标签 + 外部 LOLBAS/GTFOBins 样本 + 企业良性带参运维命令，彻底弥补本地 `clearscope_e3_sample` 无 Windows/带参命令的不足）；
   - 实现 `SPIDER-Clean` 修复开关与 `entity_srl.py`（三模态 5 元角色语法 + 先算熵后替换 + 128 配额预算），通过 100% 单元测试与蜕变测试（参数乱序不变性、空字段不变性、零截断验证）。
2. **Phase 2（当前云端 CPU）**：
   - 实现内置定界符感知的统一 `RoleGatedSlotPooling`（贯通 4 条训练/推理代码路径）、对数频次签名与 $\mathcal{L}_{\text{Beh-SoftSupCon}} + \mathcal{L}_{\text{Sens}} + \mathcal{L}_{\text{Equiv}}$；
   - 补齐 `hf_pretrained.py` 的 `CodeBERT/RoBERTa` 接口、扩展 V1-a/V1-b/V2/V3 对抗测试与 `citeprov_triage.py` 脱敏句柄研判器；
   - 在 `clearscope_e3_sample` 与合成多模态微型图上跑通端到端 CPU 冒烟闭环并推送至 GitHub。
3. **Phase 3（你的 GPU 服务器，单卡 4090 约 1.5–2 天批处理）**：
   - 运行一键断点续跑脚本 `scripts/experiments/run_compass_v2_suite.sh`（严格执行 Disjoint 预训练 + 正交裁剪后的 RQ1–RQ4 实验矩阵），将轻量 JSON/CSV 结果推回 GitHub。
4. **Phase 4（当前云端 CPU）**：
   - 汇总实验数据生成全部 LaTeX 表格、坍缩轨迹图与门控归因热力图，按 ACL 8 页正文规范完成论文成稿（含显式界定无参数内存注入边界的 Limitations 章节）。
