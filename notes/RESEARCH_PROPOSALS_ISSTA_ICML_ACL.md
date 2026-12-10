# PIDS 顶会研究点孵化报告（ISSTA / ACL / ICML）

本报告基于本地全部 21 篇 PIDS 核心文献精读报告（`notes/papers/01_*.md` 至 `21_*.md`）、`PIDSMaker` 核心代码逐行审查以及 `empirical_probe/` 下的四组只读实证诊断脚本产出。

---

## 第一阶段：文献综述与代码架构映射

综合 21 篇精读报告，当前 SOTA 溯源入侵检测系统（PIDS）呈现四大共性理论瓶颈，且每一项均精确对应到 `PIDSMaker` 七阶段流水线的具体源码实现中：

| 文献诊断的 SOTA 共性缺陷 | 代表文献锚点 | `PIDSMaker` 具体源码实现与隐蔽退化位置 |
| :--- | :--- | :--- |
| **1. 评测失真、阈值崩溃与静默流水线缺陷（ISSTA 视角）** | `notes/papers/01_pidsmaker.md`、`02_sometimes_simpler_is_better_velox.md`、`18_mitrace_sometimes_less_is_more.md` | ① **张量重索引双重均值 Bug**：`pidsmaker/utils/data_utils.py`（L1264–L1268，`GraphReindexer._reindex_graph`）对同一 `output` 连续两次调用 `scatter(..., reduce="mean")`，在 `config/velox.yml`、`orthrus.yml`、`kairos.yml`、`magic.yml`、`flash.yml`、`rcaid.yml` 中默认 `fix_buggy_graph_reindexer: False`，导致同微批次既作源又作目的的活跃节点特征范数静默翻倍（`2.0x`）；<br>② **TGN 历史邻居静默清零**：`pidsmaker/utils/data_utils.py`（L1643–L1658）在默认 `fix_buggy_orthrus_TGN: False` 时将不在当前 1024 边微批次内的历史时序邻居特征全部置零；<br>③ **阈值校准泄漏与极端脆弱**：`pidsmaker/detection/evaluation_methods/node_evaluation.py`（L101–L105, L176–L185）中 `magic` 直接在测试集 `test_tw_path` 上计算阈值；`evaluation_utils.py`（L210–L235，`get_threshold_per_type`）中 `ocrapt` 偷看 `gt_nids` 真值标签；`flash` 硬编码 `0.53`（L194）；`max_val_loss` 则被单点验证离群值支配；<br>④ **类型失配与诱饵污染**：`node_evaluation.py`（L155, L239）使用 `str(node_id) in train_node_set` 匹配整型图节点 ID 导致 `is_seen` 恒为 `0`；`pidsmaker/mimicry.py`（L242）与 `pidsmaker/utils/labelling.py`（L194）将随机抽样的**良性文件诱饵**写入恶意 Ground Truth 集合 `ground_truth_nids`。 |
| **2. 语义特征抹除、LotL 碰撞与跨平台本体崩溃（ACL 视角）** | `notes/papers/13_ocrapt.md`、`14_spider.md`、`15_cybergfm.md`、`16_provplug.md` | ① **SPIDER 实体本体解析缺陷**：`pidsmaker/pretrained/data/canonical_tokens.py`（L974–L997，`match_proc_category`）与 `entity_classes.py`（L124–L155，`_extract_proc_basename`）直接按空格切分取首词，遇 FreeBSD/Android 缺失路径格式 `'None <cmd>'` 时提取出字面量 `'None'`，遇带空格引号路径时截断失败；更致命的是 `entity_classes.py`（L213–L214，`classify_proc`）硬编码 `if ".exe" in label_str.lower(): return "win_system"`，将未知 Windows 木马全部归为合法系统进程，且 `PROC_CATEGORIES` 存在 3 处重复键静默覆盖（`logd`, `installd`, `msiexec`）；<br>② **命令行载荷抹除与线性衰减**：`PROC_CATEGORIES` 剥离全部命令行参数；Word2Vec 推理 `pidsmaker/featurization/feat_inference_methods/feat_inference_word2vec.py`（L8–L15, L44–L50）按位置线性衰减（`decline_rate=30`）压低尾部攻击参数权重，且 OOV 词静默映射为零向量（L46）。 |
| **3. 超级枢纽垄断、自监督坍缩与上下文稀释规避（ICML 视角）** | `notes/papers/11_rcaid.md`、`17_dupin.md`、`18_mitrace_sometimes_less_is_more.md`、`21_context_distortion_evasion.md` | ① **均值/注意力邻域聚合的可稀释性**：`pidsmaker/encoders/sage.py`、`graph_attention.py` 对 1-hop 邻居做平滑聚合，恶意节点只需附加少量同类型高置信良性 1-hop 边即可淹没攻击信号；而仓库自带对抗评估 `pidsmaker/mimicry.py`（L235–L276）仅随机挑全局文件加边，严重高估防御鲁棒性；<br>② **行为签名集合坍缩**：`pidsmaker/pretrained/data/behavior_signatures.py`（L57–L86）将邻域压缩为无频次、无时序的 `frozenset`，抹平高频扫描与渗出突发特征。 |
| **4. 长期概念漂移与跨重启因果断链（ICML / ISSTA 交叉视角）** | `notes/papers/09_kairos.md`、`19_tumbler.md`、`20_cyber_persistence_threats.md` | `config/kairos.yml`（L44）硬编码 `reset_state_every_day: True` 每 24 小时强制清空 TGN 记忆；全仓库无跨重启伪因果边（Setup $\leftrightarrow$ Execution）缝合模块，亦无增量重训下的表示空间锚点对齐机制。 |

---

## 第二阶段：`empirical_probe/` 实证探针核心量化发现

配套脚本与原始结果文件位于 `empirical_probe/`（`probe_1` 至 `probe_4`）：

1. **162 组官方评测结果（18 个系统 $\times$ 9 个数据集，共 774 组超参配置，`probe_1_results.json`）**：
   - **验证集失明**：**65.1%（504/774）** 的搜索配置与 **66.7%（108/162）** 的最佳运行 `val_score == 0.0`。
   - **双峰阈值崩溃（Bimodal Threshold Collapse）**：
     - *静默漏报端*：**37.7%（61/162）** 的最佳运行排序优异（`AUC >= 0.75` 或 `ADP >= 0.70`），但在校准阈值下 **`Recall < 5%` 甚至 `TP = 0`**（如 `velox_spider` 在 `CLEARSCOPE_E3` 上 `AUC = 0.9121` 却 `TP = 0, F1 = 0.0`；`velox` 在 `optc_h501` 上 `ADP = 0.806` 却 `TP = 0`；`anomal_e` 在 `THEIA_E5` 上 `AUC = 0.9634` 却 `TP = 0`）。
     - *告警洪泛端*：**31.5%（51/162）** 发生误报爆炸（`FP >= 500`，如 `FLASH` 在 `THEIA_E5` 上 `FP = 653,799, TP = 27, F1 = 0.00008`；`MAGIC` 在 `THEIA_E3` 上 `ADP = 1.0` 却伴随 `FP = 186,684, F1 = 0.00117`）。
     - *指标背离幻觉*：**16.0%（26/162）** 出现 `ADP >= 0.75` 但 `F1 < 0.15` 且 `AP < 0.15`。
   - **多随机种子震荡**：**29.6%（48/162）** 调优基线 5 次运行标准差 $\ge 0.15$（如 `orthrus` 在 `clearscope_e3` 上 `0.547 ± 0.395`，`ocrapt` 在 `optc_h051` 上 `0.640 ± 0.443`，`pretrained_velox` 在 `optc_h501` 上 `0.464 ± 0.310`）。
2. **16 个真实 APT 战役（8,480 个 Orthrus Ground-Truth 恶意实体）+ 多版本标签审计（`probe_2_results.json`）**：
   - **标签膨胀失真**：`ThreaTrace` 相比 `Orthrus` 在 `E3-CADETS` 上标签膨胀 **169.2 倍**（12,858 vs. 76，Jaccard `0.00163`），在 `E3-THEIA` 膨胀 **214.9 倍**（25,358 vs. 118），在 `E3-TRACE` 膨胀 **1,947.8 倍**（68,172 vs. 35）。
   - **SPIDER 跨平台语义崩溃铁证**：
     - **258 个** Unix 恶意进程（含 `E3-CADETS` 全部 41 个恶意进程如 `'None nginx'`、`'None vUgefal'`、`'None XIM'`，以及 `CLEARSCOPE_E3` 样本中 **100% [22/22]** 进程）被解析成字面量 `'None'` 并归入通用 `'executable'`；
     - **864 个**真实 Windows 恶意进程（如 `'None "C:\\Users\\admin\\AppData\\Local\\Temp\\ctfhost2.exe"'`、`'None "WINWORD.EXE" /n "...\\MissleAlert.rtf"'`）因 `.exe` 兜底规则被误判为合法系统类 **`'win_system'`**，直接解释了 `velox_spider` 在 `optc_h501` 上从原版 `Velox ADP = 0.806` 崩塌至 **`ADP = 0.029, AUC = 0.4484 (< 0.5!), TP = 0`**；
     - **769 个**多参数恶意命令行（以及 `carbanakv2_edr` 中 1,783 个 `wscript.exe` 与 431 个 `cmd/powershell` LotL 载荷）被剥离全部参数折叠为粗粒度 `[CAT_SCRIPTING]`/`[CAT_SHELL]`；Word2Vec `decline_rate=30` 将 **72.5%–86.3%** 权重赋给良性前缀，尾部恶意载荷仅剩 **27.5%**；`CLEARSCOPE_E3` 时序切分下 **91.4%（449/491）** 测试节点未见、**56.8%（279/491）** 含 OOV token。
3. **`CLEARSCOPE_E3` 样本图（16,290 条事件，725 个节点）张量、拓扑与规避实测（`probe_3_results.json`, `probe_4_results.json`）**：
   - **静默张量损坏**：`GraphReindexer` 默认 Bug 使 **23.28%（233/1,001）** 批次节点实例——其中高达 **79.71%（55/69）的 `subject` 进程节点**——特征范数静默翻倍至 `2.0x`；TGN 默认 Bug 使 **4.58%（48/1,049）** 历史子图节点特征静默清零。
   - **极端枢纽与签名坍缩**：最大节点度 **16,220**（中位数 **3**），**Top-1% 枢纽节点垄断 80.78% 事件边**；给定首尾节点类型后边类型条件熵仅 **0.628 bits**；`BehaviorSignature` 集合化导致突发交互平均被压缩 **78.8×（最高 2,703.3×）**，**98.62% 节点**签名非唯一。
   - **上下文扭曲规避 vs. 朴素模仿实测**：对中等度数（$1 \le \text{deg} \le 50$）的 18 个高分异常实体，原版随机加 10 条边的朴素模仿仅规避 **1/18（5.6%）**（平均损失反从 `1.4316` 升至 `2.1200`）；而复制同类型低损良性节点 $\le 10$ 条 1-hop 边的上下文对齐扭曲使平均异常损失**暴跌 98.5%（`1.4316` $\to$ `0.0213`），规避成功率高达 17/18（94.4%）**！

---

## 第三阶段：4 个顶会级研究点方案

### 研究点一（ISSTA 方向）：面向 PIDS 深度学习流水线的差分蜕变测试与无标签保形阈值校准

1. **拟定标题与目标顶会（ISSTA）**
   - **拟定标题**：*Silent Bugs and Fragile Gates: Differential Metamorphic Testing and Conformal Risk Calibration for Provenance Intrusion Detection Pipelines*
   - **目标顶会与 Framing**：**ISSTA**（AI4Sec 系统软件可靠性、蜕变测试与统计门限修复）。将 PIDS 七阶段流水线作为被测软件系统（SUT），首次通过图不变性蜕变关系（Metamorphic Relations, MRs）自动化检出主流框架中的静默张量损坏、标签泄漏与可执行性违规，并用分布无关保形风险控制（Conformal Risk Control）根治无监督阈值双峰崩溃。
2. **文献空白（Literature Gap）**
   - `01_pidsmaker.md`、`02_sometimes_simpler_is_better_velox.md` 为兼容复现保留了静默实现 Bug 与脆弱的 `max_val_loss`；`18_mitrace_sometimes_less_is_more.md` 使用测试集 Oracle F1 阈值；`13_ocrapt.md` 验证集阈值偷看真值标签；`21_context_distortion_evasion.md`（Meta-Review）指出离线图对抗缺少 OS 可执行性校验。现有工作缺乏面向 PIDS 流水线的自动化蜕变测试准则与有限样本 FPR 上界保证的无标签校准机制。
3. **仓库与数据实证（Empirical Evidence）**
   - `GraphReindexer` 双重 `scatter` 使 `CLEARSCOPE_E3` 中 **79.71%（55/69）进程节点**特征范数静默翻倍；TGN 默认抹零 **4.58%** 历史邻居特征；`node_evaluation.py:155` 因 `str/int` 失配使 `is_seen` 恒为 `0`；`mimicry.py:242` 污染恶意真值集。
   - 162 组官方评测中 **66.7%** `val_score == 0.0`、**37.7%** 高排序分却 `Recall < 5%` 或 `TP = 0`、**31.5%** `FP >= 500`（最高 653,799 FP）。
4. **核心解决方案（Proposed Methodology）**
   - **模块 A（`pidsmaker/testing/metamorphic_suite.py`）**：构建 `ProvCheck` 蜕变测试套件，涵盖 *MR-BatchInvariance*（微批次切分与 ID 置换不变性）、*MR-SplitIsolation*（测试集零泄漏隔离）、*MR-OSRealizability*（主客体权限/方向/时间窗可执行约束与诱饵隔离）、*MR-NullPrefixEquivalence*（缺失字段占位符不变性）。
   - **模块 B（修改 `evaluation_utils.py`, `node_evaluation.py`）**：提出**按实体类型与度数分层的自适应保形推理（Type-Conditional Adaptive Conformal Inference, ACI）**，在纯良性验证流上计算经验非一致性 $p$-value 并在线跟踪漂移，严格绑定每日告警预算 $\alpha$，同时设计无标签验证代理指标替代恒为 `0` 的 `val_score`。
5. **验证实验设计（Evaluation Plan）**
   - **基线**：12 个主机 PIDS 及其原版阈值器（`max_val_loss`, `percentile_90`, `fixed 0.53`, `kmeans`, EVT/POT）。
   - **消融**：逐项修复静默 Bug 前后对比；全局保形 vs. 类型+度数分层保形 vs. 在线 ACI。
   - **核心指标**：检出静默缺陷数、经验误报率校准误差 $|\text{FPR} - \alpha|$、固定预算（$K=10,50,100$）下的 `Recall@K` / `F1` / `MCC` 增益与 5 种子方差降幅。

---

### 研究点二（ACL 方向）：面向跨平台溯源图的命令行组合意图解析与免幻觉证据锚定研判

1. **拟定标题与目标顶会（ACL）**
   - **拟定标题**：*Beyond Binary Names: Compositional Command-Line Intent Representation and Evidence-Grounded Triage for Cross-Platform Provenance*
   - **目标顶会与 Framing**：**ACL**（结构化命令行 DSL 组合语义理解、领域基础模型跨平台泛化与免幻觉推理）。攻克当前溯源表示将复杂命令行退化为“二进制名查表”或“词袋位置衰减”的语言学盲区，解决 LotL 语义碰撞与 LLM 研判幻觉。
2. **文献空白（Literature Gap）**
   - `14_spider.md` 剥离全部命令行参数且依赖脆弱的手工字典，在 Windows `OpTC` 与 LotL 上失灵；`10_flash.md`、`12_orthrus.md`、`02_sometimes_simpler_is_better_velox.md` 用 Word2Vec 线性衰减压制尾部载荷且 OOV 归零；`15_cybergfm.md` 词表绑定主机 ID；`13_ocrapt.md` 与 `16_provplug.md` 直接拼接不可信命令文本，存在 Prompt 注入风险与浅层字符串匹配导致的 `libc.so.6` 幻觉噪声。
3. **仓库与数据实证（Empirical Evidence）**
   - 8,480 个真实 APT 实体审计显示：**258 个** Unix 恶意进程被解析为 `'None'`；**864 个** Windows 恶意进程（如 `Temp\ctfhost2.exe`）被硬编码误判为 `'win_system'`，`PROC_CATEGORIES` 含 3 处重复键覆盖，直接导致 `velox_spider` 在 `optc_h501` 上 `ADP` 从 `0.806` 跌至 **`0.029`（`AUC = 0.4484`, `TP = 0`）**；`carbanakv2_edr` 中 2,214 个 `wscript/cmd/powershell` 恶意实例完全丢失参数语义；Word2Vec `decline_rate=30` 将 **72.5%–86.3%** 权重赋给良性前缀；`CLEARSCOPE_E3` 测试期 **91.4%** 节点未见、**56.8%** 含 OOV 词。
4. **核心解决方案（Proposed Methodology）**
   - **模块 A（重构 `pidsmaker/tokenization/` 与 `canonical_tokens.py`, `entity_classes.py`）**：构建语法感知的 5 元语义角色槽位解析器 `CmdSRL`：`[EXEC_ROLE]` $\oplus$ `[ORIGIN_TRUST]`（路径信任域区分 `System32` 与 `Temp/AppData`） $\oplus$ `[INTENT_FLAGS]`（内存/隐藏/反射/下载意图开关） $\oplus$ `[TARGET_ARG_ROLE]` $\oplus$ `[ENTROPY_OBFUSC]`（混淆度编码）。
   - **模块 B（扩展 `pidsmaker/pretrained/models/spider.py`）**：设计角色门控池化（Role-Gated Pooling）与**反事实 LotL 硬负样本对比蒸馏**（固定相同二进制名、注入高危参数/低信任路径构造反事实负例）。
   - **模块 C（扩展 `ocrapt_subgraph.py`）**：槽位隔离防日志 Prompt 注入 + 绑定子图边 ID 的引用约束解码（Citation-Constrained Decoding）实现零幻觉攻击故事重构。
5. **验证实验设计（Evaluation Plan）**
   - **基线**：Word2Vec、FastText、Hierarchical Hashing、原版 `SPIDER`、通用 PLM（`RoBERTa` / `ModernBERT` / `CodeBERT`）及 `OCR-APT`。
   - **消融**：Bug 修复 vs. 5 元语义槽位 `CmdSRL` vs. 反事实 LotL 硬负样本；Unix $\to$ Windows 零样本跨平台迁移；参数混淆对抗与研判幻觉率评测。
   - **核心指标**：Windows `OpTC` / `ATLASv2` / `Carbanakv2` 上的 `AP`、`ADP`、`Recall@50`；同名宿主进程下 LotL 类间分离度；研判 `IOC Precision/Recall` 与幻觉率。

---

### 研究点三（ICML 方向）：抗上下文稀释与抗超级枢纽淹没的极值保留异配溯源图学习

1. **拟定标题与目标顶会（ICML）**
   - **拟定标题**：*Needles in Hub-Dominated Haystacks: Dilution-Resistant Extreme-Value Message Passing for Adversarial Provenance Graphs*
   - **目标顶会与 Framing**：**ICML**（极端幂律度分布与异配图上的 GNN 表达力理论与可证明抗稀释鲁棒性）。从理论上证明常规均值/注意力 GNN 在纯增边上下文扭曲下的 $\mathcal{O}(1/(d_{\text{benign}}+k))$ 稀释脆弱性，提出满足良性增边单调不减下界的双通道极值保留消息传递架构。
2. **文献空白（Literature Gap）**
   - `21_context_distortion_evasion.md`（Contorter）击穿主流节点级 GNN 却未给出防御模型；`18_mitrace_sometimes_less_is_more.md` 仍依赖邻域均值聚合；`11_rcaid.md` 与 `16_provplug.md` 增边未解决超级枢纽噪声与增边稀释脆弱性；`14_spider.md` 无计数集合签名丢失突发信息。
3. **仓库与数据实证（Empirical Evidence）**
   - `CLEARSCOPE_E3` 上最大度 **16,220** vs. 中位数 **3**，**Top-1% 枢纽垄断 80.78% 事件边**；`predict_edge_type` 条件熵仅 **0.628 bits**；`BehaviorSignature` 集合化带来平均 **78.8×（最高 2,703.3×）** 突发压缩，**98.62%** 节点签名重复。
   - 在 `CLEARSCOPE_E3` 1-hop 邻域检测器上，原版随机加 10 条边朴素模仿仅规避 **5.6%（1/18）**，而复制同类型良性节点 $\le 10$ 条 1-hop 边的上下文扭曲使平均异常损失**暴跌 98.5%（`1.4316` $\to$ `0.0213`），规避成功率达 94.4%（17/18）**！
4. **核心解决方案（Proposed Methodology）**
   - **理论**：证明 **$\epsilon$-Additive Dilution Vulnerability 定理** 与良性增边单调性充要条件。
   - **模块 A（新增 `pidsmaker/encoders/ev_gnn.py`）**：设计双通道 `EV-GNN`，解耦**枢纽 IDF 抑制身份通道 $\mathbf{h}_v^{\text{id}}$** 与**残差风险极值通道 $\mathbf{h}_v^{\text{risk}}$**（基于边条件惊奇度的 Log-Sum-Exp / Top-$r$ 分位数池化），在数学上保证追加低惊奇度良性边不会稀释已有高危边响应。
   - **模块 B（扩展 `pidsmaker/objectives/`）**：引入时间窗对数频次分布 $\log(1 + c_{v,r})$ 与时间突发熵联合自监督重建目标。
5. **验证实验设计（Evaluation Plan）**
   - **基线**：`FLASH`, `MAGIC`, `THREATRACE`, `NODLINK`, `VELOX`, `ORTHRUS`, `KAIROS` 及 `MiTrace`。
   - **对抗与消融**：随机模仿 vs. 白盒/零查询黑盒 `Contorter`（含 OS 可执行约束） vs. 枢纽桥接扰动；Mean / Softmax-GAT / Sum / Max / `EV-GNN` 消融。
   - **核心指标**：干净集 `AP` / `ADP`、对抗下鲁棒召回保留率（Robust Recall Retention）、击穿单恶意节点的最小可执行增边预算 $k^*$。

---

### 研究点四（ICML / ISSTA 交叉方向）：面向长期运维与跨重启潜伏的正交锚点持续溯源学习

1. **拟定标题与目标顶会（ICML 主投 / ISSTA 备选）**
   - **拟定标题**：*Across Reboots and Concept Drift: Orthogonal-Anchored Continual Provenance Learning with Pseudo-Causal Stitching*
   - **目标顶会与 Framing**：**ICML**（动态流式图持续学习与分布漂移）或 **ISSTA**（长周期企业安全监控系统可靠性）。统一攻克长期流式部署下的**跨代增量表示空间旋转错位**与**跨重启持久化物理因果断链**。
2. **文献空白（Literature Gap）**
   - `19_tumbler.md` 每轮 Xavier 随机重训却在记忆库中跨代混算余弦相似度，且硬投票脆弱于连续慢速投毒；`20_cyber_persistence_threats.md` 证实 5 个学习型 SOTA 在 `OpTC` 持久化执行阶段 100% 漏报，但其手工 EQL 规则强假设“必直接联网”；`17_dupin.md` 无在线增量适应能力。
3. **仓库与数据实证（Empirical Evidence）**
   - 12 个主机 PIDS 在多天企业级 `OpTC` 上出现 **14/36（38.9%）组 `TP = 0` 零检出**，平均 `F1` 仅 **0.021**；`ATLASV2_EDR` 平均 `ADP` 仅 **0.102**。
   - `config/kairos.yml:44` 硬编码 `reset_state_every_day: True` 每 24 小时清空 TGN 记忆；`CLEARSCOPE_E3` 70%/30% 时序切分即有 **91.4% 未见实体 ID**。
4. **核心解决方案（Proposed Methodology）**
   - **模块 A（新增 `transformation_persistence_stitching.py` + 修改 `tgn_encoder.py`）**：自动识别跨窗口/跨重启的“写入-激活载体对（Write-then-Activate Artifacts）”注入带时间衰减的**跨会话伪因果边**（无需假设直接联网），并支持按实体语义键热启动新进程 TGN 记忆。
   - **模块 B（扩展 `pidsmaker/tasks/training.py`）**：在有界核心集中维护不变锚点子图，每轮增量训练后通过闭式 **Orthogonal Procrustes 旋转对齐**消除跨代嵌入坐标系漂移，并用长期锚点残差门控拦截连续多轮慢速投毒。
5. **验证实验设计（Evaluation Plan）**
   - **基线**：静态全量训练（`VELOX`, `ORTHRUS`, `FLASH`, `MAGIC`）、每日重置 `KAIROS`、`EWC` / `Experience Replay` 及复现 `TUMBLER`。
   - **消融**：无伪因果边 vs. 伪因果缝合 + 语义键热启动；无对齐记忆库 vs. Procrustes 锚点对齐；连续 2–5 窗口慢速投毒门控测试。
   - **核心指标**：多天滚动增量平均 `ADP`/`AP`、波动面积 $S$、持久化 `Setup` 与 `Execution` 独立检出率、常数内存上限存储开销。
