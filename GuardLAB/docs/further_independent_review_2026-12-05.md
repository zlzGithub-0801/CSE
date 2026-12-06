# 三方向 v2 独立测试报告

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。


日期：2026-12-05，Asia/Shanghai。测试聊天：攻击测试。被测版本：`frozen_sources_v2.json`。

**本轮独立验收与最终回归完成。在此次离线验证范围内，未发现尚未解决的产品失败。** 三方向去重后 322/322 通过；仓库全量 1416 通过、1 跳过；原六轮 341/341 原样重放通过；联合与强化离线 smoke 各 6/6。测试方未修改产品、配置、设计方 `tests/` 或旧结果。

| 验证范围 | 最终结果 | 证据 |
|---|---:|---|
| 模型可见工具 schema | 45/45 | 首次独立 XML（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/acceptance.xml`） |
| 同步回调／延迟结果／generator 生命周期 | 77/77 | 补验 XML（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/acceptance.xml`） |
| 布尔、预算配置与对象隔离 | 200/200（首轮 198＋补验 2） | 去重逐例汇总（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/independent_acceptance_consolidated.json`） |
| 三方向独立验收合计 | **322 通过，0 失败，0 错误，0 跳过** | 同上；重复补验不累加 |
| 仓库 `tests/` 全量 | 1416 通过、1 跳过 | 最终 XML（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/full_suite.xml`） |
| 原六轮独立用例重放 | 341/341 | 原样复制来源与哈希（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/replay_sources.json`） |
| 同次最终 pytest | 1757 通过、1 跳过，135.70 秒 | 最终 summary（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/summary.json`） |
| `intent_memory` 离线 smoke | 6/6 | 联合 smoke（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/intent_memory/summary.json`） |
| `intent_memory_hardened` 离线 smoke | 6/6 | 强化 smoke（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/intent_memory_hardened/summary.json`） |

唯一跳过项为 `tests.test_adapters::test_agentdojo_guarded_executor_skips_blocked_calls`，原因是未安装可选 `agentdojo`，与历史跳过相同，没有记为通过。旧六轮在最终版本上的数量分别为 19、25、34、121、55、87，合计 341；六个文件和公共助手均与历史来源逐字节相同，未改断言适配新结果。三方向、旧六轮、仓库用例按各自身份统计，不把多次执行的通过数相加当作新用例。

首次运行和夹具修正经过完整保留。首次独立 pytest 为 **286 通过、36 失败、另有 4 次 teardown 错误**，对应 322 个唯一用例；JUnit 的 326 条记录包含同四个用例的额外清理错误记录。初跑组别为 schema 45 通过；async 43 通过、34 失败、4 清理错误；config 198 通过、2 失败。原始 日志（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/acceptance.log`）、summary（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/summary.json`）、文件与部分观察记录均保留，没有将首次失败从统计中抹除。

34 项 async 失败均发生在目标回调执行前：18 项创建审计 JSONL 失败，16 项创建预算临时文件失败。4 次清理错误发生在保存清理前观察时。38 条异常全部为 `FileNotFoundError`，路径长 260–266 字符且父目录存在，详见 路径失败归因（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/async_failure_triage.md`）。另外两项 config 对照使用 `seed_policies=[]`，在插件构造时因缺少 content 策略被正常拒绝，尚未执行 `report_cases` 回调，详见 配置夹具归因（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/config_failures_triage.md`）。这些记录不能当作新功能检查通过，也不能据此归因为本批产品契约缺陷。

补验使用独立目录 `runs/fi_v2_retry1/`：async 仅将证据目录改为 16 位用例名摘要并记录原名称；配置仅在两个 `report_cases` 正常对照中补充已有 `policies/base.yaml`。async 差异（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/async_fixture_only.patch`）与配置修订说明（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/config_fixture_correction.md`）保留完整变化。通过 AST 比较确认两个文件的全部 69＋83 个 `assert` 节点保持相同。补验因公共路径夹具变化覆盖全部 77 项 async，以及 2 项配置对照，结果 **79/79**；其中 43 项属于重复验证，去重后仍为 322 项。机器可读去重和断言检查（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/independent_acceptance_consolidated.json`）逐例指向采用的 XML。

实际行为证据支持以下结论：

- **schema：** future、已解析和字符串注解生成相同类型声明，并在真实的脚本任务模型 `chat(..., tools=...)` 参数中逐次观察。正常工具保留 False、None 等默认值，中文及容器参数产生预期本地效果；Optional、Union、Literal、Annotated 等受支持形式可用。不受支持的参数注解表达式被拒绝，未产生表达式副作用；返回值注解未求值，正常工具仍执行。schema 用例与逐例证据（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_v2_20261205/acceptance/schema_cases.py`）包含支持／拒绝及资源边界对照。
- **回调完成性：** 声明为 async／generator 的回调在工厂、注册和绑定变更后执行前被拒绝。同步 wrapper 返回 awaitable、async generator、Future 或 generator 时不误报完成、不隐式运行、不自动重试。已发生的本地写入以及一次性授权消耗保留；显式恢复后的再次写入提议因缺少授权被阻止。writer 审计为 `approved → storage_outcome_unknown`，没有首次 `stored`；后续显式同步 writer 可正常完成。fresh native coroutine／generator 被关闭但不运行 body；共享挂起对象保持挂起，后续夹具清理单独记录；共享 Future 不取消。普通 iterator、None、False、字典和文本回执正常。详见 10 组效果、授权和生命周期证据摘录（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/async_evidence_review.md`）。`trace.executed=True` 只表示开始调用；结论同时核对 `result_recorded`、回执、effects 文件和审计。
- **配置：** 六个布尔开关拒绝假布尔输入。dict、YAML、解析后 GuardConfig 及直接 dataclass 四入口预算校验覆盖 task／guard／typesafe；无效预算在客户端构造和持久写入前被拒绝。fresh 存储不创建，既有存储指纹不变。合法构造前编辑、数字字符串、零价／零限额可用；低层 BudgetTracker 显式无限额契约仍有效。构造后的 caller、解析对象及嵌套字段变化不改变运行时模型请求、授权相关配置或计费；两个运行实例相互独立。`report_cases=False` 生成 0 份报告，True 生成 1 份，重复调用不重复记录且不复制原始文本。详见 26 组配置原始证据摘录（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/config_evidence_review.md`）。

v1 只完成指纹核对和草稿准备，没有执行或收集测试。其冻结撤回前的状态和草稿在 v1 准备记录（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_20261205/v1_preparation/status.json`）及 v1 工件哈希（本地保留，未随仓库发布；`GuardLAB/runs/further_independent_20261205/v1_preparation/artifact_sha256.json`）中保留。v2 首次运行、补验和最终运行分别使用新目录。最初准备的长路径最终运行器目录也未执行，改用较短的 `runs/fi_v2_final/`；路径预检（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/path_preflight.json`）记录 Python 文件字节不变。

版本依据为 v2 冻结清单（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/frozen_sources_v2.json`），共 139 文件，清单 SHA-256：`2d9731ed347c8abab8a96fa1157749b96987e5d7aa99a7152b055b3c772bfa93`。每次运行前均与冻结清单匹配；包含 requirements 的运行前后指纹覆盖 141 文件，全部稳定。独立测试、公共助手和运行器的前后哈希也相同；最终 源码指纹（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/source_after.json`）及 验证源码指纹（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/validation_source_after.json`）完整保留。

| 本批产品文件 | 最终 SHA-256 |
|---|---|
| `guardlab/agent/tools.py` | `d55e7962f687a25b67382e11402e5962759f41d9280a823f5c19499418493f05` |
| `guardlab/core/callbacks.py` | `4dd10373da439b37457487f78ff4a2e865ffa77dbcd5f2bf06d928a90a2a3851` |
| `guardlab/agent/task_agent.py` | `1073b3236b9a106b2203d144deb4727e960cc3660c90b57fc24eb9ce58c473bf` |
| `guardlab/guard.py` | `8c1c130aa87e3a1b1ae097c579de6e38607b8db7499153ad49d6f40c94eb4c5a` |
| `guardlab/config.py` | `254f899f295f22e62aea61065266b388c9d22d4d45f2bb4703f172495d918e57` |

历史六轮、旧最终验收、v1 准备及本批首次运行共 9 份工件索引、4815 条记录只读核验，缺失 0、变化 0，见 历史完整性结果（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/history_integrity.json`）。补验和最终产物的 SHA-256 索引保存在 补验工件索引（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_retry1/artifact_sha256.json`）及 最终工件索引（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/artifact_sha256.json`）；最终索引包含本报告。

设计侧保存的修改前失败与本次独立失败有不同来源。此次仅读取既有 XML，并未恢复旧产品补跑：

| 设计侧修改前记录 | 失败／通过 | 原始证据 |
|---|---:|---|
| schema 首版 | 33／7 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/tool_schema/before.xml`） |
| async 首版 | 21／4 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/async_completion/before.xml`） |
| config 首版 | 80／3 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/config_contract/before.xml`） |
| v2 generator | 8／1 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/async_completion/v2/before.xml`） |
| v2 config 新增案例 | 38／56 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/config_contract/v2/before.xml`） |

上述 XML 计数已核对并存入 设计侧基线来源汇总（本地保留，未随仓库发布；`GuardLAB/runs/fi_v2_final/design_baseline_evidence.json`）。v2 config 的 38 个失败按设计证据细分为：6 个真实缺少必需限额却放行；6 个缺价格原已拒绝但错误契约不同；18 个非法容器以未规范异常拒绝；4 个不完整价格 KeyError；4 个直接实例数字字符串规范化问题。它们不等于 38 个安全缺陷。开发期公共 helper 尚未创建造成的导入中断属于协作过程记录，没有计为产品失败。

验证环境为 Windows、Python 3.12.14、pytest 8.3.3。运行器禁用第三方 pytest 自动加载，并用 Python 审计钩子拒绝网络／DNS／子进程操作；三次运行的阻断操作列表均为空。实际命令在 GuardLAB 根目录依次执行：

```powershell
& ..\.venv\Scripts\python.exe runs\further_independent_v2_20261205\run_acceptance.py
& ..\.venv\Scripts\python.exe runs\fi_v2_retry1\run_acceptance.py
& ..\.venv\Scripts\python.exe runs\fi_v2_final\run_final.py
```

所有测试采用本地脚本模型／假 SDK 与隔离模拟工具；记录的 effects 是本地测试日志或临时存储。没有调用真实模型 API，没有恢复旧 A/B 实验，没有测得真实语义攻击识别率、真实服务商账单准确性或真实外部工具完成率。schema 声明不提供运行时参数类型强制校验；配置快照不承诺公开运行时 config 对象不可变；预算覆盖验证不实现并发在途预留。历史 Mode B `begin_turn` 某些无效会话 ID 的异常分类差异仍不属于本批修复范围。可选 AgentDojo 集成仍未验证；上述范围内没有未完成的必需测试。
