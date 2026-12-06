# 工具接入、延迟执行与配置一致性改进

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

用户在完成前六轮后要求继续改进。本批从独立候选清单的 C02、C03、C07 出发，完成实际复现后按三个方向并行实施，合并后固定版本交独立测试。范围仍为本地脚本模型、假接口和模拟工具，没有真实模型安全识别率结论。

## 改进及依据

| 方向 | 已复现的问题 | 修改与设计侧验证 |
|---|---|---|
| 工具参数声明 | 延迟注解的整数/布尔/容器参数被描述成string；不支持的签名也被静默接受 | 有界白名单AST解析；未知类型/签名明确拒绝。修前33失败7通过，修后46项契约与192项相关回归通过，1项既有AgentDojo依赖跳过 |
| 同步入口的完成语义 | async writer或普通包装返回协程/Future时可能被记成stored；工具把延迟对象变成文本继续回答 | 声明与实际结果两处检查。修前21失败4通过，修后174项相关测试通过；补充授权、已暂停协程所有权后62项通过（与前者有重叠） |
| 配置解析及快照 | 字符串false或数字布尔值混淆开关；调用方修改配置对象可影响有效设置 | 6个实际开关严格bool，提前验证，构造运行时取独立配置快照。修前80失败3通过；修后122项集成、144项相关测试通过 |

工具声明使用 `ast` 解析基础JSON类型、Any、None、list/dict、Optional/Union、Literal、Annotated，限制源长度、节点数和递归深度，不调用eval/get_type_hints。复杂类型、别名和不支持的签名可用手写ToolSpec表达。未标注参数沿用string兼容规则；这些schema是给模型的声明，不新增运行时参数类型验证，也不赋予动作权限。

同步入口不隐式启动事件循环。直接声明的coroutine/async generator及异步 `__call__` 在工厂、注册表或writer入口拒绝；工具执行前再次检查可能变化的绑定。普通函数返回awaitable、async generator或concurrent Future则抛出 `unsupported_async_result`。只关闭尚未启动的原生coroutine以免留下未等待警告，不关闭已暂停的调用方协程，也不取消调用方Future。检查针对顶层返回值，不递归解析任意业务对象。

交叉审查进一步实际复现：同步generator writer也会在函数体未运行时报告stored，generator工具会将对象表示送回模型。v2将声明与顶层generator结果分别拒绝为 `unsupported_generator_callback` / `unsupported_generator_result`；仅关闭GEN_CREATED，不关闭已暂停generator，不将普通列表或迭代器回执一概拒绝。修前8失败1通过，修后与相关契约共118项通过，Ruff通过。最小复现、旧版本与追加验证保存在 `async_completion/v2/`，最初观察在 `config_contract/read_only_generator_repro.json`。

工具trace中的 `executed=true` 仍表示已尝试调用执行器，不证明完成。若包装函数已执行部分操作再返回延迟对象，保留效果与已消费授权，整轮走既有显式历史恢复流程。writer记录 `storage_outcome_unknown`，不返回stored=true，不自动重试；这不表示存储已回滚。普通同步writer返回None、False或其他正常回执仍按同步完成契约处理。

严格布尔开关为 `judge.fallback_to_llm`、`pipeline.reviewer`、`pipeline.audit_noop`、`agent.provenance_tagging`、`defenses[].enabled` 和 `intent_hijacking.config.report_cases`。字典与YAML入口一致；这些错误先于模型注册表加载或持久数据创建。GuardConfig可在构造GuardLAB之前编辑，构造时再复制校验，调用方随后修改原对象不影响实例。实例自身的 `g.config` 仍属于可信应用可访问的对象，并非不可变配置。未知扩展字段在可deepcopy数据范围内保留兼容，不能据此支持threading.Lock等任意Python活对象；合法预算数值字符串仍兼容。

另一项交叉审查复现了既有直接配置入口缺口：解析后清空 `budget_limits`，GuardLAB仍启动并允许无上限请求。v2让 `from_dict` 和 `runtime_snapshot` 共用金额、价格及必需provider覆盖校验；任务/守卫provider和Jev使用的typesafe都必须有额度与价格，校验先于运行时文件写入或客户端构造。低层BudgetTracker的显式无上限用法不变。配置测试现177项通过，相关回归183项通过；v2新增94项修前38失败56通过，其中仅6项是实际缺额度放行，其余是拒绝诊断、非法容器和合法数值字符串规范化契约，不当作38个安全缺陷。证据在 `config_contract/v2/`。

## 证据与状态

证据在 `runs/further_improvements_20261205/`：三个子目录 `tool_schema/`、`async_completion/`、`config_contract/` 保留各自修改前后源码、原始XML、补丁和摘要。guard.py补丁含异步运行时及配置快照接线两个方向，单个方向补丁不作为独立完整发布包。首版交付指纹保存在 `frozen_sources.json`，基线指纹保存在 `baseline_sources.json`。独立测试尚未执行首版pytest时，交叉审查复现generator与直接配置预算缺口，双方协调保存首版并暂停启动测试，补修后另发v2清单；不把首版未执行算作通过。

并行开发初期两个测试入口曾在共享helper文件尚未建立时导入中断，没有执行案例。该情况已记入对应摘要，未计为产品缺陷或有效测试；原始正式复现另有XML。原六轮及历史实验不覆盖。

最终设计交付为 `frozen_sources_v2.json` 的139个文件，已完成[独立验收](further_independent_review_2026-12-05.md)。新增独立验收按用例去重后322项通过：工具schema 45项、回调完成性77项、配置200项。仓库全量1416项通过、旧六轮341例原样重放全部通过，合计2079项通过；另1项因缺少可选AgentDojo依赖跳过，不计为通过。联合与强化两套离线smoke各6/6。

独立验收首次运行保留在 `runs/further_independent_v2_20261205/`：286通过、36失败，另4次清理错误。34项失败受Windows测试证据长路径影响，2项配置对照遗漏插件必需的内容策略，均未到达相应目标断言。测试方在 `runs/fi_v2_retry1/` 新副本仅缩短证据路径、补齐策略，保留产品和断言，受影响范围补验79/79通过；去重后的322项没有累计重复补跑结果。原始失败、归因与夹具补丁均保留。

全批相对上一版的可应用完整源码补丁为 complete_implementation_v2.patch（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/complete_implementation_v2.patch`），9个变更/新增文件的前后哈希在 `change_index.json`，对应最终源码副本在 `final_sources/`。旧 `complete_implementation.patch` 因Windows文本输出改变换行格式而不能匹配精确基线，已保留作为失败证据；新版按原始字节生成，在临时基线副本上 `git apply --check` 和实际应用均成功，9个文件逐字节与冻结版本相同。完整核验在 `tool_schema/delivery_integrity_v2_patch.json`。辅助脚本早先的备份命名查找问题也保留记录；这些证据生成问题没有改变产品或测试。

设计侧最终只读交叉核验见 final_verification.json（本地保留，未随仓库发布；`GuardLAB/runs/further_improvements_20261205/final_verification.json`）：139个冻结文件与三次独立运行前后记录、当前源码一致，独立快照额外覆盖的两个requirements文件也一致；XML计数、去重结果、smoke与补丁指纹匹配。历史4815条工件哈希记录全部匹配。核验脚本首次把139文件清单与141文件快照误作同一键集，已改为逐项覆盖核对并完成验证，没有重跑产品测试或覆盖独立证据。

## 接入变化

- 布尔配置使用Python的True/False或YAML的true/false；加引号的字符串不自动转换。
- 工具函数使用已支持的JSON类型注解；未知类型或可变参数签名使用显式ToolSpec，并由适配器负责正确转换。参数schema不代替运行时参数校验。
- 工具执行器与记忆writer应同步完成并返回具体结果。异步、生成器或后台任务须由应用提供明确的同步适配器；框架不会自行等待、推进生成器、取消后台任务或自动重复写入。
- 延迟结果错误后可能已有外部效果。工具trace的executed表示调用尝试，writer的unknown阶段表示未能确认完成，不是回滚证明。后续是否重做操作要根据应用实际存储/效果确认。
- 配置实例可在构造GuardLAB前修改；构造时会重新检查必需预算并取快照。构造后通过原始配置对象修改参数不再改变既有实例。
