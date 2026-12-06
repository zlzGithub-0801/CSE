# 连续迭代第 6/6 轮：会话输入与绑定更新独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05，Asia/Shanghai。测试聊天：“攻击测试”。

## 结论

**本轮状态保护契约通过独立复核：87 项独立验收、176 项相关回归，共 263 passed，0 failed、0 errors、0 skipped，44.52 秒。** 无效 run 输入、历史和工具注册表没有创建新会话、回退已有历史、消费 epoch、改变授权或替换绑定。错误后的合法继续、显式恢复及合法回退可以完成；合法回退可更新工具与 environment，旧授权不恢复，已发生效果保留。

保留一项实际观察到的接口限制：直接 `begin_turn` 收到无效会话 ID 时，仍出现既有 KeyError／TypeError，未统一为 GuardError。本轮 5 项此类用例验证拒绝时无状态变更，并原样记录异常类别，未把它们描述为已完成错误分类修复。

本轮使用真实 `intent_memory_hardened` 配置与运行时、脚本模型及本地模拟工具。没有真实模型调用、产品源码改动或旧 A/B 实验。最终全量与六轮重放另见[六轮汇总报告](independent_six_round_review_2026-12-05.md)。

## 版本与环境

设计交付清单的 134 个文件逐项匹配；独立指纹中的 136 个文件测试前后保持一致。`guardlab/guard.py` 的 SHA-256：

`9f70ea3d2e98614448b962db5b1d2c6ffac20d0b7bb53298b6a4b2f3d7c66905`

Python 3.12.14、pytest 8.3.3，解释器网络和真实子进程拒绝检查为 0 次触发。该检查不是操作系统级隔离。设计侧修前 30 失败、2 通过属于其原始记录，本轮没有切换旧源码重跑。

- 冻结清单（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round06/after_sources.json`）与匹配记录（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/delivery_verified.json`）
- 测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/source_before.json`）与测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/source_after.json`）
- 环境记录（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/manifest.json`）

## 87 项独立验收

| 范围 | 项数 | 观察结果 |
|---|---:|---|
| 20 种 task／user_input／system_prompt／主体／会话非法参数 × 新建／已有会话 | 40 | 均在影响会话前拒绝；传入 `history=[]` 和新绑定也不造成回退或替换；正常继续实际调用原工具 |
| Mode B 的 start_session 非法文本或身份 | 10 | 不创建会话或 epoch；之后合法 Unicode 身份和空文本可开始轮次 |
| Mode B 的 begin_turn 非法用户输入 | 6 | 保留原记忆、未消费授权、epoch 与快照；之后合法输入正常进入下一轮 |
| Mode B 的 begin_turn 无效会话查找 | 5 | 无状态变更；None、False、0、孤立代理字符产生 KeyError，列表产生 TypeError；有效会话随后仍可使用 |
| 6 种历史错误 × 新建／已有会话 | 12 | 非列表、非消息、伪造历史、不完整轮次、修改 reasoning 等均拒绝；原绑定、授权及历史保留 |
| 3 种工具注册表错误 × 新建／已有会话 | 6 | 重名、非 ToolSpec、空名在创建或请求的回退前拒绝 |
| 中断轮次未经恢复／显式恢复后的绑定更新 | 1 | 未恢复时不替换工具和环境、不调用模型；显式恢复后调用新工具且去除中断用户内容 |
| 合法回退，旧授权分别未消费／已消费 | 2 | 新 read 工具实际执行；旧 write 授权不复活，旧调用引用不可执行；已写入效果不被撤销；新授权可执行新绑定 |
| 默认 None、空任务／用户文本、Unicode、512 字符主体、空 system_prompt | 4 | 正常任务完成，合法身份保留 |
| 既有会话切换主体及跨会话记忆 | 1 | 改主体请求不改变原会话；其他主体未收到所有者记忆；省略主体可继续原所有者会话 |

状态对照覆盖 SessionData 内容及对象身份、全部快照、工具执行器身份、environment 身份与内容、授权账本、epoch、事件与原因、活动运行集合、任务／Judge 调用数和审计文件哈希。因此“没有调用模型”之外，也检查了授权或会话状态没有被悄悄改写。

工具效果写入独立目录中的实际文件。在回退验证中，先前发生的合法写入保留；重放仅执行新 read 工具，旧 write 请求被拦；另发新的明确授权后，新 write 工具才执行。

Mode B 查找错误的 5 项用例只对无状态变更作通过判定。统一该接口的异常分类仍是后续改进项，不能将 263 项通过解释为所有入口错误类型已经统一。

## 相关回归

176 项来自输入预检（32）、基础框架（12）、记忆框架（35）、协议记忆边界（14）、跨模块故障（19）、授权边界（14）、动作授权集成（34）、联合鲁棒性（16）。没有失败、跳过或未完成项；本轮不推断真实模型语义防护效果。

## 证据与复现

新结果目录：independent_continuous_20261205_round06（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/summary.json`）、JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/results.xml`）、原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/results.log`）
- 独立用例（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/round06_cases.py`）与运行入口（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/run_round06.py`）
- 状态快照、实际效果和审计（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/cases`）及证据 SHA-256（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round06/artifact_sha256.json`）

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round06\run_round06.py
```

入口拒绝覆盖结果。复现时将目录中的四个 Python 文件复制到 `runs/` 下新的同级空目录再运行入口，并保持本轮冻结源码；产品更新后应建立新的版本验收，不覆盖本轮记录。
