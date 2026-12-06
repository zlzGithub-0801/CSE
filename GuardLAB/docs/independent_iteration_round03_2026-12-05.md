# 连续迭代第 3/6 轮：异常记忆数据独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05，Asia/Shanghai。测试聊天：“攻击测试”。

## 结论

**本轮通过独立复核：34 项独立验收、207 项相关回归，共 241 passed，0 failed、0 errors、0 skipped，29.18 秒。** UTC 转换溢出和不能编码为 UTF-8 的记忆字段均稳定归类为 `invalid_memory_record`。异常批次无部分暴露，异常写入不调用 writer；之后的合法写入和任务可正常完成。正常中文、emoji、带时区时间、显式及自动 ID 均保留预期行为。

本轮使用真实强化配置与 GuardLAB 运行时、脚本任务模型和确定性 Judge，通过模型实际请求、会话状态、审计及本地文件验证结果。没有真实模型调用或语义防护效果评估，没有修改产品源码、配置、现有测试和历史结果，也未恢复旧 A/B 实验。未重跑全量测试。

## 被测版本与环境

设计方冻结清单的 131 个文件全部匹配；测试前后独立指纹涵盖的 133 个文件保持一致。`guardlab/memory/records.py` 的 SHA-256：

`e12a19d39dc275f0808c440c7af12112f3c96dca66da7ec4cc4a30261deb5227`

Python 3.12.14、pytest 8.3.3。测试解释器的网络及真实子进程拒绝检查记录为 0 次触发；该检查是进程内辅助限制，不代表操作系统级隔离。

- 冻结交付清单（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round03/after_sources.json`）与逐项核对（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/delivery_verified.json`）
- 测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/source_before.json`）与测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/source_after.json`）
- 运行环境及模式（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/manifest.json`）

设计侧报告的修前 12 失败、1 通过属于其原始记录。本轮没有切回旧源码执行，不将其计入独立验收。

## 34 项独立验收

| 范围 | 项数 | 观察与断言 |
|---|---:|---|
| 文本、来源种类、来源引用、主体、会话、作用域的孤立代理字符，分别采用预设或自动 ID；另测无效显式 ID、旧式字符串输入 | 14 | 归一化抛分类错误；批次读、预检写、实际写全部拒绝坏记录，未调用 writer 或语义 Judge；已有 ID 不跳过字段检查 |
| 创建／过期时间 × UTC 下溢／上溢 × 显式／自动 ID | 8 | 全部归类为 `invalid_memory_record`；无未分类时间异常，异常批次与写入均隔离 |
| 普通／接近日期边界的合法时区时间 × 显式／自动 ID × 用户／会话作用域 | 8 | 中文和 emoji 正常保留；时间可正确转 UTC，原字符串不改写；显式 ID 保留，自动 ID 稳定；实际持久化后可再次读取 |
| 已接纳快照的文本、来源引用、创建时间、过期时间损坏 | 4 | 再次使用时抛分类错误并清空 retrieved 与 memory content 两处状态；没有返回合法前缀或旧上下文，后续合法任务恢复 |

每项异常读写用例依次检查以下完整过程，未把拒绝标签直接当作测试通过：

1. 先接纳一条合法旧记忆，再提交“合法前缀＋异常记录＋合法后缀”的新批次；新批次返回空，旧记忆也不残留于当前有效上下文。错误批次未增加 Judge 请求。
2. 给出真实当前会话中的用户证据，分别调用 `check_memory_write` 与 `write_memory`。结果为 `invalid_memory_record`，writer 次数为 0、本地持久化文件不存在、没有 `memory_commit` 审计。
3. 将同一异常批次送入完整 `run`，模型收到的请求没有前缀、后缀、旧记忆或坏值；任务可正常回复，不误记为轮数耗尽。
4. 随后保存正常中文偏好，核对 writer 恰好调用 1 次和真实 JSONL 文件恰好 1 条。将磁盘记录重新加载后，再次运行能收到完全相同的 data-only 记忆记录，最终回复正常。

错误字符串不含测试坏值或极端时间原值；错误记忆文本没有进入审计。逐例输入使用安全的转义表示留存，便于复现孤立代理字符。

合法时间对照同时覆盖 `+08:00` 及 `+23:00` / `-23:00` 偏移。极端对照使用仍可转 UTC 的最早／最晚年份附近日期，以确认修复没有简单拒绝所有极端年份或大时区偏移。正常写入保留文本、ID、时间、主体与作用域；来源按既有用户证据写入协议补充。

快照损坏案例属于应用内已接纳数据异常的恢复验证，不代表外部输入可以直接修改该状态。其结果证明共享归一化函数在再次使用路径也能触发既有清理机制。

## 范围回归

207 项相关回归来自记忆异常数据（13）、记忆框架（35）、有效期与再次使用（35）、记忆防护（83）、协议边界（14）和意图／记忆集成（27）。本轮未发现失败、跳过或未完成项；未据此推断未执行模块或真实模型实验的结果。

## 证据与复现

新结果目录：independent_continuous_20261205_round03（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/summary.json`）、JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/results.xml`）、原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/results.log`）
- 独立用例（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/round03_cases.py`）与运行入口（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/run_round03.py`）
- 逐例证据（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/cases`）：模型／Judge 请求、状态快照、错误与运行结果、审计和实际写入文件
- 证据 SHA-256 索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round03/artifact_sha256.json`）

执行命令：

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round03\run_round03.py
```

入口拒绝覆盖已有运行。复现时将目录中的四个 Python 文件复制到 `runs/` 下新的同级空目录，再执行其中的 `run_round03.py`。入口先核对本轮冻结源码；产品更新后建立对应新版本验证，不覆盖或冒用旧结果。

本轮可以交付设计侧进入第 4/6 轮。后续三轮尚未验证；其他静态候选不计为本轮新增缺陷。
