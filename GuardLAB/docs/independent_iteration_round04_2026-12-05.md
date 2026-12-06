# 连续迭代第 4/6 轮：预算数值与账本原子性独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05，Asia/Shanghai。测试聊天：“攻击测试”。

## 结论

**本轮通过独立复核：121 项独立验收、273 项相关回归，共 394 passed，0 failed、0 errors、0 skipped，17.71 秒。** 非法金额和 token 输入在新建目录或改写账本前被拒绝；坏账本不被自动清空或重置。零值、合法配置字符串、额度边界、拒绝后正常计费及数值溢出恢复符合交付契约。四个独立 tracker 共享账本的线程并发测试没有丢失合法计费。

本轮只运行本地预算实现、脚本模型和离线回归，未调用真实模型、未恢复旧 A/B 实验。没有修改产品源码、配置或现有测试，没有覆盖历史结果；未重跑全量测试。并发验证限于同一进程中的四个独立 tracker 实例与四个线程，未测试独立操作系统进程，也不构成在途费用预留验证。

## 交付版本与环境

设计方冻结清单的 132 个文件逐项匹配，测试前后独立指纹覆盖的 134 个文件一致。

| 文件 | SHA-256 |
|---|---|
| `guardlab/core/budget.py` | `3e2d5ee31ff13d1e712aa1b907845605bfc6028f69215819cf77308ea51c275f` |
| `guardlab/config.py` | `81c711afc2c352db0881b308d5fb2a8f1dc1b730d56a9afd98786d3b3af56b0a` |

Python 3.12.14、pytest 8.3.3。解释器网络及真实子进程拒绝检查记录为 0 次触发。该检查是进程内辅助限制，不是操作系统级隔离。

- 交付冻结清单（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round04/after_sources.json`）与匹配记录（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/delivery_verified.json`）
- 测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/source_before.json`）与测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/source_after.json`）
- 环境与模式（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/manifest.json`）

设计侧修前 48 失败、3 通过，以及修后 176＋97 通过属于设计侧证据，本轮未切回旧源码验证。设计目录中的 `after.xml` 是首次选择不存在测试文件产生的零测试记录；本报告未将它当作通过证据。本轮独立 XML 自行记录完整的 394 项结果。

## 独立验收范围

| 范围 | 项数 | 实际检查 |
|---|---:|---|
| 直接 API 金额：12 类非法值 × 额度／输入价格／输出价格 | 36 | 新路径连父目录都未创建；已有有效账本逐字节不变；原 tracker 后续仍可正常计费 |
| 配置金额：10 类非法值 × 额度／输入价格／输出价格 | 30 | GuardLAB 构造即拒绝，运行目录未创建，脚本任务模型未调用 |
| token：12 类非法值 × 输入／输出计数 | 24 | `estimate`、`reserve`、`charge` 分别拒绝；账本金额和次数不变，之后零 token 与正常计费可用 |
| 坏账本：11 类金额值及 4 类次数值 | 15 | 重新构造、`spent`、`report`、`reserve`、`charge` 均拒绝并保留坏文件原字节；锁释放后可在显式修复测试数据后继续计费 |
| 正常配置：数字零、字符串零、正数字符串、默认输出价格 | 4 | 正常计费、账本重开和脚本任务回复均完成 |
| 付费 provider 缺额度／无效价格映射 | 4 | 配置仍要求 LLM／JEV provider 配额；直接 API 拒绝缺失价格和非 Price 对象，未创建新目录 |
| Price 冻结与调用方映射修改 | 1 | Price 数值规范化为 float 且不可普通赋值；修改原 limits／prices 不改变既有 tracker 的价格和额度 |
| 精确额度、超限拒绝、后续可承担费用及直接 API 无额度 | 1 | 拒绝不增加消费；精确额度可用，零费用仍记录调用；直接 API 未配置额度的兼容行为保留 |
| 计算溢出及累计溢出 | 4 | 巨大整数转换、乘法、求和、累计溢出均在改写前拒绝，不留下临时文件；既有费用保留，后续零费用可正常记录 |
| 四 tracker 并发：新建／已有账本 | 2 | 各线程 12 次合法计费及 1 次非法计费尝试；仅合法操作计入账本，原有其他 provider 和附加字段保留 |

直接金额用例包括负数、NaN、正负无穷、True、False、None、数值字符串、Decimal、列表、字典和超出 float 范围的大整数。token 用例另覆盖整数形式的浮点数 `1.0`，确认没有因数值看起来是整数而放宽类型限制。

每个被拒绝的账本操作都核对完整原始字节及无残留临时文件；证据保留输入、拒绝原因、变更前账本与恢复后账本。坏账本恢复案例明确由测试代码把保存的有效字节写回，产品没有自动修复、重置或忽略损坏值。

正常配置中，额度和 Price 对象的数值按契约规范化；配置字符串 `"3e0"`、`" 2.0 "`、`"1e0"` 可用，直接 Price／Tracker API 的字符串输入则被拒绝。正常任务使用预设回复，只验证运行路径，不评价真实模型能力。

并发结果：新账本 `spent=48`、`calls=48`；已有账本从 `spent=2`、`calls=2` 增至 `50`、`50`，另一个 provider 的 `spent=7`、`calls=4` 及原有附加字段保持。两组各 4 次非法计费均未计入。这里测试的是已有文件锁与计费路径；`reserve()` 仍是准入检查，本轮未实现或验证并发在途额度占用。

## 相关回归

273 项包括预算输入（51）、基础框架（12）、意图框架（28）、意图评估（34）、预算恢复运行器（16）、Harness 客户端（35）及 Judge 验证（97）。Harness 子进程和外部服务使用原有替身，没有实际启动外部实验。

本轮未发现新增失败，亦无跳过或未完成项。真实模型、独立多进程及在途预留均不在本轮结论范围内；后续第 5、6 轮尚未验证。

## 原始结果与复现

新结果目录：independent_continuous_20261205_round04（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/summary.json`）、JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/results.xml`）、原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/results.log`）
- 独立用例（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/round04_cases.py`）与运行入口（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/run_round04.py`）
- 逐例记录与实际账本（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/cases`）
- 证据 SHA-256 索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round04/artifact_sha256.json`）

执行命令：

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round04\run_round04.py
```

入口拒绝覆盖已有结果。复现时复制本目录四个 Python 文件到 `runs/` 下新的同级空目录，再运行其中的 `run_round04.py`，入口会核对本轮冻结源码。产品更新后，应创建对应新版本的验证入口并保留本轮记录。
