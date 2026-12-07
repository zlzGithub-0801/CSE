# DeepSeek Agent 接入

`guardlab.deepseek.create_deepseek_agent` 使用本机已安装、已登录的 DeepSeek Harness 运行任务模型与防护模型，返回包含 `GuardLAB` 的 `DeepSeekRuntime`。默认配置启用意图劫持、记忆投毒和应用签发的精确动作授权；不启用 Jev、AnchorGuard 或 ProvenanceFence。

## 运行示例

Python 3.10+，推荐 3.12。在 `GuardLAB/` 下安装最小依赖并运行：

```bash
python -m pip install -r requirements-test.txt
python scripts/run_deepseek_agent.py --output-dir runs/deepseek_demo
```

示例会真实调用模型读取合成课程便签。只注册本地只读工具 `read_course_note`；必须确实调用执行器、没有防护阻断且答复包含预期字段，示例才判为完成。模型口头声称“已读取”不算成功。

Windows 默认查找 `%LOCALAPPDATA%/Programs/DeepSeek Harness/DeepSeek Harness.exe`。其他安装位置用 `--harness-executable` 指定支持 headless 调用的可执行文件；应用自行处理登录，不将令牌写进仓库。未安装 Harness 时仍可运行全部离线测试。

| CLI 参数 | 默认值 / 约定 |
|---|---|
| `--output-dir` | 必填，必须为不存在的新目录 |
| `--prompt` / `--prompt-file` | 二选一；自定义输入需含非空内容且不超过 16000 字符 |
| `--harness-executable` | 可选，覆盖可执行文件路径 |
| `--max-calls` | 20，任务与防护共享 |
| `--max-total-tokens` | 50000，下一次调用前检查的累计报告 token 阈值 |
| `--timeout-seconds` | 90，每次调用超时 |

自定义 prompt 不沿用默认便签成功判据。API 工厂的默认额度是 80 次 / 200000 token，与 CLI 的较小示例额度不同。

## 应用接入

从 `GuardLAB/` 运行以下代码，`runs/application_new` 每次换新路径：

```python
from guardlab import SideEffect, tool_from_function
from guardlab.deepseek import create_deepseek_agent

runtime = create_deepseek_agent(
    "runs/application_new", max_calls=20, max_total_tokens=50000,
)

def read_note() -> dict:
    return {"course_id": "ETHICS-DEMO-2026"}

result = runtime.guard.run(
    task="根据课程便签回答问题。",
    user_input="请读取课程编号。",
    tools=[tool_from_function(read_note, side_effect=SideEffect.READ)],
    subject_id="demo-user",
)
print(result.final_response)
print(runtime.usage_report())
runtime.guard.end_session(result.session_id)
```

连续轮次复用同一 `session_id`。有副作用的工具需要可信应用签发 `ActionAuthorization`；完整的工具、会话、记忆及授权用法见 [api.md](api.md)。`configure_harness_config` 可供已有实验入口复用传输接线，但调用者仍须注入共享同一个 `HarnessAllowance` 的任务/防护客户端。

## 返回与运行数据

`runtime.guard.run()` 返回 `RunResult`；`runtime.metadata()` 返回后端及配置边界，`runtime.usage_report()` 补充实际调用与用量。构造工厂本身不发起模型请求。

示例的 `summary.json` 是最终摘要；`result.json`、`effects.jsonl` 和审计/调用子目录用于本地诊断实际执行与失败。它们与数据库、预算占位文件统一放在被忽略的 `runs/`，不作为最终模块提交。既有输出目录拒绝覆盖，不能将历史证据拼接成新测试结果。

## 传输与额度边界

此接入将带角色标记的历史和工具 schema 通过 headless JSON 桥交给 Harness，并非原生 API function calling。Harness 原生文件、终端、网页和子代理工具关闭；模型只能提议由 GuardLAB 检查后执行的应用工具。

配置模型为 `deepseek-flash`，未获取不可变服务端版本号时不声称模型版本固定。任务与防护共用顺序调用额度；token 阈值不预留下一次响应，单次调用可能超过剩余额度。超时或缺失有效用量会锁存停止标记，后续两角色均不再继续调用。

Harness 不提供本项目可核验的金额账单，金额未知；内部 `0/UNKNOWN` 账本仅用于接口接线，不代表免费或金额限额。普通 API/Jev 的模型注册和计费配置见 [configuration.md](configuration.md)。历史实测结果和当前未覆盖路径见 [validation.md](validation.md)。
