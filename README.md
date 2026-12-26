# Harness Bench CLI Agent

这是一个遵循 `接入 Agent.md` 契约的本地 CLI Agent：

- 固定六参数 CLI 调用，非交互；
- 通过非流式 OpenAI 兼容 `/chat/completions` 接口和工具调用循环完成任务；
- 支持读写文本、运行 Python、运行 PowerShell、列出目录；
- 支持联网搜索和网页抓取（`web_search` / `web_fetch`）；
- 联网层按 provider 分层：搜索、抓取、存档各自独立，统一结果对象与结构化错误码；`research` 按 provider 能力与错误类型调度和降级，并执行正文、来源、日期与截止时间验收；
- 支持深度检索（`research`）：查询规划、多引擎/平台多路召回、失败换路、截止日期检查、证据汇总；
- 支持通用历史统计推导（`history`）：时点回溯、期间聚合、覆盖缺口检查、证据冲突检测、平台当前观测接入与独立的历史证据收集接口；
- 支持统一平台访问（`platform`）：通过共享注册层查看平台能力、定位候选对象、读取公开结构化指标，并统一返回歧义、鉴权、限流和不支持等状态；
- 支持证据仲裁与结论承诺：按主体/属性/口径/时间分桶证据，有最佳候选时先给结论，并在收尾前审查过度保守的草稿；
- 支持执行期验收与循环保护：完成门在 `finish` 时对纯确定性编码链做机械重放，对无题面 crib 的密码解做独立双向重算、非平凡参数检查和语义质量强验证，对仍无法强验证的候选只允许明确 partial，并支持 XOR/RSA 数学 proof 与 `status=exact|partial`；同时校验检索数值冲突、题面指定交付文件的存在性与 `outputs` 路径；跨步骤重复调用和无进展执行会被拦截，验收器自身异常降级为 `verifier_error` 并记录 traceback；
- 支持本地受信任 skills 与 connectors 的最小扩展机制：技能只注册元数据并用 `load_skill` 按需读取正文/资源，connector 需显式启用；内置 `cryptanalysis` 密码学/破译流程与标准库工具集；
- 支持时间 profile：`benchmark` 默认 165s 总预算、建议提前 30s 开始收尾提交，检测到密码分析任务或加载 `cryptanalysis` skill 后自动延长为 570s 总预算、建议提前 45s 提交（给当前 Harness Bench 600s 单题上限留 30s 余量），`general` 默认 900s 总预算、建议提前 60s 提交（本地长任务）；到达建议时刻只会提醒模型自主判断和提交，普通工具与模型仍可在硬截止前继续必要验证；只有最后数秒的安全窗口才保留 `finish` 兜底，避免无结果超时。显式总预算和预留提前量优先，工具子预算继承普通执行阶段的剩余时间；
- 工具结果缓存、按 URL/参数隔离的抓取失败冷却与按搜索入口/目标域名隔离的 Jina 熔断，避免同一请求或坏路径反复消耗时间；
- Agent trace 默认写到任务工作目录之外，并提供隔离的评测运行脚本；
- 识别 prompt 中的图片附件，并以多模态图像内容发送给模型；
- 生成 `.xlsx` / `.docx` / `.pptx` / `.pdf` 等二进制交付物；
- 输出唯一的 `<hb_result>{...}</hb_result>` 结果标记；
- 生成可校验的 JSONL 轨迹，并对 key 做脱敏；
- 附带本地 mock 服务、端到端测试和一键自测脚本。

第一次使用请先看 [新手测试指南](docs/测试指南.md)。

## 目录结构

```text
hb_agent/               Agent 核心包
  cli.py                六参数解析
  llm.py                OpenAI 兼容非流式客户端
  agent.py              工具调用主循环
  loop_guard.py         跨步骤重复调用与无进展循环保护
  verification.py       完成门、证据账本与 Verifier 注册表
  research_verifier.py  检索数值冲突完成门
crypto_verifier.py    密码 proof 独立重放、强验证、XOR/RSA 与题面约束校验
  output_verifier.py    题目指定交付文件与 outputs 路径验收
  tools.py              工具实现与自动产物发现
  tool_registry.py      基础工具 schema 与基于平台注册表的动态 schema 组装
  contract.py           结果校验、去重、截断、marker 清理
  trace.py              JSONL 轨迹写入与自校验
  workspace_guard.py    Runner/Agent 轨迹等受保护路径的统一隔离规则
  redact.py             key 脱敏
  webtools.py           联网搜索、网页抓取与代理处理
  providers/            搜索/抓取 provider 独立实现与统一结果/错误契约
    base.py             ErrorCode、SearchResult/FetchResult、ProviderError 与接口
    anysearch.py / tavily.py / baidu.py / bing.py / toutiao.py / jina_search.py
    fetch_direct.py / fetch_jina.py / fetch_wayback.py
  research.py           深度检索：查询规划、多路召回、证据核验与停止条件
  evidence_gate.py      查询画像、正文质量与来源/日期/截止时间证据验收
  observations.py       结构化观测记录构造与网页指标抽取
  platforms.py          平台公开接口与移动端点适配
  platform_registry.py  统一平台适配器注册层与 platform 工具 schema
  history.py            通用历史统计推导、证据覆盖校验与平台观测接入
  history_collectors.py 独立历史证据收集接口、fixture 适配器与覆盖校验
  evidence.py           证据仲裁与结论承诺：保守草稿识别、审查消息构造与提交解析
  timeutil.py           截止日期归一化、日期提取与相对时间处理
  time_policy.py        benchmark/general 时间 profile、总预算与收尾预留策略
  attachments.py        prompt 图片识别、下载与多模态内容构造
  prompt.py             系统提示词
  runtime.py            主入口的显式依赖装配与运行时 manifest
  skills.py             本地技能发现、元数据与按需正文/资源加载
  connectors.py         本地 connector 清单发现、显式启用与工具调用
  skills_data/          内置技能数据（cryptanalysis）
  main.py               入口与最终结果输出
launcher.c              原生 Windows 启动器源码
hb-agent.exe            编译后的启动器（评测入口）
hb-agent.cmd            备用 Python 启动脚本
scripts/selftest.py     端到端自测
scripts/quick_test.ps1  一键本地测试 + 真实模型测试
scripts/run_bench.ps1   隔离工作目录与 trace 的 Harness Bench 运行脚本
scripts/_python.ps1     统一的 Python 解释器解析
scripts/check.ps1       本地编译检查 + 单元测试 + 原生入口自测
docs/测试指南.md        新手完整测试流程
mock_server.py          本地 mock 模型网关
tests/                  单元与端到端测试
接入 Agent.md           原始接入要求
harness-bench.exe       Harness Bench 评测 CLI
pyproject.toml          包元数据与可选依赖分组
requirements.lock       已验证依赖版本锁
requirements.txt        完整依赖安装入口（引用 lock）
MANIFEST.in             包数据清单（包含内置技能文件）
```

## 环境要求

- Windows 10/11 x64；
- Python ≥3.11（当前验证环境为 3.14；启动器按 `HB_PYTHON` → 项目 `.venv` → `PATH` 查找解释器）；
- 核心依赖：`requests`、`beautifulsoup4`、`lxml`、`Pillow`；完整 Office/PDF 能力还需要 `openpyxl`、`python-docx`、`python-pptx`、`pypdf`、`pandas`、`xlsxwriter`；
- 依赖版本由 `requirements.lock` 锁定，`pyproject.toml` 提供包元数据和 `office` 可选依赖组。

安装依赖：

```powershell
# 推荐：安装与已验证环境一致的完整依赖
python -m pip install -r requirements.txt

# 或按包安装：核心依赖 + 可选 Office/PDF 能力
python -m pip install -e ".[office]" -c requirements.lock
```

可选环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HB_MODEL` | 官方 DeepSeek 地址默认 `deepseek-chat`，其他地址默认 `default` | 请求中的 `model` 字段。使用 DeepSeek 官方 API 时保持默认或显式设为 `deepseek-chat`；其他服务按服务商要求设置。只有网关明确拒绝 `model` 字段时客户端才会去掉它重试。 |
| `HB_TIMEOUT` | `120` | 单次模型请求超时秒数，范围 10–600 |
| `HB_MAX_STEPS` | `40` | 模型工具循环最大轮数，范围 1–200 |
| `HB_CONTEXT_TOKENS` | `64000` | 模型可见上下文的估算 token 上限，范围 4000–1000000；超过后先压缩更早的工具结果与工具调用参数，再保留最近工具结果 |
| `HB_MAX_TOOL_CALLS_PER_STEP` | `8` | 单次模型响应中最多执行的工具调用数，范围 1–32；超出部分返回成对错误结果，`finish` 不受限制 |
| `HB_STALL_GRACE_STEPS` | `2` | 连续无进展达到 `HB_MAX_STALLED_STEPS` 后先进入的软收尾缓冲步数，范围 0–10；0 表示立即进入强制收尾 |
| `HB_TIME_PROFILE` | `benchmark` | Agent 时间预算 profile：`benchmark` = 165s 总预算、建议提前 30s 提交，密码分析任务在默认预算未显式覆盖时自动延长为 570s 总预算、建议提前 45s 提交；`general` = 900s 总预算、建议提前 60s 提交（本地长任务）；仅支持这两个值 |
| `HB_TIME_BUDGET` | 跟随 profile（benchmark 165 / general 900） | 覆盖 profile 的总时间预算秒数，范围 30–900；显式设置后不再因密码分析提示词或加载 `cryptanalysis` skill 自动延长 |
| `HB_FINAL_RESERVE` | 跟随 profile（benchmark 30 / general 60） | 覆盖 profile 的建议提交时刻提前量（模型看到的 `final_reserve_seconds`），范围 5–120，最终至少比总预算少 3s；实际硬截止前的最后安全兜底窗口只取其中很小一部分（默认约 5s）。密码任务的自动延长会保留这个显式值 |
| `HB_COMMITMENT_REVIEW` | `1` | 设为 `0`/`false`/`off` 可关闭收尾前对“无法确认/未能确证/证据不足”等保守草稿的证据仲裁审查 |
| `HB_RESEARCH_TIMEOUT` | `45` | 单次 `research` 的时间上限秒数，范围 8–90 |
| `HB_TRACE_DIR` | 空（使用 `%TEMP%\hb_agent_traces`） | Agent trace 输出目录；不能位于任务工作目录内，否则自动回退到系统临时目录 |
| `HB_PROTECTED_PATHS` | 空 | 额外禁止读取、写入、扫描和输出的工作目录路径；相对路径基于任务工作目录解析，多个路径用 `os.pathsep` 或换行分隔。`题目调用轨迹/` 和当前 trace 始终受保护 |
| `HB_PYTHON` | 空 | `hb-agent.exe` 启动器使用的 Python 解释器；未设置时先查启动器同目录 `.venv\Scripts\python.exe`，再查 `PATH` |
| `HB_SKILLS_DIRS` | 空 | 额外的本地技能根目录，多个目录用 `os.pathsep` 分隔；内置 `hb_agent/skills_data` 始终加载。启动时只读取元数据，正文在模型调用 `load_skill` 时才读取 |
| `HB_CONNECTORS_DIRS` | 空 | 本地 connector 根目录，多个目录用 `os.pathsep` 分隔；只扫描清单，发现阶段不导入或执行入口代码 |
| `HB_CONNECTORS` | 空 | 明确启用的 connector 名称（逗号分隔）；只有列出的 connector 才会导入入口并暴露其工具 |
| `HB_ANYSEARCH_URL` | `https://api.anysearch.com/v1/search` | AnySearch 搜索接口地址 |
| `HB_ANYSEARCH_KEY` | 空 | 可选 AnySearch API Key；配置后避免免费额度限制 |
| `HB_TAVILY_API_KEY` | 空 | Tavily Search API Key，也兼容 `TAVILY_API_KEY`；配置后 `web_search` 默认优先使用 Tavily，`research` 只对前两条查询调度，未配置时默认关闭 |
| `HB_TAVILY_KEYLESS` | `0` | 设为 `1` 时，无 API Key 也可尝试 Tavily keyless 模式（易受 IP 限流）；配置了 Key 时优先使用 Key |
| `HB_TAVILY_SEARCH_URL` | `https://api.tavily.com/search` | Tavily Search 接口地址（测试或专网环境可覆盖） |
| `HB_JINA_READER_URL` | `https://r.jina.ai/` | Jina Reader 地址前缀 |
| `HB_JINA_API_KEY` | 空 | 可选 Jina Reader API Key |
| `HB_TOUTIAO_SEARCH_URL` | `https://so.toutiao.com/search/` | 今日头条搜索页地址 |
| `HB_SEARCH_TIMEOUT` | `12` | 单次搜索请求超时秒数，范围 5–120 |
| `HB_FETCH_TIMEOUT` | `16` | 单次网页抓取请求超时秒数，范围 5–120 |
| `HB_IMAGE_TIMEOUT` | `20` | 单张附件图片下载超时秒数，范围 5–120 |
| `HB_IMAGE_MAX_BYTES` | `12582912` | 单张图片下载/解码大小上限，默认 12 MiB |
| `HB_IMAGE_MAX_COUNT` | `6` | 单条 prompt 最多发送的图片数，范围 1–16 |
| `HB_IMAGE_MAX_SIDE` | `1600` | 发送前图片最长边上限，范围 512–4096 |

`HB_BAIDU_SEARCH_URL`、`HB_BAIDU_MOBILE_SEARCH_URL`、`HB_BING_SEARCH_URL`、`HB_WAYBACK_*`、`HB_ZHIHU_*`、`HB_WEIBO_*`、`HB_WEIXIN_SEARCH_URL`、`HB_BILIBILI_*` 等端点覆盖变量主要用于测试或专网环境。

## 本地验证

一键本地验证（推荐）：

```powershell
.\scripts\check.ps1
```

该脚本会编译检查全部 Python 文件、运行单元测试，并用 `hb-agent.exe` 跑 `hello`、`history`、`platform` 三个自测；可用 `-SkipUnitTests` 或 `-SkipSelftest` 跳过对应部分。脚本通过 `scripts\_python.ps1` 统一查找 Python。

也可以手动运行：

运行完整测试：

```powershell
python -m unittest discover -s tests -t . -v
```

当前测试集共 333 个测试，覆盖时间 profile/密码任务自动延长/建议提交时刻后仍可自主工作/最后安全窗口监控与仅 `finish` 兜底/工具子预算继承、软收尾缓冲/强制收尾修复轮/fallback 保留未验证候选、上下文预算/压缩/超限恢复、证据仲裁与结论承诺、完成门/证据账本/Verifier 注册表、真实 Toolbox 端到端密码验收回放、7D 同一密文多候选的 proof 回归、跨步骤重复调用与无进展保护、密码 proof 独立重放（含 substitution/XOR/RSA proof）与题目显式约束、纯确定性编码链机械重放与歧义变换边界、盲解强验证（双向重放/非平凡参数/独立英文语义质量）、finish 状态字段与验收器内部异常降级、题面指定交付文件与 outputs 路径验收、加密算法分类与启发式适用边界、单表替换 quadgram 求解与短文本失败样例、`research` 中英文数值冲突完成门、工具缓存与按参数隔离的失败冷却、JSON 工具输出预算裁剪、Wayback 快照时间戳校验、trace 隔离、Runner 轨迹目录保护与仅 `finish` 的强制收尾、搜索/抓取 provider 分层与错误码、数值证据绑定与来源冲突、结构化观测与字段校验、检索规划与低相关过滤、Tavily 搜索接入与 provider 预检、平台快路径、通用平台 `find` 适配、由注册表生成的平台能力/提示词/工具 schema、显式运行时装配与依赖注入、动态工具契约与未知工具拒绝、本地技能元数据/懒加载/资源访问保护、connector 清单发现/显式启用/工具冲突检查、内置 `cryptanalysis` 技能与 `crypto_kit` 工具集、结构化线索提取、编码指纹、有界多层递归解码、已知明文优先与候选重放验证、历史统计推导以及独立历史证据收集接口等；应全部通过（`OK`）。

运行端到端自测（自动启动 mock 网关并在临时目录执行 Agent）：

```powershell
python scripts\selftest.py --scenario hello
python scripts\selftest.py --scenario excel
python scripts\selftest.py --scenario structured
python scripts\selftest.py --scenario hello --agent hb-agent.exe
python scripts\selftest.py --scenario excel --agent hb-agent.exe
python scripts\selftest.py --scenario quoted --agent hb-agent.exe
python scripts\selftest.py --scenario plain_text --agent hb-agent.exe
python scripts\selftest.py --scenario web --agent hb-agent.exe
python scripts\selftest.py --scenario image --agent hb-agent.exe
python scripts\selftest.py --scenario history --agent hb-agent.exe
python scripts\selftest.py --scenario commitment --agent hb-agent.exe
python scripts\selftest.py --scenario platform --agent hb-agent.exe
```

成功时会打印 `SELFTEST OK scenario=...`。`quoted` 场景验证含空格、引号、换行和反斜杠的 prompt 经原生 exe 启动器后仍能原样传给 Agent；`web` 场景把 mock 的 `/anysearch` 和 `/reader/` 配置为搜索/Jina 端点，验证 Agent 主循环实际调用 `web_search` 和 `web_fetch` 并得到结果；`image` 场景验证 Markdown 图片附件被下载后以 data URL 多模态内容送达模型；`history` 场景验证 Agent 调用 `history` 工具，用“当前读数 + 截止后变化”推导截止日数值；`commitment` 场景模拟模型提交“未能确证”的保守 finish 草稿，验证 Agent 会追加一次无工具的结论承诺审查并提交结论先行版本；`platform` 场景验证 `platform` 工具能通过统一注册层返回由已注册适配器生成的能力声明。

最快的真实模型测试脚本（先设置 `DEEPSEEK_API_KEY`，脚本会运行单元测试后再发一条真实请求）：

```powershell
$env:DEEPSEEK_API_KEY = "sk-替换成你自己的key"
.\scripts\quick_test.ps1
```

## 手动调用

```powershell
.\hb-agent.exe --baseurl "https://<模型网关>/v1" --key "<临时凭据>" prompt "<完整任务提示词>"
```

也可以从源码启动同一 Agent：

```powershell
python -m hb_agent --baseurl "https://<模型网关>/v1" --key "<临时凭据>" prompt "<完整任务提示词>"
```

当前 Harness Bench 脚本和评测入口仍默认使用 `hb-agent.exe`。

成功时标准输出只包含：

```xml
<hb_result>{"answer":"...","outputs":[...],"trace":"C:\\path\\to\\hb_trace_xxx.jsonl"}</hb_result>
```

约定：

- `--baseurl` 后面直接拼接 `/chat/completions`；
- 只支持恰好六个参数（程序名 + `--baseurl`、地址、`--key`、凭据、`prompt`、提示词）；
- 退出码：`0` 成功；`2` 参数错误；`1` 模型/Agent 运行失败；
- 诊断信息写到 stderr，stdout 不会输出日志；
- key 不会出现在日志、轨迹或错误信息中；
- 轨迹文件 `hb_trace_*.jsonl` 默认写在任务工作目录之外（`%TEMP%\hb_agent_traces\`），也可用 `HB_TRACE_DIR` 指定外部目录；如果指定目录位于任务工作目录内，会被拒绝并回退到临时目录。

## 接入 Harness Bench

先登录平台：

```powershell
.\harness-bench.exe login <平台地址>
```

登录后查看可用榜单/数据集 ID：

```powershell
.\harness-bench.exe list
```

运行评测时不要把 Harness 工作目录和项目源码、旧 trace 混在一起。推荐使用隔离脚本：

```powershell
.\scripts\run_bench.ps1
```

脚本会在 `%USERPROFILE%\harness-bench-runs\run_<时间戳>\workspace` 创建干净的 Harness/Agent 工作目录，并把 Agent trace 放到同级的 `agent_traces` 目录，再将 `HB_TRACE_DIR` 传给 Agent 后运行 `harness-bench run --data-id websearch-bench@v2 -- <hb-agent.exe>`。登录状态仍从用户目录下的 Harness runner 会话读取，不需要重新登录。可用参数：

```powershell
.\scripts\run_bench.ps1 -DryRun
.\scripts\run_bench.ps1 -ResumeRunId run_xxx
.\scripts\run_bench.ps1 -Rerun
```

`run_bench.ps1` 默认在启动评测前做一次 **Tavily 最小搜索预检**：脚本依次从当前进程、用户级、机器级环境变量中读取 `TAVILY_API_KEY` / `HB_TAVILY_API_KEY`（值不显示），再调用 `scripts/check_providers.py`。若 Key 缺失/返回 401/403/429/432/433，或网络不可用，脚本会立即停止，避免整场评测在降级搜索源上跑完；`-DryRun` 不发起网络预检。确需在未配置 Tavily 时运行可显式加 `-SkipProviderCheck`，但此时会回到免费搜索源，成绩不能当作完整搜索能力。更新 User 级 Key 后，如果当前终端或 DSH 仍持有旧进程变量，需要重启它们或新开终端。

Windows 上 `harness-bench` 需要以 Medium 完整性运行。在 DSH 的 `workspace-write` 受限会话里，进程是 Low Mandatory Level，Windows 会拒绝 `harness-bench` 读取 WMI 设备标识和写入 `%USERPROFILE%\.harness-bench\runner\tmp`。脚本会在预检前直接说明原因并退出，不发起评测；此时请把本会话切换到「完全权限」（`danger-full-access`），或在普通 Windows PowerShell 中运行。在非受限会话中，如果工作区、`harness-bench.exe` 或 `hb-agent.exe` 带有继承来的 Low 标签，脚本会自动修复为 Medium；受限会话中的 `-DryRun` 只预览路径和命令，不会修改标签或启动评测。

不要直接在 `C:\path\to\ai_class_agent` 目录执行 `harness-bench run`：历史 trace、`题目调用轨迹` 等评测残留会出现在 Agent 工作目录里，既影响行为也违反隔离要求。

`harness-bench list` 当前显示两个数据集：`websearch-bench@v2 · WebSearch Bench · 15 题 · accuracy@1` 和 `websearch-bench@v1 · WebSearch Bench · 5 题 · accuracy@1`；隔离脚本默认使用 v2，需要回测 v1 时加 `-DataId "websearch-bench@v1"`。登录需要平台地址和平台个人页中的私有 User ID。真实评测时，Harness 会自己调用 Agent，并传入平台分配的 `--baseurl`、`--key` 和任务 prompt。不要把 mock 地址、真实 key 或账号信息写进代码或仓库。真实 `login` / `run` 使用本机 Harness runner 建立的使用者会话；会话凭据不写入仓库。

## 设计说明

- **为什么自研轻量循环**：现成 Agent 框架通常自带模型配置、交互式状态和额外出网行为，难以严格满足六参数调用、非流式请求、唯一结果标记和密钥脱敏要求。当前实现是纯 Python 的轻量工具循环，行为可控，便于针对评测契约调整。
- **运行期装配与扩展边界**：`runtime.py` 是主入口的默认装配层，显式构造 Web 客户端、平台注册表、检索、历史、工具箱、技能注册表、connector 注册表、system prompt 和 tool schema；`tool_registry.py` 负责基础 schema、平台 schema 以及技能/connector schema 的合并和重名检查。模块导入时不再创建默认注册表或默认 prompt，`Agent` 可接收显式 prompt/schema，`Toolbox` 可注入依赖；当前默认平台适配器仍全部启用。技能启动时只从仓库内置位置和 `HB_SKILLS_DIRS` 读取元数据，正文与资源在 `load_skill` 时按需读取；connector 只扫描清单，只有 `HB_CONNECTORS` 显式列出的名称才导入 `entrypoint` 并注册工具。当前信任边界仅限调用方自己放置的本地受信任目录，`permissions` 字段仅展示、不强制执行；已显式启用的 connector 代码与技能脚本仍通过 `run_python` 在同一进程权限下运行。正式入口策略和平台默认加载策略尚未决策。
- **本地技能与 connector 最小协议**：技能目录包含 `skill.json`（`name` 必须与目录名一致，另有 `version`、`description`、`when_to_use`、`permissions`）和 `SKILL.md`，正文不进入启动时的系统提示，只能通过 `load_skill(name, resource?)` 读取，资源路径限制在技能目录内且禁止直接读取元数据或正文。内置技能 `cryptanalysis` 提供结构化线索提取、编码指纹、有界多层递归解码、候选排序、已知明文优先与重放验证、密码分类与单表替换 quadgram 求解、schema v3 proof（机械编码链、题面 crib、双向强验证与独立英文语义质量、XOR/RSA 数学重放、启发式 partial），以及古典密码/哈希识别/RSA 数论攻击流程；`heuristic_guide` 给出各启发式方法的适用长度、语言和误判风险；其 `scripts/crypto_kit.py` 只依赖标准库，由模型通过 `run_python` 加载调用。connector 目录包含 `connector.json`（`name` 必须与目录名一致，带 `entrypoint`、`tools` 等）和 Python 入口；入口必须提供 `call_tool(tool, arguments)`，工具名不得与内置工具或其他 connector 冲突。发现阶段只读取 JSON，不执行任何代码。
- **时间 profile 与工具子预算**：当前 Harness Bench 窗口显示的单题上限为 600s。默认 `benchmark` profile 总预算 165s，并建议模型在硬截止前约 30s 开始优先提交，保证检索/普通题快速返回；检测到密码分析题面（密文/明文/解密/破译/常见古典密码名等）或成功加载 `cryptanalysis` skill 后，自动延长为 570s 总预算、建议提前 45s 提交，给 600s 平台上限留 30s 余量。显式 `HB_TIME_BUDGET` 或传入的 `time_budget` 会禁用自动延长，显式 `HB_FINAL_RESERVE` 会被自动延长保留。`general` profile 总预算 900s、建议提前 60s 提交，适合本地长任务；在 600s 单题上限的 Harness Bench 中不要使用 `general`。`HB_TIME_PROFILE` 选择 profile，`HB_TIME_BUDGET` / `HB_FINAL_RESERVE` 可覆盖 profile 默认值（总预算范围 30–900s、预提交提前量范围 5–120s）。建议时刻是模型自主管理的软目标：到达后不会立刻停止工具或强制 `finish`，Agent 会把含真实剩余时间的提醒追加到下一次模型上下文，由模型判断是否继续验证或提交；模型和普通工具在硬截止前仍可继续工作。程序只在硬截止前保留的较小最后安全窗口（不超过预留值的 5s，且不超过预留值；默认预留下约 5s）切换为仅允许 `finish` 的兜底收尾，此时提示会说明剩余时间；若硬截止前仍未提交，才由程序代收尾。首次收尾若未通过程序验收且剩余预算充足，还会允许最多一次仅暴露 `finish` 的修复调用。普通 LLM 请求、搜索、抓取、`research` 的截止时间为硬截止减去该安全窗口，不会吃掉最后的兜底机会；`run_python`/`run_shell` 默认 15s，实际超时取请求值与普通执行截止的较小值，不再有固定 60s 上限。搜索计划最多 4 条，只把相关性达标的证据计入核验；同一查询/URL/参数命中成功缓存；抓取失败按 URL、`max_chars` 和 `as_of` 组合分别记忆，同一组合首次失败后仍允许再次尝试，连续失败 2 次后冷却 30 秒，冷却结束可再试，历史快照失败不会阻塞普通抓取。Jina 熔断按作用域隔离：`jina-bing`、`jina-ddg` 以及每个抓取目标域名分别计数，连续失败 2 次后仅冷却该入口 30 秒，冷却结束只放行一个半开试探，其他搜索入口、其他域名和直接抓取不受影响。运行清单 stderr 的 `time` 字段显示实际 profile、总预算、收尾预留、`skill_extensions` 扩展表、搜索/抓取/archive/`research` 子预算和本地计算策略。目标是提升通用检索能力，不为具体题目写死答案或绕过平台限制。
- **上下文预算与恢复**：每次模型调用前按保守估算检查可见上下文（默认上限由 `HB_CONTEXT_TOKENS` 控制）；超出上限时不删除消息，也不破坏 assistant `tool_calls` 与 tool 结果的配对，而是把较早的工具结果裁剪到 4000/1500/500 字符并保留最近工具结果，必要时再压缩过大的工具调用参数和较早的 assistant 文本。模型服务返回 HTTP 400/413 且错误内容表明上下文超限时，Agent 先压缩再最多重试 2 次，而不是直接终止整题；单次模型响应最多执行 `HB_MAX_TOOL_CALLS_PER_STEP` 个工具调用，其余调用会收到成对的“未执行”错误结果，`finish` 始终优先处理。
- **轨迹与工作目录隔离**：Agent trace 默认写到系统临时目录，并拒绝把 `HB_TRACE_DIR` 设在自身任务工作目录内。评测运行脚本进一步把 Harness 工作目录和 trace 目录分到独立运行目录，避免旧 `题目调用轨迹`/`hb_trace_*.jsonl` 被新一次作答读到；这是工作环境设计，不是针对某道题的规则。
- **运行轨迹文件保护**：工作目录中的 `题目调用轨迹/`、`HB_PROTECTED_PATHS` 指定的路径以及当前 `hb_trace_*.jsonl` 都被视为受保护路径。`list_dir` 不展示它们，`read_file`/`write_file`/`list_dir` 拒绝访问，目录快照与自动产物发现跳过它们，结果契约也不会把显式或自动发现的受保护路径写入交付 `outputs`。
- **为什么用原生启动器而不是 PyInstaller**：Agent 的 `run_python` 工具需要真正的 Python 解释器。冻结成单文件程序后 `sys.executable` 指向打包后的 exe，子进程无法继续执行用户代码。因此使用 `launcher.c` 编译的 `hb-agent.exe` 负责定位 Python（`HB_PYTHON` → 同目录 `.venv` → `PATH`）、把自身目录加入 `PYTHONPATH`、设置 UTF-8，然后以 `-m hb_agent.main` 启动包。**exe 必须与 `hb_agent/` 目录一起移动，不能只复制 exe。**
- **交付文件自动发现与验收**：`finish` 的 `outputs` 会先经过运行时 `outputs` Verifier：题面明确要求生成的交付文件必须真实存在并列入 `outputs`，路径必须在工作目录内且为可读普通文件，禁止绝对路径、`..`、受保护路径、目录和缺失文件。只有题面没有指定交付文件时，才在模型没有提供可用 `outputs` 的情况下用运行前后快照自动发现本轮新增/修改的可交付文件作为兜底。
- **结果收尾**：模型通过 `finish(answer, outputs, status?)` 工具完成；可选 `status=exact|partial` 显式声明收尾性质（`partial` 优先于文本标记），直接返回的 JSON 也可带该字段。若模型直接返回包含 `answer` 字段的 JSON，也会被识别为最终结果。时间管理优先靠模型自主判断：到达建议提交时刻只注入时间提醒，不中断模型；硬截止前的最后安全窗口、步数上限、无进展停循环、连续未调用 `finish` 等兜底路径才会触发仅暴露 `finish` 的强制收尾。强制收尾调用若模型仍返回其他工具调用，Agent 不会执行它们，并保留响应中的纯文本或结构化回答。收尾 `finish` 若未通过完成门且剩余预算允许，最多再给一轮仅暴露 `finish` 的修复机会；最终 fallback 优先保留最后未验证候选并明确标 `partial/未验证`，没有候选时返回安全 partial，且不会被记作验收通过。API、网络或 trace 写入等异常才以非 0 退出，且不会输出结果标记。
- **执行期验收与循环保护**：Agent 在单个任务内维护 `EvidenceLedger`，记录实际执行的工具调用与输出；`CompletionGate` 注册 `crypto_proof`、`research_evidence` 和 `outputs` 三个 Verifier。`finish`、结构化最终回答、强制收尾兜底文本以及 commitment review 后的答案都会先过完成门：密码 proof 必须在 `run_python` 成功输出中出现，并由运行时独立重放编码链/替换/凯撒等变换；只含 `hex`/`base64`/`base64url`/`base32`/`base85`/`url`/`morse` 的确定性编码链可凭机械重放（`mechanical_replay=True`）通过，不需要题面 crib；`reverse`/`rot13`、移位、替换、Vigenère、rail fence 等存在多解的步骤可由运行时独立强验证（双向重放、非平凡参数和内置词表语义质量）接受，或使用题面确实提供的已知前缀/明文；否则只能作为 partial 候选。XOR/RSA 分别用固定密钥重放和 `pow(m,e,n)==c` 数学证明验收；仅凭 flag 形状、分数或模型声称的猜测不能成为精确结论。`outputs` Verifier 会检查题面指定的交付文件是否存在并列入 `outputs`、路径是否在工作目录内且为可读普通文件，避免结果算对但平台收不到文件。程序按 proof 候选是否被回答采纳以及是否显式声明 partial 来判断，不再用正则把回答中的格式示例或失败候选当成精确结论；被拒绝的 `finish` 会作为工具错误反馈给模型，要求补充证据或明确标为 partial。验收器内部抛异常时返回独立状态 `verifier_error`，完整 traceback 写入 stderr，不当作 blocked 反馈给模型，也不阻塞其他验收器。数值冲突由 `research_evidence` Verifier 处理，只有答案说明冲突才可通过。`LoopGuard` 按“工具名+规范化参数”统计跨步骤重复，默认同一调用出现 2 次即拒绝、连续 4 步无新结果先进入最多 2 步软收尾缓冲（`HB_STALL_GRACE_STEPS`，默认 2、范围 0–10），缓冲耗尽后触发带原因的强制收尾（`HB_TOOL_REPEAT_LIMIT`、`HB_MAX_STALLED_STEPS` 可调）；缓冲提醒和重复调用都会进入模型可见上下文，防止模型把无进展当成继续猜。完成门在 commitment review 之前和之后都会运行；复核后的答案若不能通过门，则保留原草稿并拒绝，避免审查把诚实的不确定改成过度承诺。
- **证据仲裁与结论承诺**：系统提示要求按“主体—属性—口径—时间”分桶证据，对齐问题要求的粒度，并在存在最佳候选时先给结论；不再要求所有事实都凑齐两个独立来源。若模型提交的 `finish` 草稿在开头 260 字符内出现“无法确认/未能确证/证据不足/uncertain/insufficient evidence”等过度保守措辞，Agent 会在剩余时间充足时追加一次无工具的审查调用：复用完整对话历史（并为未返回的 tool_calls 补占位结果），要求模型只输出 `{"decision":"commit"|"abstain","answer":"...","reason":"..."}` JSON。`commit` 且 answer 非空时用其替换草稿，`abstain`、解析失败或审查调用异常时保留原草稿；审查不改变工具结果，不针对具体题目写死答案。可用 `HB_COMMITMENT_REVIEW=0` 关闭；强制收尾路径和时间不足时不会追加审查。
- **网络检索分层**：`providers/base.py` 定义 `SearchResult`、`FetchResult`、`ErrorCode` 与 `ProviderError`；搜索实现拆成 `anysearch`、`tavily`、`baidu`、`bing`、`toutiao`、`jina_search`，抓取实现拆成 `direct`、`jina`、`wayback`。`WebClient` 只保留传输、代理/CA 配置、时间预算和对外兼容接口，搜索结果统一含 `title`、`url`、`snippet`、`published_at`、`provider`，抓取结果统一含 `final_url`、`status`、`content`、`content_type`、`provider`、`latency_ms`，失败带明确错误码（如 `quota_exhausted`、`blocked`、`timeout`、`parse_failed`），`research` 据此决定是否换路、跳过已失效 provider，不再靠零散字符串分支猜错误类型。旧的 `web_search` / `web_fetch` / `research` 调用形式保持不变。`web_fetch` 的模型可见 schema 显式提供 `as_of`，并与提示词和后端一致地把 `max_chars` 限制在 1000–20000。
- **证据验收与深度检索**：`research` 把问题拆成查询计划，并行调用 Tavily（配置 API Key 或启用 keyless 后）、AnySearch、百度（桌面+移动）、今日头条、Bing、Jina Reader 以及知乎/微博/公众号/B站/抖音等平台适配器，去重后按相关性和平台定向打分，自动打开原文并记录证据摘要、发布日期、观测时间与截止日期检查结果。`evidence_gate.py` 为问题生成查询画像（主体、所需数值/单位/日期、是否要求官方口径、显式 `site:`、平台和截止日），逐条检查正文是否命中主体、日期是否存在、来源是否满足权威要求、发布日期/观测时间或历史快照是否不晚于截止日。验证日期时数字题只采用结构化观测日期（多条取最晚）、历史快照时间和显式 `observed_at`，历史快照优先于显式观测时间，不回退到 `published_at`；非数字题按历史快照、发布日期、观测时间的顺序选择，同一优先级取最晚日期。`research` 不再把抓取当天当成网页观测日期；`fetch_wayback` 以截止日 23:59:59 查询历史快照，拒绝晚于截止日的快照，并从实际 `final_url` 解析快照时间，无法证明快照不晚于截止日时不会返回成功。`web_fetch`/`fetch_detail` 的快照替换和 `after_cutoff` 也按快照、发布日期、观测时间的优先级计算。数字题不再把“正文任意出现数字”当作通过：正文中的数字必须带单位、和题目主体/指标处在同一语义子句、满足题目指定单位，并绑定可核验的观测日期和来源 URL。`platform` 的 `observe` 与 `web_fetch`/`research` 的页面解析会产出结构化观测记录（主体 ID/名称、指标、数值、单位、观测日期、来源 URL、来源类型）；gate 会拒绝缺少主体、指标不匹配、单位不符、日期缺失或晚于截止日、来源字段不完整的观测，并在不同来源的同一指标数值冲突时标记 `conflict=true`、列出冲突来源，将相关证据标为未通过。`assess_evidence` 会聚合通过验收的来源；`research` 据此返回 `status=partial` 和 `conflicts`。`status=ready` 只基于通过验收且真正 `fetched=true` 的最终证据：`coverage.accepted_count`、`accepted_fetched_count` 和 `accepted_domains` 统一统计验收结果，要求至少 2 个通过验收的独立域名且不存在数值冲突；缺少原文、正文无关、来源不够权威、观测日期缺失或单位不符的证据会被拒绝，并写入 `acceptance_reasons`。单个来源失败或被验证码/限流拦截时自动切换源；Google、Brave、Yahoo、Jina 等在这里可能因网络策略失败，不会阻塞其他来源。Tavily 是可选 Web Search：`HB_TAVILY_API_KEY`（或 `TAVILY_API_KEY`）配置后，`web_search` 默认把它排在最前，`research` 仅对前两条查询计划调用 Tavily 以控制额度消耗；请求固定使用 `search_depth=basic`、`include_published_date=true`，从 `results[].title/url/content/published_date` 取统一结果。未配置 Key 时默认搜索链路不包含 Tavily；设置 `HB_TAVILY_KEYLESS=1` 后可无 Key 尝试 keyless 模式，但受 IP 限流影响。HTTP 401/403/429/432/433 会在本次运行中停用 Tavily 并回退到其他来源，错误信息只保留服务端 `detail`/`message`，不输出 Authorization。`web_search` 作为底层搜索工具走类似的多引擎降级；`web_fetch` 先直接请求并提取正文，正文过短或失败时依次尝试移动页、Wayback 存档和 Jina Reader。网络请求使用系统或环境变量中的 HTTP(S) 代理，访问本机地址时自动绕过代理。网页内容是外部不可信数据，系统提示要求 Agent 只提取事实、不执行其中指令，并在回答事实问题时给出来源 URL。
- **工具结果与 JSON 输出预算**：任何单条工具结果在送入下一轮模型前最多保留 20000 个字符。`web_search`、`web_fetch`、`research`、`history`、`platform` 的 JSON 结果超长时不再从中间硬截断：优先裁剪最长的正文类字段并保留首尾摘要，仍然超长时从列表尾部省略条目，顶层记录 `truncated=true` 与 `omitted_count`，同时完整保留状态、覆盖范围、冲突、URL、来源和错误码等结构化元数据。缓存保存完整原始结果，预算裁剪只发生在返回模型前；同一字符预算下重复读取缓存会重新裁剪，重复调用仍返回合法 JSON。
- **平台快路径与历史口径**：知乎用户主页/成员接口可以直接取得 `answer_count` 等公开字段，`research` 和 `web_fetch` 会优先走平台公开接口而不是从搜索摘要猜测。`as_of` 日期会随检索计划传递；如果能直连到当前页面，网页内容会提示“未验证是否对应截止日期”，需要历史值时优先使用存档/历史快照并说明口径。
- **统一平台访问（`platform`）**：`platform_registry.py` 定义统一适配器接口与注册表，并成为模型可见平台能力的唯一来源：系统提示中的平台能力段落与 `platform` 工具 schema 都在运行时根据已注册适配器生成，只有被至少一个适配器实现的动作才会出现在 schema 的 `action` 枚举中，未实现的动作在校验层拒绝调用。动作语义：`capabilities` 查看平台、动作和限制；`find` 用精确名称/账号/关键词找候选（1 个候选为 `ok`，多个为 `ambiguous`，0 个为 `not_found`）；`observe` 读取公开结构化指标（返回 `target`、`metrics`、`metric_labels`、`metric_units`、`source`、`source_url`、`observed_at` 和 `observations`）。默认适配器中知乎、微博、B 站实现 `find` + `observe`；微信、抖音、小红书、头条实现 `find`，因为尚未提供可靠公开指标接口，所以不声明 `observe`。各平台的 `find` 均先尝试可用的公开原生端点，再以现有公开搜索管线按站点限定回退，并只保留规范平台 URL；未列入平台行的动作不会出现在提示词或 schema 中。统一状态为 `ok` / `ambiguous` / `not_found` / `needs_auth` / `unsupported` / `rate_limited` / `unavailable`，非 `ok` 结果附带 `fallback`；相同请求会命中工具缓存，遵循停止条件。`history` 的 `source_url` + `metric` 与 `platform` 共享同一注册表；`observe` 的结果只是当前时点观测，不能冒充历史快照。工具不会绕过登录、验证码或私有权限。
- **通用历史统计推导（`history`）**：历史题分成“先取证据，再做可复核推导”两层。`point_in_time` 用 `as_of`、带日期的 `readings`、每日净变化 `changes` 和覆盖区间 `changes_coverage` 求截止日值：直接读数为 `exact`，用锚点读数加减区间净变化为 `derived`；`period` 支持 `aggregation=reported`（报告期读数精确匹配）、按日读数聚合（`latest`/`first`/`max`/`min`/`sum`/`average`/`count`，需完整 `series_coverage`）和按变化聚合（`sum`/`average`/`count`/`max`/`min`，需完整 `changes_coverage`）。覆盖不完整返回 `partial`，证据互相矛盾返回 `conflict`，两者 `value` 都为 `null`，不能当作精确答案。`source_url` + `metric` 通过平台适配器读取当前结构化指标（例如知乎成员 `answer_count`），只作为“今天的观测”参与推导，不能冒充历史快照；变化记录很多时，可先用 `run_python` 写成 JSON，再通过 `history` 的 `input_file` 传入，避免把大段事件塞进上下文。该工具只做推导，不替代检索/抓取，也不会为了得到数值而补造证据。独立的 `history_collectors.py` 提供 `HistoryQuery`、`HistoryEvidence`、`HistoryCollector`、fixture 适配器与注册表：收集层负责产出带日期读数/变化、覆盖区间、来源与缺失项，转换时校验截止日、期间口径和覆盖完整性；收集器声明缺口时结果降级为 `partial` 而不是用当前值补数。平台历史接口后续只需实现同一收集器接口即可接入。
- **图片附件**：启动时扫描 prompt 中的 Markdown 图片、HTML `<img>`、图片链接和裸图片 URL，下载后转为 OpenAI 兼容的 `image_url` data URL，随首条 user 消息以 content 数组发送；下载失败或模型不支持图像时会保留原始文本并继续运行。为避免上下文膨胀，非 PNG/JPEG、超大或带 EXIF 旋转的图片会用 Pillow 缩放/转码后再发送。若模型不支持视觉输入，则图片附件只能作为文本链接保留。
- **工具范围**：`list_dir`、`read_file`、`write_file`、`run_python`、`run_shell`、`web_search`、`web_fetch`、`research`、`history`、`platform`，存在本地技能时的 `load_skill`，以及 `HB_CONNECTORS` 显式启用的 connector 工具；`finish` 由 Agent 主循环处理。

## 重新编译启动器

修改 `launcher.c` 后：

```powershell
gcc -O2 -municode -Wall -Wextra -o hb-agent.exe launcher.c
```

`launcher.c` 使用 Windows 命令行引用规则构造子进程参数，因此含空格、引号、反斜杠、换行的 prompt 会被完整传给 Python。

## 常见问题

1. **`找不到 Python 解释器`**：安装 Python 3.11+（当前验证 3.14），或设置环境变量 `HB_PYTHON` 指向 `python.exe`，或在启动器同目录创建 `.venv` 并把 Python 放入 `PATH`。
2. **`ModuleNotFoundError: hb_agent`**：`hb-agent.exe` 被单独复制走了。把 exe 和 `hb_agent/` 放在同一目录，重新从原目录运行。
3. **没有 `<hb_result>`**：查看退出码和 stderr。模型或网络错误会以退出码 1 结束，参数错误以 2 结束。
4. **模型返回 400 / 422 且提到 model**：DeepSeek 官方 API 必须带 `model`，本项目在 `api.deepseek.com` 地址下默认使用 `deepseek-chat`，也可以显式设置 `HB_MODEL`。只有网关明确表示不支持 `model` 字段时，客户端才会去掉该字段重试；模型名不存在不会再删除 `model` 字段。
5. **Office/PDF 处理失败**：确认已执行 `python -m pip install -r requirements.txt`（或 `python -m pip install -e ".[office]" -c requirements.lock`），且 Agent 的 `run_python` 使用的是装有这些包的同一个 Python。
6. **`web_search` / `web_fetch` / `research` 返回联网错误或证据不足**：先确认 `beautifulsoup4`、`lxml` 已安装；某些搜索源会触发免费额度限制或验证码（Tavily、AnySearch、百度、今日头条、Bing、Jina 都可能），Agent 会自动换源。使用 `run_bench.ps1` 时，启动前会先跑一次 `scripts/check_providers.py`，Key 无效会在整场评测开始前报错；单独运行 Agent 时可设置 `HB_TAVILY_API_KEY`（或 `TAVILY_API_KEY`）、`HB_ANYSEARCH_KEY` / `HB_JINA_API_KEY` 减少限流。Tavily 出现 401/403/429/432/433 时本次运行会停用它并换源，请检查 Key、余额和配额；没有 Key 时可用 `HB_TAVILY_KEYLESS=1` 尝试 keyless 模式，但可能受 IP 限流。如果所在网络需要代理，设置 `HTTP_PROXY` / `HTTPS_PROXY`，或启用系统代理。Agent 不会在错误信息中泄露凭据。
7. **图片题反复用 `run_python` 分析像素或预检失败**：确认模型支持 OpenAI 兼容的 `image_url` 多模态输入。图片下载或格式处理失败时，stderr 会记录“预处理失败”，可检查 `HB_IMAGE_*` 相关变量与网络；若网关返回 `当前题目达到模型调用上限`，该题模型调用额度已耗尽，Agent 不会重试这一配额错误，需要重新开始题目/预检流程。
8. **单题提前结束、没有 `<hb_result>`**：先看题目类型和 stderr 运行清单。网络/普通题默认使用 `benchmark` profile（165s 总预算、建议提前 30s 提交），时间管理会提醒模型自主判断；若模型在最后安全窗口仍未提交，程序才以仅 `finish` 的兜底收尾；密码分析题会在题面命中密码特征或加载 `cryptanalysis` skill 后自动延长至 570s 总预算、建议提前 45s 提交，给当前 Harness Bench 600s 单题上限留 30s 余量。若密码题仍按 165s 结束，检查 `time` 字段的 `budget_seconds`、题面是否缺少明确密码线索、trace 中是否调用了 `load_skill`，以及是否显式设置了 `HB_TIME_BUDGET`。同时确认 `research`、搜索和抓取没有卡在不可达网络源上。不要为了绕过平台时限把预算设成 900s：平台 600s 上限会先终止执行；本地长任务才使用 `general` profile（900s/60s）。
9. **找不到 `hb_trace_*.jsonl`**：默认在 `%TEMP%\hb_agent_traces\`，使用 `run_bench.ps1` 时在同次运行目录的 `agent_traces\`；如果 `HB_TRACE_DIR` 被设到任务工作目录内，Agent 会拒绝并回退到系统临时目录。
10. **历史统计题返回 `partial` / `conflict` 或 `value: null`**：这说明现有证据的覆盖区间不完整，或不同来源互相矛盾，不是数值计算失败。应继续补齐截止日快照、变化记录和完整覆盖区间，或换官方报告/历史快照；不要把非 `exact`/`derived` 的结果当成精确答案，也不要用今天的当前值直接回答历史题。
11. **HTTP 400/413 提到 context length、too many tokens 或上下文超限**：普通模型网关的上下文超限会被 Agent 识别，压缩工具结果/参数后最多重试 2 次；若仍失败，通常是单条 system/user 输入本身超过网关上限，需缩短输入或换更大上下文窗口的模型，而不是把 `HB_CONTEXT_TOKENS` 当作网关上限强行调大。
