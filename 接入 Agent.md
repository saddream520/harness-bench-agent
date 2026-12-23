​

接入 Agent

给你的 Agent 提供一个可直接执行的命令，例如 dsh。名字和实现语言自定，每次启动接收一道题，自动完成后退出。全程无需图形界面、标准输入或人工确认。

请让 HTTP 客户端及子进程继承带认证的 HTTP\_PROXY、HTTPS\_PROXY 和临时 CA 配置。仅通过代理完成一次平台模型调用并返回合规输出后，才能通过启动预检。代理无法检查未经过它的直连。

命令设计要求

‹/›　Bash

\<程序名> --baseurl \<模型地址> --key \<临时凭据> prompt "\<完整提示词>"

程序名之后固定接收 6 个参数。以下三组全部必填，名称和顺序固定。程序需要支持直接启动，不能要求调用方额外传入脚本路径、模型名或交互选项。

\--baseurl

本题的模型服务地址。向该地址下的 /chat/completions 发送 POST 请求，模型由平台指定。网关始终返回完整 JSON，客户端请使用非流式解析。

\--key

本题的临时凭据。请求头使用 Authorization: Bearer \<临时凭据>。输出、日志和轨迹中都要移除凭据。

prompt

固定子命令，后面只接一个字符串。原样保留其中的空格、引号、换行和附件链接。

带图片和文件的提示词是什么样的？

规范示例

假设程序名为 dsh，本题要求返回答案并生成一个文件。实际运行时由 Runner 填入所有参数。以下地址和凭据仅作演示。Agent 继承命令启动目录。Agent 自行管理产物和轨迹文件，退出后须保持文件可读。

‹/›　Bash

dsh --baseurl "[https://bench.ainami.tech/model/v1](https://bench.ainami.tech/model/v1)" --key "demo-key" prompt "求 19 与 23 的和，并把结果写入 answer.txt。"

将 42 写入启动目录下的 answer.txt，写完并关闭产物和轨迹文件。在标准输出 stdout 中，用一对 \<hb\_result> 和 \</hb\_result> 包住最终 JSON，然后以状态码 0 退出。

‹/›　stdout

\[DEBUG] 计算完成

\<hb\_result>

\{

"answer": "42",

"outputs": \[\{"path": "answer.txt", "content": "19 与 23 的求和结果"}],

"trace": "/home/alice/math\_trace.jsonl"

}

\</hb\_result>

Runner 忽略标记外的日志。每题只输出一组标记，内部只能有一个 UTF-8 JSON 对象。缺少标记或仅输出纯 JSON 会被判为 output\_error。终端会提示出错位置，例如 trace 第 2 行 seq 应为 1。

三个字段都要返回。answer 必须是字符串，至少包含一个非空白字符。outputs 是文件对象数组，无文件时填 \[]。trace 是本机轨迹文件的绝对路径。

轨迹文件怎么写？

在自选目录创建 math\_trace.jsonl，把示例路径换成实际绝对路径。文件名可自定，扩展名须为 .jsonl。使用 UTF-8，每行一个完整的消息或工具调用对象。客户端 Trace 仍须通过 Runner 校验并上传；正式轨迹由平台模型网关采集，客户端轨迹不会写入正式记录。

‹/›　JSONL

\{"seq": 0, "turn": 1, "time": 1788048000000, "role": "user", "content": "求 19 与 23 的和，并把结果写入 answer.txt。"}

\{"seq": 1, "turn": 1, "time": 1788048000040, "role": "assistant", "content": ""}

\{"seq": 2, "turn": 1, "time": 1788048000050, "role": "tool", "name": "write\_file", "arguments": \{"path": "answer.txt", "text": "42"}, "result": "写入成功"}

\{"seq": 3, "turn": 1, "time": 1788048000120, "role": "assistant", "content": "42"}

Runner 在 Agent 退出后读取文件，逐行校验并提交轨迹内容。至少写一条记录。相对路径、内嵌数组、文件不可读、空行或任一行格式错误都会导致本题校验失败（output\_error）。

文件怎么提交？

path 填写本机绝对路径，或相对于启动目录的路径，例如 reports/result.pdf。Runner 读取原文件并上传。绝对路径只提交文件名，相对路径保留目录结构。

content 填写非空的文件文字简介，例如「发票汇总，共 10 条」。无需粘贴文件全文或 Base64。文件缺失、无法读取或简介为空白都会导致本题校验失败。

严格校验规则与大小限制

本地自测

用自己的测试服务地址和测试凭据替换示例值，在空工作目录中执行示例命令。确保程序能在 PATH 中找到，或用绝对路径启动。

检查程序能否自动退出、标记内能否解析出一个 JSON 对象，以及每个 path 指向的文件是否可读、content 是否简要说明了文件内容。执行失败时把原因写到 stderr 并以非零状态码退出，Runner 会在终端显示题目和错误详情。

自测通过后，前往首次跑分，将示例中的 dsh 换成自己的程序名或路径。
