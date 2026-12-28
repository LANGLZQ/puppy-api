# 调研记录（2026-12-22，网络 + GitHub）

原则：只学通用优点、全部自写（纯标准库 urllib + tkinter），不复制任何第三方代码/界面素材，
不学广告、会员、账号、云同步。Hoppscotch/Bruno 为 MIT、Insomnia 为 Apache-2.0，
本项目未引入其代码，故无第三方许可证义务；Postman/Apifox 为闭源，只看公开功能介绍。

## 1. Hoppscotch（重点，github.com/hoppscotch/hoppscotch，MIT）
- 搜到：轻量极简 UI、HTTP 方法齐全、集合+嵌套文件夹、历史、多环境变量（`<<变量>>`）、
  请求前脚本/请求后测试、WebSocket/GraphQL/SSE/MQTT、OAuth/Bearer/Basic、主题、PWA、
  团队/工作空间/云同步、代理模式、CLI 跑集合、集合导入导出（文件/Gist）。
- 抽什么落地：极简三段式（请求行/编辑区/响应区）、集合分组、历史、多环境 `{{变量}}`、
  请求后断言、主题深浅切换、CLI 跑集合、集合 JSON 导入导出。
- 没做：WebSocket/GraphQL/SSE/MQTT、OAuth 流程、团队/云同步/账号、代理、PWA、JS 脚本引擎。

## 2. Postman（闭源，公开教程/文档）
- 搜到：集合/文件夹继承鉴权与变量、环境多作用域变量 `{{name}}`、Pre-request/Tests 脚本（pm.*）、
  Collection Runner 数据驱动、Newman/Postman CLI 进 CI、代码片段导出（cURL 等）、Mock、文档生成。
- 抽什么落地：`{{变量}}` 写法、集合批量运行+断言报告（Runner 概念）、断言覆盖状态码/JSON 字段/
  包含/耗时、cURL 生成与导入、CLI 退出码进 CI。
- 没做：JS 脚本沙箱、数据驱动多迭代、Mock 服务器、文档生成、多作用域变量、云协作/会员功能。

## 3. Insomnia（github.com/Kong/insomnia，Apache-2.0）
- 搜到：REST/GraphQL/WebSocket/SSE/gRPC、OpenAPI 设计编辑器、测试套件+集合运行、Mock、
  Inso CLI、插件、Local Vault/Git Sync/Cloud Sync、Private Environments（敏感配置只存本地）。
- 抽什么落地：本地优先存储、敏感变量单独标记/打码/不进导出与日志（Private Environments 思路）、
  集合运行出报告。
- 没做：gRPC/WebSocket/SSE、OpenAPI 编辑器、Mock、插件、Git/云同步。

## 4. Bruno（github.com/usebruno/bruno，MIT）
- 搜到：集合存本地纯文本文件、Git 协作、离线无云同步、环境文件、secret 变量只存名不存值/
  日志打码、断言+JS 测试、bru CLI 进 CI、导入 Postman/Insomnia/OpenAPI。
- 抽什么落地：离线本地 JSON 集合、可进 Git 版本管理、敏感变量打码且不落日志/历史/导出、
  CLI 跑集合。
- 没做：.bru/OpenCollection 格式兼容、Postman/OpenAPI 导入、JS 脚本、付费版功能。

## 5. HTTPie（httpie/cli，BSD 系）
- 搜到：人性化 CLI 语法、JSON 默认、表单/文件上传、自定义头、持久会话、格式化彩色输出。
- 抽什么落地：CLI 一行发请求（send 方法 URL --header/--query/--body）、JSON 响应格式化打印、
  状态/耗时/大小摘要行。
- 没做：会话/Cookie 持久化、文件上传 multipart、彩色高亮、HTTPie 式 `key=value` 位置参数语法。

## 6. Apifox（闭源，公开介绍）
- 搜到：设计/调试/Mock/自动化测试/文档一体、环境变量、可视化断言与变量提取、场景编排、
  多协议、CLI/CI、导入 20+ 格式。
- 抽什么落地：可视化（声明式）断言而非写脚本——status/json/contains/elapsed 每行一条，GUI/CLI 共用。
- 没做：API 设计/Mock/文档站、场景编排/变量提取链、数据库断言、多协议、云协作。

## 7. cURL 互转类工具（公开页面）
- 搜到：DevTools「Copy as cURL」是通用语；解析 -X/-H/-d/--json/-u/-G 等、生成多行转义命令；
  生成片段含真实 token 需警示。
- 抽什么落地：cURL 生成（默认打码敏感值）+ 基础解析导入（-X/-H/-d/--data*/--json/-u/--url，
  忽略 -s/-L/-k 等开关）。
- 没做：多语言代码生成、multipart -F 文件、-G 查询拼接、复杂 shell 语法。

## 本项目额外安全设计（同类普遍没有）
- 默认拒绝内网/本机/链路本地/保留地址（含域名解析到内网），本地开发须显式 `--allow-private`/勾选；
- 重定向指向内网时拦截不跟随并提示；只允许 http/https；URL 内嵌账号密码拒绝；
- 集合导入校验名称防路径穿越、文件大小上限；响应读取上限 5MB；
- 敏感变量（标记或名字含 token/secret/password/api-key 等）打码显示，不进历史/日志/导出/cURL（默认）。

## 2026-12-23 中午轮复搜（逐家列名）
- Postman（闭源）：v12（2026-03）AI/Git 原生、Collection 3.0 YAML；长期强项为脚本提取 token 链式请求、数据驱动 Runner。学到→落地：声明式变量提取链（替代 JS 脚本，登录→后续带 token）。没做：JS 沙箱/AI/Mock/云协作。
- Apifox（闭源）：可视化断言+变量提取、场景编排、导入 20+ 格式。学到：提取与断言同为声明式行格式，GUI/CLI 共用。没做：场景编排/设计/Mock。
- Bruno（usebruno/bruno，MIT，v4.x 2026）：集合纯文本文件进 Git、OpenCollection YAML、离线无云。学到：本地优先不变；OpenAPI 导入是其标配，本轮补。没做：.bru 格式兼容。
- Insomnia（Kong/insomnia，Apache-2.0，13.x 2026）：Local Vault/Git/Cloud 三存储、Inso CLI、Mock。学到：本地保险库思路不变。没做：gRPC/Mock/插件。
- Hoppscotch（MIT，2026.x）：浏览器优先、REST/GraphQL/实时、集合 Runner。学到：Runner+提取链组合。没做：WebSocket/GraphQL/团队。
- HTTPie（BSD 系）：人性化 CLI、文件上传 multipart、会话。学到→落地：multipart 文件上传（k=@文件）与 cURL -F/-G 互转。没做：会话/Cookie、彩色高亮。

## 2026-12-23 晚轮复搜（逐家列名，网络热门 + GitHub）
- Postman / Newman（闭源 + 开源 CLI）：Collection v2.1 JSON 是事实交换格式（info/item 嵌套文件夹、
  auth 继承、body mode raw/urlencoded/formdata/graphql、:path 变量）；Newman 数据驱动 CSV/JSON
  （-d 每行一轮）、--bail、JUnit/JSON reporter、动态变量 {{$timestamp}}/{{$uuid}}。
  学到→落地：Postman v2 导入、数据驱动、bail、JUnit/JSON 报告、动态变量。没做：JS pm.* 脚本执行。
- Bruno（MIT，GitHub 约 47k star）：.bru 纯文本进 Git、离线无账号、代码生成在付费层。
  学到：本地优先不变，导入时凭据不落盘（改 {{变量}}）比直接存更安全。没做：.bru 格式。
- Hoppscotch（MIT，约 80k star）：浏览器/PWA、GraphQL/WebSocket/SSE、集合 Runner。
  学到→落地：GraphQL 请求体（query+variables）。没做：WebSocket/SSE/MQTT/团队。
- Insomnia（Apache-2.0）：GraphQL 可视化、gRPC、插件、Private Environments。
  学到：GraphQL 与敏感变量本地化。没做：gRPC/插件/Mock。
- Yaak（MIT 源码、商用付费）：本地优先、请求链、环境。学到：链式+本地不变。没做：其 UI/格式。
- Scalar（MIT）：OpenAPI 原生、导入 Postman v2/cURL、40+ 语言代码生成、动态变量。
  学到→落地：代码生成（先 Python urllib + JS fetch 两门最常用）。没做：40+ 语言。
- HTTPie（BSD-3）：会话/Cookie 持久化、人性化 CLI。学到→落地：集合运行 Cookie 会话
  （吸收 Set-Cookie 自动带上，报告只列名）。没做：彩色高亮/会话落盘。
- Apifox / Apipost / Eolink（闭源，国内）：设计/Mock/文档一体、Cookie/Session 共享、
  130 种代码生成、导入 Postman/HAR 等 20+ 格式、可视化断言。
  学到→落地：HAR 导入、断言扩展（status-in/json-type/not-contains）。没做：Mock/设计/文档站/云协作。
- Thunder Client / VS Code REST Client：IDE 内 .http 文件。学到：轻量文本定义思路已有（断言/提取行）。没做：IDE 插件。
- Paw / RapidAPI（macOS 付费）：动态值与几十种代码生成。学到：动态变量+代码生成同上。没做：mac 专属功能。
- API Dash（Apache-2.0）：HTTP/GraphQL + 多语言代码生成。学到同上。没做：AI 功能。
- Katalon / JMeter：数据驱动与压测。学到：数据驱动行概念；压测不是本工具定位，没做。
- curl + jq：通用底线。学到：生成代码/cURL 必须可直接粘贴运行且默认打码。
本轮全部自写（纯标准库），未复制任何第三方代码；Postman/HAR 只按公开格式解析，导入的
Authorization/Cookie/API-Key 真实值一律改 {{变量}} 占位不落盘。
