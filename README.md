# 小狗接口测试 puppy-api v1.2.0

HTTP 接口调试与断言工具：请求构建、环境变量、集合、历史、批量断言报告、cURL 互转。
纯标准库（urllib + tkinter），无广告、无会员、无账号，数据全在本机。

## 功能
- 请求：GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS，Headers、Query、Body（JSON/表单/原始/multipart 文件上传/GraphQL/无）、超时
- 变量提取链：`access_token=json:data.token` / `sid=header:X-Session`，集合批量运行时提取供后续请求 `{{变量}}` 使用（登录→带 token 查）；token 类变量名自动标记敏感，报告只列变量名不列值
- 响应：状态码、耗时、大小、响应头、JSON 自动格式化
- 环境：多环境切换，`{{变量}}` 替换 URL/Headers/Query/Body；敏感变量打码显示，
  不进历史/日志/导出，cURL 生成默认打码
- 集合：请求分组保存，JSON 导入导出（防路径穿越、大小上限，导出不含敏感变量）
- 历史：最近 200 条（已打码）
- 断言：状态码 / JSON 字段（`data.items[0].id`）/ 包含 / 耗时上限 / 响应头；
  批量跑集合出报告，失败退出码非 0，可进 CI
- cURL：生成（多行转义，multipart 生成 -F）与基础解析导入（-X/-H/-d/--json/-u/-F 文件上传/-G 查询拼接等）
- OpenAPI 导入：OpenAPI 3 / Swagger 2 JSON → 集合（路径参数转 {{变量}}、query/header 参数、请求体 example、成功响应码转断言、tags 分组）
- Postman / HAR 导入：Postman Collection v2.0/v2.1（嵌套文件夹→分组、auth 继承、body 各 mode、:id 转 {{id}}）
  与浏览器 DevTools HAR（响应码转断言）；`collection import` 自动识别四种格式，导入的真实凭据一律改 {{变量}} 不落盘
- Cookie 会话：集合运行时吸收 Set-Cookie 并自动带到后续请求（报告只列名，`--no-cookies` 可关）
- 数据驱动：`run --data data.csv|data.json` 每行变量跑一轮（Newman 式），`--bail` 首败即停，
  `--junit`/`--report-json` 出 CI 报告
- 动态变量：`{{$timestamp}}` `{{$isoTimestamp}}` `{{$uuid}}` `{{$randomInt}}` 每次生成新值
- 代码生成：`send --code python|fetch` 生成可直接运行的代码（默认打码，multipart 含文件读取/FormData）
- 安全：默认拒绝内网/本机地址（域名解析到内网也拒绝），本地开发显式允许；
  重定向到内网拦截不跟随并提示；仅 http/https

## 用法
```bash
python puppy_api.py                 # 图形界面（分组工具栏：请求/环境/集合/工具，深浅色）
python puppy_api.py demo            # 本地假服务离线演示（各方法+断言+cURL）
python puppy_api.py send GET "https://api.example.com/items" --query page=1 --assert status=200
python puppy_api.py send POST "{{base}}/items" --env 本地 --body-type json --body '{"name":"x"}' --save --name 建数据 --group 用户
python puppy_api.py send GET http://127.0.0.1:8000/health --allow-private   # 本地开发显式允许内网
python puppy_api.py env set 本地 --var base=http://127.0.0.1:8000 --secret-var token=xxx --activate
python puppy_api.py env show 本地   # 敏感变量打码
python puppy_api.py collection list
python puppy_api.py collection add 查数据 --method GET --url "{{base}}/items" --group 用户 --assert status=200
python puppy_api.py collection export ./col.json
python puppy_api.py collection import ./col.json
python puppy_api.py run --env 本地 --allow-private   # 批量跑集合+断言报告
python puppy_api.py send POST "{{base}}/login" --env 本地 --body-type json --body '{}' --extract access_token=json:data.token
python puppy_api.py send POST "{{base}}/upload" --body-type multipart --body $'note=演示\nfile=@./说明.txt' --allow-private
python puppy_api.py collection import-openapi ./openapi.json
python puppy_api.py collection import ./x.postman_collection.json   # 自动识别 Postman/HAR/OpenAPI/puppy-api
python puppy_api.py run --env 本地 --data ./data.csv --junit ./junit.xml --report-json ./report.json
python puppy_api.py send POST "{{base}}/graphql" --body-type graphql --body $'query($id: Int!) { item(id: $id) { name } }\n---variables---\n{"id": 1}'
python puppy_api.py send GET "{{base}}/items?ts={{$timestamp}}" --code python   # 或 --code fetch
python puppy_api.py curl "curl -X POST https://api.example.com -H 'Content-Type: application/json' -d '{\"a\":1}'"
python puppy_api.py history
```
数据目录：`~/.puppy-api/store.json`（可用环境变量 `PUPPY_API_HOME` 改）。

断言写法（GUI/CLI 共用，每行一条）：
```
status=200
status-in=200,201
json:data.id=1
json:data.name
json-type:data.id=integer
contains=小狗
not-contains=error
elapsed<=2000
header:Content-Type~json
```

## 安全说明
- 默认拒绝内网是防误打/SSRF 的护栏，不是沙箱：显式允许后请只打自己有权测试的服务。
- 敏感变量值明文存在本机 store.json（和 Bruno 本地文件同级），请勿把数据目录提交到 Git；
  集合导出不含环境与敏感值，可放心分享。
- cURL 生成默认打码；`--show-secrets` 会输出真实值，粘贴前想清楚。

## 诚实短板
无 WebSocket/gRPC/SSE（GraphQL 已支持 query+variables，无订阅/内省编辑器）、无 OAuth 授权流程（可手动填 Bearer 头）、
无 JS 前后置脚本（提取链为声明式替代；Postman 导入不执行 pm.* 脚本）、无 Mock/文档生成、
OpenAPI/Postman/HAR 仅 JSON（YAML 需先转 JSON；$ref 深层引用不展开）、Cookie 会话不做域名/路径作用域且不落盘、
multipart 单文件 ≤20MB 且路径须本机存在；cURL 解析为基础版（不支持复杂 shell）；响应无语法高亮与图片预览。

## 打包
`python build.py`（PyInstaller 单文件）；`.github/workflows/build.yml` 三平台（Win/macOS/Linux）
先跑测试再打包。调研见 RESEARCH.md，变更见 CHANGELOG.md。
