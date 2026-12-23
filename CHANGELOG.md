# CHANGELOG

## v1.1.0（2026-12-23）
- 变量提取链：extracts（token=json:data.token / sid=header:X-Session），集合批量运行自动提取供后续请求使用；敏感名自动打码标记，报告只列名。
- multipart 文件上传：body_type=multipart（每行 k=v / k=@文件，20MB 上限、MIME 猜测）；cURL 生成 -F、解析 -F/--form 与 -G 查询拼接。
- OpenAPI 导入：OpenAPI 3 / Swagger 2 JSON → 集合（CLI collection import-openapi + GUI 按钮），路径参数/query/header/example/断言/tags 分组。
- CLI --extract（send/collection add）、GUI 提取变量页签与 multipart 选项；demo 增登录提取链+上传真跑。

## v1.0.0（2026-12-22）
首版。调研 Hoppscotch（重点）/Postman/Insomnia/Bruno/HTTPie/Apifox 后自写，纯标准库。
- HTTP 请求构建（7 方法、Headers/Query、Body JSON/表单/原始、超时）与响应查看
  （状态/耗时/大小/响应头/JSON 格式化）
- 多环境变量 `{{变量}}` 替换；敏感变量打码显示，不落历史/日志/导出，cURL 默认打码
- 集合分组保存、JSON 导入导出（防路径穿越/大小上限）、历史记录（200 条，打码）
- 声明式断言（状态码/JSON 字段/包含/耗时上限/响应头）+ 集合批量运行报告
- cURL 生成与基础解析导入
- 安全：默认拒绝内网/本机（含 DNS 指向内网）、显式允许开关、重定向到内网拦截提示
- CLI（send/collection/run/demo/env/curl/history）+ tkinter GUI（分组工具栏、深浅色）
- 无广告、无会员、无账号
