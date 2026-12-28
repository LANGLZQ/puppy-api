"""CLI：send / collection / run / demo / env / curl / history；无参数开 GUI。"""
import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import (VERSION, ApiError, ApiRequest, Environment, Store, apply_extracts,
                   format_report, junit_xml, load_data_rows, mask_secrets,
                   parse_assertion_lines, parse_curl, parse_extract_lines,
                   parse_kv_lines, run_assertions, run_collection, send, to_code, to_curl)


def _env_from_args(store, args):
    env = store.get_environment(getattr(args, "env", None))
    for kv in getattr(args, "var", None) or []:
        env.variables.update(parse_kv_lines(kv))
    for kv in getattr(args, "secret_var", None) or []:
        parsed = parse_kv_lines(kv)
        env.variables.update(parsed)
        env.secret_keys = sorted(set(env.secret_keys) | set(parsed))
    return env


def _req_from_args(args):
    headers, query = {}, {}
    for h in getattr(args, "header", None) or []:
        headers.update(parse_kv_lines(h))
    for q in getattr(args, "query", None) or []:
        query.update(parse_kv_lines(q))
    assertions = []
    for a in getattr(args, "assert_", None) or []:
        assertions += parse_assertion_lines(a)
    extracts = []
    for a in getattr(args, "extract", None) or []:
        extracts += parse_extract_lines(a)
    return ApiRequest(name=getattr(args, "name", None) or "CLI 请求",
                      method=args.method, url=args.url, headers=headers, query=query,
                      body_type=getattr(args, "body_type", "none") or "none",
                      body=getattr(args, "body", "") or "",
                      timeout=getattr(args, "timeout", 30.0),
                      group=getattr(args, "group", "默认") or "默认",
                      assertions=assertions, extracts=extracts).validate()


def _add_req_args(p, with_name=False):
    if with_name:
        p.add_argument("--name", default="CLI 请求")
        p.add_argument("--group", default="默认")
    p.add_argument("method")
    p.add_argument("url")
    p.add_argument("--header", action="append", help="k=v 或 k: v，可多次")
    p.add_argument("--query", action="append", help="k=v，可多次")
    p.add_argument("--body", default="")
    p.add_argument("--body-type", choices=["none", "json", "form", "raw", "multipart", "graphql"], default="none",
                   help="multipart 每行 k=v/k=@文件；graphql 写查询，变量用 ---variables--- 分隔")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--env", default=None)
    p.add_argument("--var", action="append", help="临时变量 k=v")
    p.add_argument("--secret-var", action="append", help="临时敏感变量 k=v（打码）")
    p.add_argument("--allow-private", action="store_true",
                   help="显式允许内网/本机地址（本地开发用；默认拒绝）")
    p.add_argument("--assert", dest="assert_", action="append",
                   help="断言，如 status=200 / json:data.id=1 / contains=x / elapsed<=1000")
    p.add_argument("--extract", action="append",
                   help="提取变量供后续请求，如 token=json:data.token / sid=header:X-Session")


def demo():
    """本地假 HTTP 服务真跑：各方法/断言/环境替换/cURL，全离线。"""
    class H(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw) if raw else None
            except Exception:
                body = raw.decode("utf-8", "replace")
            payload = {"method": self.command, "path": self.path, "echo": body,
                       "ctype": self.headers.get("Content-Type", ""),
                       "auth": self.headers.get("Authorization", ""),
                       "cookie": self.headers.get("Cookie", ""),
                       "data": {"id": 1, "name": "小狗", "token": "chain-token-123"}}
            data = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(201 if self.command == "POST" else 200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if self.path.startswith("/login"):
                self.send_header("Set-Cookie", "sid=demo-session; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers(); self.wfile.write(data)
        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _reply
        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    env = Environment("本地", {"base": base, "token": "demo-secret-token"}, ["token"])
    print(f"小狗接口测试 v{VERSION} 演示（本地假服务 {base}，显式允许内网）")
    import tempfile
    from pathlib import Path as _P
    _up = _P(tempfile.mkdtemp()) / "说明.txt"
    _up.write_text("上传内容-小狗", encoding="utf-8")
    reqs = [
        ApiRequest("登录提取", "POST", "{{base}}/login", body_type="json",
                   body='{"user": "demo"}',
                   assertions=parse_assertion_lines("status=201"),
                   extracts=parse_extract_lines("access_token=json:data.token")),
        ApiRequest("查数据", "GET", "{{base}}/api/items", query={"page": "1"},
                   headers={"Authorization": "Bearer {{access_token}}"},
                   assertions=parse_assertion_lines(
                       "status=200\njson:data.id=1\ncontains=小狗\n"
                       "json:auth=Bearer chain-token-123\njson:cookie=sid=demo-session\n"
                       "json-type:data.id=integer\nstatus-in=200,201\nnot-contains=不存在\nelapsed<=5000")),
        ApiRequest("上传文件", "POST", "{{base}}/upload", body_type="multipart",
                   body=f"note=演示\nfile=@{_up}",
                   assertions=parse_assertion_lines(
                       "status=201\ncontains=multipart/form-data\ncontains=说明.txt")),
        ApiRequest("建数据", "POST", "{{base}}/api/items", body_type="json",
                   body='{"name": "新接口"}',
                   assertions=parse_assertion_lines("status=201\njson:echo.name=新接口")),
        ApiRequest("改数据", "PUT", "{{base}}/api/items/1", body_type="form", body="name=改名",
                   assertions=parse_assertion_lines("status=200")),
        ApiRequest("GraphQL查询", "POST", "{{base}}/graphql", body_type="graphql",
                   body="query($id: Int!) { item(id: $id) { name } }\n---variables---\n{\"id\": 1}",
                   assertions=parse_assertion_lines(
                       "status=201\ncontains=query($id\njson:echo.variables.id=1")),
        ApiRequest("删数据", "DELETE", "{{base}}/api/items/1",
                   assertions=parse_assertion_lines("status=200\njson:method=DELETE")),
    ]
    report = run_collection(reqs, env, allow_private=True)
    print(format_report(report))
    print("\ncURL 生成（敏感值已打码）:\n" + to_curl(reqs[3], env))
    print("\nPython 代码生成（敏感值已打码）:\n" + to_code(reqs[3], env, "python"))
    rows = [{"page": "1"}, {"page": "2"}]
    driven_req = ApiRequest("分页查", "GET", "{{base}}/api/items?page={{page}}",
                            assertions=parse_assertion_lines("status=200"))
    driven = run_collection([driven_req], env, allow_private=True, data_rows=rows)
    print(f"\n数据驱动演示（2 行变量）: 通过 {driven['passed']}/{driven['total']}，"
          f"JUnit 报告 {len(junit_xml(driven))} 字节")
    parsed = parse_curl("curl -X POST https://example.com/api -H 'Content-Type: application/json' -d '{\"a\":1}'")
    print(f"\ncURL 导入解析: {parsed.method} {parsed.url} body={parsed.body}")
    server.shutdown()
    return 0 if report["failed"] == 0 and driven["failed"] == 0 else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] == "gui":
        from .gui import run_gui
        return run_gui()
    ap = argparse.ArgumentParser(prog="puppy-api", description=f"小狗接口测试 v{VERSION}（无广告/无会员）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("send", help="发一个请求"); _add_req_args(p, with_name=True)
    p.add_argument("--save", action="store_true", help="同时存进集合")
    p.add_argument("--curl", action="store_true", help="只打印 cURL 命令（打码）不发送")
    p.add_argument("--show-secrets", action="store_true", help="cURL/代码里显示敏感值（慎用）")
    p.add_argument("--code", choices=["python", "fetch"], default=None,
                   help="只打印生成代码（打码）不发送")

    p = sub.add_parser("collection", help="集合：list/export/import/add")
    p.add_argument("action", choices=["list", "export", "import", "add", "import-openapi", "import-postman", "import-har"])
    p.add_argument("path", nargs="?", default="")
    p.add_argument("--group", default=None)
    # add 复用请求参数（放在 path 之后用 -- 分隔不便，故 add 时 path 填请求名）
    p.add_argument("--method", default="GET"); p.add_argument("--url", default="")
    p.add_argument("--header", action="append"); p.add_argument("--query", action="append")
    p.add_argument("--body", default=""); p.add_argument("--body-type", default="none")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--assert", dest="assert_", action="append")
    p.add_argument("--extract", action="append", help="提取变量，如 token=json:data.token")

    p = sub.add_parser("run", help="批量跑集合并出断言报告")
    p.add_argument("--group", default=None); p.add_argument("--env", default=None)
    p.add_argument("--var", action="append"); p.add_argument("--secret-var", action="append")
    p.add_argument("--allow-private", action="store_true")
    p.add_argument("--data", default=None, help="数据驱动文件 CSV/JSON，每行变量跑一轮")
    p.add_argument("--bail", action="store_true", help="首个失败即停")
    p.add_argument("--no-cookies", action="store_true", help="不共享 Cookie 会话")
    p.add_argument("--junit", default=None, help="JUnit XML 报告输出路径（CI 用）")
    p.add_argument("--report-json", default=None, help="JSON 报告输出路径")

    sub.add_parser("demo", help="本地假服务离线演示")
    p = sub.add_parser("env", help="环境：list/show/set")
    p.add_argument("action", choices=["list", "show", "set"]); p.add_argument("name", nargs="?", default="")
    p.add_argument("--var", action="append"); p.add_argument("--secret-var", action="append")
    p.add_argument("--activate", action="store_true")
    p = sub.add_parser("curl", help="解析 cURL 命令为请求 JSON")
    p.add_argument("command")
    p = sub.add_parser("history", help="历史记录（已打码）")
    p.add_argument("--limit", type=int, default=20)

    args = ap.parse_args(argv)
    store = Store()
    try:
        if args.cmd == "demo":
            return demo()
        if args.cmd == "send":
            req, env = _req_from_args(args), _env_from_args(store, args)
            if args.curl:
                print(to_curl(req, env, mask=not args.show_secrets)); return 0
            if args.code:
                print(to_code(req, env, args.code, mask=not args.show_secrets)); return 0
            resp = send(req, env, allow_private=args.allow_private)
            extracted, extract_errors = apply_extracts(req, resp, env)
            store.add_history(req, resp, env)
            if args.save:
                store.save_request(req)
            print(f"{resp.summary()}  {mask_secrets(resp.url, env)}")
            for w in resp.warnings:
                print(f"⚠ {w}")
            for k, v in resp.headers.items():
                print(f"{k}: {v}")
            print("\n" + resp.pretty_body())
            results = run_assertions(req.assertions, resp)
            for r in results:
                print(f"{'✓' if r['ok'] else '✗'} {mask_secrets(r['detail'], env)}")
            if extracted:
                print(f"提取变量: {', '.join(extracted)}（集合批量运行时供后续请求）")
            for e in extract_errors:
                print(f"✗ {e}")
            return 0 if all(r["ok"] for r in results) and not extract_errors else 1
        if args.cmd == "collection":
            if args.action == "list":
                cols = store.list_collections()
                if not cols:
                    print("（集合为空，用 collection add 或 GUI 保存请求）")
                for g, names in cols.items():
                    print(f"[{g}] " + ", ".join(names))
                return 0
            if args.action == "export":
                if not args.path:
                    raise ApiError("export 需要文件路径")
                print(f"已导出 {store.export_collection(args.path, args.group)} 个请求 → {args.path}")
                return 0
            if args.action == "import":
                if not args.path:
                    raise ApiError("import 需要文件路径")
                count, fmt = store.import_any(args.path, args.group)
                print(f"已导入 {count} 个请求（识别为 {fmt} 格式；凭据已改 {{{{变量}}}} 占位）")
                return 0
            if args.action in ("import-postman", "import-har"):
                if not args.path:
                    raise ApiError(f"{args.action} 需要文件路径")
                fn = store.import_postman if args.action == "import-postman" else store.import_har
                print(f"已导入 {fn(args.path, args.group)} 个请求（凭据已改 {{{{变量}}}} 占位）")
                return 0
            if args.action == "import-openapi":
                if not args.path:
                    raise ApiError("import-openapi 需要 OpenAPI JSON 文件路径")
                print(f"已从 OpenAPI 导入 {store.import_openapi(args.path, args.group)} 个请求")
                return 0
            if args.action == "add":
                if not args.path or not args.url:
                    raise ApiError("add 用法: collection add 请求名 --method GET --url URL [--group 组]")
                req = ApiRequest(name=args.path, method=args.method, url=args.url,
                                 group=args.group or "默认", body_type=args.body_type,
                                 body=args.body, timeout=args.timeout)
                for h in args.header or []:
                    req.headers.update(parse_kv_lines(h))
                for q in args.query or []:
                    req.query.update(parse_kv_lines(q))
                for a in args.assert_ or []:
                    req.assertions += parse_assertion_lines(a)
                for a in args.extract or []:
                    req.extracts += parse_extract_lines(a)
                store.save_request(req.validate())
                print(f"已保存 [{req.group}] {req.name}")
                return 0
        if args.cmd == "run":
            reqs = store.get_requests(args.group)
            if not reqs:
                print("没有可跑的请求（集合为空）"); return 1
            report = run_collection(
                reqs, _env_from_args(store, args), allow_private=args.allow_private,
                store=store, data_rows=load_data_rows(args.data) if args.data else None,
                bail=args.bail, use_cookies=not args.no_cookies)
            print(format_report(report))
            if args.junit:
                from pathlib import Path as _P
                _P(args.junit).write_text(junit_xml(report), encoding="utf-8")
                print(f"JUnit 报告 → {args.junit}")
            if args.report_json:
                from pathlib import Path as _P
                _P(args.report_json).write_text(
                    json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
                print(f"JSON 报告 → {args.report_json}")
            return 0 if report["failed"] == 0 else 1
        if args.cmd == "env":
            if args.action == "list":
                print("环境: " + (", ".join(store.list_environments()) or "（无）")
                      + f"  当前: {store.data.get('active_env') or '（未选）'}")
                return 0
            if args.action == "show":
                env = store.get_environment(args.name or None)
                print(f"[{env.name}]（敏感变量打码）")
                for k, v in env.display().items():
                    print(f"{k}={v}")
                return 0
            if args.action == "set":
                if not args.name:
                    raise ApiError("env set 需要环境名")
                env = store.get_environment(args.name); env.name = args.name
                for kv in args.var or []:
                    env.variables.update(parse_kv_lines(kv))
                for kv in args.secret_var or []:
                    parsed = parse_kv_lines(kv); env.variables.update(parsed)
                    env.secret_keys = sorted(set(env.secret_keys) | set(parsed))
                store.save_environment(env)
                if args.activate:
                    store.set_active_env(args.name)
                print(f"已保存环境 [{args.name}]，变量 {len(env.variables)} 个（敏感 {len(env.secret_keys)} 个）")
                return 0
        if args.cmd == "curl":
            req = parse_curl(args.command)
            print(json.dumps(req.to_dict(), ensure_ascii=False, indent=2)); return 0
        if args.cmd == "history":
            for h in store.history(args.limit):
                print(f"{h['time']} {h['method']} {h['url']} → {h['status']} · {h['elapsed_ms']}ms")
            return 0
    except ApiError as e:
        print(f"错误: {e}", file=sys.stderr); return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
