import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from apicore.core import (ApiError, ApiRequest, BlockedAddress, CookieSession,
                          Environment, Store, apply_extracts, assertions_to_lines,
                          build_final, extracts_to_lines, format_report,
                          host_is_private, junit_xml, load_data_rows, mask_secrets,
                          parse_assertion_lines, parse_curl, parse_extract_lines,
                          parse_har, parse_kv_lines, parse_openapi, parse_postman,
                          run_assertions, run_collection, safe_join, send,
                          substitute, to_code, to_curl)


class Handler(BaseHTTPRequestHandler):
    def _reply(self):
        if self.path.startswith("/redirect-private"):
            self.send_response(302)
            self.send_header("Location", "http://10.255.255.1/secret")
            self.end_headers(); return
        if self.path.startswith("/redirect-ok"):
            self.send_response(302); self.send_header("Location", "/api/items")
            self.end_headers(); return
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
                   "data": {"id": 1, "name": "小狗", "tags": ["a", "b"]}}
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(201 if self.command == "POST" else 200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Test", "yes")
        if self.path.startswith("/login"):
            self.send_header("Set-Cookie", "sid=session-abc; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "theme=dark; Path=/")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _reply
    def log_message(self, *a):
        pass


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.env = Environment("本地", {"base": cls.base, "token": "super-secret-123"}, ["token"])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()


class TestSend(ServerCase):
    def test_get_query_headers_env(self):
        req = ApiRequest("查", "GET", "{{base}}/api/items", query={"page": "2"},
                         headers={"Authorization": "Bearer {{token}}"})
        resp = send(req, self.env, allow_private=True)
        self.assertEqual(resp.status, 200)
        self.assertIn("page=2", resp.json()["path"])
        self.assertEqual(resp.json()["auth"], "Bearer super-secret-123")
        self.assertGreater(resp.size, 0)
        self.assertEqual(resp.headers.get("X-Test"), "yes")
        self.assertIn('"小狗"', resp.pretty_body())

    def test_all_methods(self):
        for method, expected in [("POST", 201), ("PUT", 200), ("PATCH", 200), ("DELETE", 200)]:
            req = ApiRequest(method, method, "{{base}}/api/items/1",
                             body_type="json", body='{"name":"x"}')
            resp = send(req, self.env, allow_private=True)
            self.assertEqual(resp.status, expected, method)
            self.assertEqual(resp.json()["method"], method)
            self.assertEqual(resp.json()["echo"], {"name": "x"})

    def test_form_and_raw_body(self):
        resp = send(ApiRequest("f", "POST", "{{base}}/x", body_type="form", body="a=1\nb=二"),
                    self.env, allow_private=True)
        self.assertIn("a=1", resp.json()["echo"])
        self.assertIn("form-urlencoded", resp.json()["ctype"])
        resp = send(ApiRequest("r", "POST", "{{base}}/x", body_type="raw", body="hello 原始"),
                    self.env, allow_private=True)
        self.assertEqual(resp.json()["echo"], "hello 原始")

    def test_invalid_json_body_rejected(self):
        with self.assertRaises(ApiError):
            build_final(ApiRequest("x", "POST", "https://example.com", body_type="json", body="{坏"))

    def test_missing_variable_rejected(self):
        with self.assertRaises(ApiError):
            substitute("{{nope}}/x", self.env)

    def test_timeout_validated(self):
        with self.assertRaises(ApiError):
            ApiRequest("x", "GET", "https://example.com", timeout=0).validate()


class TestSecurity(ServerCase):
    def test_private_blocked_by_default(self):
        with self.assertRaises(BlockedAddress):
            send(ApiRequest("x", "GET", self.base + "/api/items"), self.env)  # 未允许内网

    def test_private_host_detection(self):
        for h in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "localhost",
                  "::1", "169.254.1.1", "foo.local"]:
            self.assertTrue(host_is_private(h, resolve=False) or h == "foo.local", h)
        self.assertFalse(host_is_private("8.8.8.8", resolve=False))

    def test_redirect_to_private_blocked(self):
        # 模拟公网起点（本地假服务）重定向到内网 10.255.255.1：不跟随并提示
        import apicore.core as core
        orig = core.host_is_private
        core.host_is_private = lambda h, resolve=True: h == "10.255.255.1"
        try:
            with self.assertRaises(BlockedAddress) as cm:
                send(ApiRequest("x", "GET", self.base + "/redirect-private"), self.env)
        finally:
            core.host_is_private = orig
        self.assertIn("重定向指向内网", str(cm.exception))

    def test_redirect_followed_when_allowed(self):
        resp = send(ApiRequest("x", "GET", "{{base}}/redirect-ok"), self.env, allow_private=True)
        self.assertEqual(resp.status, 200)
        self.assertTrue(any("重定向" in w for w in resp.warnings))

    def test_non_http_scheme_rejected(self):
        with self.assertRaises(ApiError):
            send(ApiRequest("x", "GET", "file:///etc/passwd"), self.env, allow_private=True)

    def test_url_credentials_rejected(self):
        with self.assertRaises(ApiError):
            send(ApiRequest("x", "GET", "https://user:pass@example.com/"), self.env)

    def test_secret_masking(self):
        text = mask_secrets("token=super-secret-123 Authorization: Bearer abcdef", self.env)
        self.assertNotIn("super-secret-123", text)
        self.assertNotIn("abcdef", text)
        self.assertEqual(self.env.display()["token"], "••••••")
        self.assertEqual(self.env.display()["base"], self.base)


class TestAssertions(ServerCase):
    def setUp(self):
        self.resp = send(ApiRequest("查", "GET", "{{base}}/api/items"), self.env, allow_private=True)

    def test_pass_and_fail(self):
        ok = run_assertions(parse_assertion_lines(
            "status=200\njson:data.id=1\njson:data.tags[1]=\"b\"\ncontains=小狗\nelapsed<=60000\nheader:X-Test~yes"),
            self.resp)
        self.assertTrue(all(r["ok"] for r in ok), ok)
        bad = run_assertions(parse_assertion_lines(
            "status=404\njson:data.id=99\njson:data.missing=1\ncontains=不存在\nelapsed<=0"),
            self.resp)
        self.assertTrue(all(not r["ok"] for r in bad), bad)

    def test_assertion_lines_roundtrip(self):
        lines = "status=200\njson:data.id=1\ncontains=x\nelapsed<=1000.0"
        self.assertEqual(assertions_to_lines(parse_assertion_lines(lines)), lines)


class TestStore(ServerCase):
    def test_collection_env_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(td)
            req = ApiRequest("查数据", "GET", "{{base}}/api/items", group="用户",
                             assertions=parse_assertion_lines("status=200"))
            store.save_request(req)
            store.save_environment(self.env); store.set_active_env("本地")
            store2 = Store(td)  # 重新加载
            self.assertEqual(store2.list_collections(), {"用户": ["查数据"]})
            self.assertEqual(store2.get_environment().variables["base"], self.base)
            report = run_collection(store2.get_requests(), store2.get_environment(),
                                    allow_private=True, store=store2)
            self.assertEqual((report["passed"], report["failed"]), (1, 0))
            self.assertIn("通过 1", format_report(report))
            hist = store2.history()
            self.assertEqual(hist[0]["status"], 200)
            self.assertNotIn("super-secret-123", json.dumps(hist, ensure_ascii=False))

    def test_export_import_no_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(td)
            store.save_request(ApiRequest("a", "GET", "{{base}}/x", group="g1"))
            store.save_environment(self.env)
            path = Path(td) / "col.json"
            self.assertEqual(store.export_collection(path), 1)
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("super-secret-123", text)
            store2 = Store(Path(td) / "other")
            self.assertEqual(store2.import_collection(path), 1)
            self.assertEqual(store2.list_collections(), {"g1": ["a"]})

    def test_import_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(td)
            evil = {"collections": {"../evil": [{"name": "x", "method": "GET", "url": "https://e.com"}]}}
            with self.assertRaises(ApiError):
                store.import_payload(evil)
            evil2 = {"collections": {"g": [{"name": "../../x", "method": "GET", "url": "https://e.com"}]}}
            with self.assertRaises(ApiError):
                store.import_payload(evil2)
            with self.assertRaises(ApiError):
                safe_join(td, "../escape.json")
            self.assertEqual(safe_join(td, "ok.json").name, "ok.json")

    def test_run_collection_failure_report(self):
        reqs = [ApiRequest("好", "GET", "{{base}}/api/items",
                           assertions=parse_assertion_lines("status=200")),
                ApiRequest("坏断言", "GET", "{{base}}/api/items",
                           assertions=parse_assertion_lines("status=500")),
                ApiRequest("连不上", "GET", "http://127.0.0.1:9/x")]
        report = run_collection(reqs, self.env, allow_private=True)
        self.assertEqual((report["total"], report["passed"], report["failed"]), (3, 1, 2))


class TestCurl(ServerCase):
    def test_generate_masked(self):
        req = ApiRequest("建", "POST", "{{base}}/api/items", body_type="json", body='{"a":1}',
                         headers={"Authorization": "Bearer {{token}}"})
        cmd = to_curl(req, self.env)
        self.assertIn("curl -X POST", cmd)
        self.assertNotIn("super-secret-123", cmd)
        self.assertIn("••••••", cmd)
        self.assertIn("super-secret-123", to_curl(req, self.env, mask=False))

    def test_parse_basic(self):
        req = parse_curl("curl -X PUT 'https://api.example.com/users/1?x=1' "
                         "-H 'Content-Type: application/json' -H 'X-A: b' -d '{\"name\":\"小狗\"}'")
        self.assertEqual(req.method, "PUT")
        self.assertEqual(req.headers["X-A"], "b")
        self.assertEqual(req.body_type, "json")
        self.assertEqual(json.loads(req.body)["name"], "小狗")

    def test_parse_infers_post_and_get(self):
        self.assertEqual(parse_curl("curl https://example.com -d 'a=1'").method, "POST")
        self.assertEqual(parse_curl("curl -s https://example.com").method, "GET")

    def test_parse_roundtrip_send(self):
        cmd = f"curl {self.base}/api/items -H 'Authorization: Bearer t'"
        req = parse_curl(cmd)
        resp = send(req, allow_private=True)
        self.assertEqual(resp.status, 200)

    def test_parse_kv_lines(self):
        self.assertEqual(parse_kv_lines("a=1\n# 注释\nB: 2"), {"a": "1", "B": "2"})


class TestV110(ServerCase):
    def test_extract_chain_login_then_use(self):
        env = Environment("本地", {"base": self.base})
        reqs = [
            ApiRequest("登录", "POST", "{{base}}/login", body_type="json", body="{}",
                       extracts=parse_extract_lines("access_token=json:data.id\nsid=header:X-Test")),
            ApiRequest("查", "GET", "{{base}}/api/items",
                       headers={"Authorization": "Bearer {{access_token}}", "X-Sid": "{{sid}}"},
                       assertions=parse_assertion_lines("status=200\njson:auth=Bearer 1")),
        ]
        report = run_collection(reqs, env, allow_private=True)
        self.assertEqual(report["failed"], 0, format_report(report))
        self.assertEqual(env.variables["access_token"], "1")
        self.assertIn("access_token", env.secret_keys)  # token 名自动敏感
        self.assertNotIn("Bearer 1", format_report(report).split("提取变量")[0].splitlines()[-1])
    def test_extract_lines_roundtrip_and_bad(self):
        ex = parse_extract_lines("token=json:data.token\n# 注释\nsid=header:X-Session")
        self.assertEqual(parse_extract_lines(extracts_to_lines(ex)), ex)
        with self.assertRaises(ApiError):
            parse_extract_lines("token=data.token")
    def test_extract_missing_fails_item(self):
        env = Environment("本地", {"base": self.base})
        req = ApiRequest("x", "GET", "{{base}}/api/items",
                         extracts=parse_extract_lines("nope=json:data.missing"))
        report = run_collection([req], env, allow_private=True)
        self.assertEqual(report["failed"], 1)
        self.assertTrue(report["items"][0]["extract_errors"])
    def test_multipart_upload_real_file(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "说明.txt"; f.write_text("上传内容-小狗", encoding="utf-8")
            req = ApiRequest("上传", "POST", "{{base}}/upload", body_type="multipart",
                             body=f"note=演示\nfile=@{f}")
            url, headers, body = build_final(req, self.env)
            self.assertIn("multipart/form-data; boundary=", headers["Content-Type"])
            self.assertIn("说明.txt".encode(), body); self.assertIn("上传内容-小狗".encode(), body)
            resp = send(req, self.env, allow_private=True)
            self.assertEqual(resp.status, 201)
            self.assertIn("multipart/form-data", resp.body)
            cmd = to_curl(req, self.env)
            self.assertIn("-F", cmd); self.assertIn("file=@", cmd)
    def test_multipart_missing_file_rejected(self):
        req = ApiRequest("上传", "POST", "https://example.com/up", body_type="multipart",
                         body="file=@/不存在/文件.txt")
        with self.assertRaises(ApiError):
            build_final(req)
    def test_parse_curl_form_and_get(self):
        req = parse_curl("curl https://example.com/up -F 'note=hi' -F 'file=@a.txt'")
        self.assertEqual(req.body_type, "multipart"); self.assertEqual(req.method, "POST")
        self.assertIn("file=@a.txt", req.body)
        req2 = parse_curl("curl -G https://example.com/search -d 'q=puppy&page=2'")
        self.assertEqual(req2.method, "GET")
        self.assertEqual(req2.query, {"q": "puppy", "page": "2"})
    def test_openapi_import(self):
        payload = {"openapi": "3.0.0", "servers": [{"url": "https://api.example.com/v1"}],
                   "paths": {"/items/{id}": {"get": {
                       "summary": "查单项", "tags": ["商品"],
                       "parameters": [{"name": "id", "in": "path", "required": True},
                                      {"name": "page", "in": "query",
                                       "schema": {"default": 1}}],
                       "responses": {"200": {"description": "ok"}}}},
                             "/items": {"post": {
                                 "operationId": "createItem", "tags": ["商品"],
                                 "requestBody": {"content": {"application/json":
                                     {"example": {"name": "小狗"}}}},
                                 "responses": {"201": {"description": "created"}}}}}}
        reqs = parse_openapi(payload)
        self.assertEqual(len(reqs), 2)
        get = next(r for r in reqs if r.method == "GET")
        self.assertEqual(get.url, "https://api.example.com/v1/items/{{id}}")
        self.assertEqual(get.query, {"page": "1"}); self.assertEqual(get.group, "商品")
        self.assertEqual(get.assertions, [{"type": "status", "expected": 200}])
        post = next(r for r in reqs if r.method == "POST")
        self.assertEqual(json.loads(post.body), {"name": "小狗"})
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "home")
            spec = Path(td) / "openapi.json"
            spec.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(store.import_openapi(spec), 2)
            self.assertEqual(len(store.get_requests("商品")), 2)
        with self.assertRaises(ApiError):
            parse_openapi({"nope": 1})


class TestV120(ServerCase):
    def test_cookie_session_chain_and_no_leak(self):
        reqs = [ApiRequest("登录", "POST", "{{base}}/login", body_type="json", body="{}"),
                ApiRequest("查", "GET", "{{base}}/api/items",
                           assertions=parse_assertion_lines("json:cookie=sid=session-abc; theme=dark"))]
        report = run_collection(reqs, Environment("本地", {"base": self.base}), allow_private=True)
        self.assertEqual(report["failed"], 0, format_report(report))
        self.assertEqual(report["items"][1]["cookies"], ["sid", "theme"])
        self.assertNotIn("session-abc", format_report(report))  # 报告只列名/打码
        off = run_collection(reqs, Environment("本地", {"base": self.base}),
                             allow_private=True, use_cookies=False)
        self.assertEqual(off["failed"], 1)
        jar = CookieSession(); jar.absorb(["a=1; Path=/", "b=2"])
        jar.absorb(["a=; Max-Age=0"])
        self.assertEqual(jar.header(), "b=2")

    def test_graphql_body(self):
        req = ApiRequest("g", "POST", "{{base}}/graphql", body_type="graphql",
                         body='query($id: Int!) { item(id: $id) { name } }\n---variables---\n{"id": 7}')
        url, headers, body = build_final(req, self.env)
        payload = json.loads(body)
        self.assertEqual(payload["variables"], {"id": 7})
        self.assertIn("query($id", payload["query"])
        resp = send(req, self.env, allow_private=True)
        self.assertEqual(resp.json()["echo"]["variables"]["id"], 7)
        with self.assertRaises(ApiError):
            build_final(ApiRequest("g", "POST", "https://e.com", body_type="graphql", body="  "))
        with self.assertRaises(ApiError):
            build_final(ApiRequest("g", "POST", "https://e.com", body_type="graphql",
                                   body="query { x }\n---variables---\n[1]"))

    def test_dynamic_variables(self):
        out = substitute("{{$timestamp}}/{{$uuid}}/{{$randomInt}}", Environment())
        ts, uid, rnd = out.split("/")
        self.assertTrue(ts.isdigit() and len(uid) == 36 and 0 <= int(rnd) <= 1000)
        self.assertIn("T", substitute("{{$isoTimestamp}}", Environment()))
        with self.assertRaises(ApiError):
            substitute("{{$nope}}", Environment())

    def test_new_assertions(self):
        resp = send(ApiRequest("查", "GET", "{{base}}/api/items"), self.env, allow_private=True)
        lines = ("status-in=200,201\njson-type:data.id=integer\njson-type:data.name=string\n"
                 "json-type:data.tags=array\nnot-contains=不存在")
        results = run_assertions(parse_assertion_lines(lines), resp)
        self.assertTrue(all(r["ok"] for r in results), results)
        bad = run_assertions(parse_assertion_lines("json-type:data.id=string\nnot-contains=小狗"), resp)
        self.assertTrue(all(not r["ok"] for r in bad))
        self.assertEqual(assertions_to_lines(parse_assertion_lines(lines)), lines)
        with self.assertRaises(ApiError):
            parse_assertion_lines("json-type:data.id=banana")

    def test_postman_import(self):
        payload = {"info": {"name": "我的集合",
                            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                   "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "real-secret-token"}]},
                   "item": [{"name": "用户", "item": [
                       {"name": "查用户", "request": {
                           "method": "GET",
                           "header": [{"key": "X-A", "value": "1"},
                                      {"key": "X-Off", "value": "x", "disabled": True}],
                           "url": {"raw": "https://api.example.com/users/:id?page=1",
                                   "query": [{"key": "page", "value": "1"}]}}},
                       {"name": "建用户", "request": {
                           "method": "POST", "url": "https://api.example.com/users",
                           "body": {"mode": "raw", "raw": "{\"name\": \"小狗\"}",
                                    "options": {"raw": {"language": "json"}}}}},
                       {"name": "GQL", "request": {
                           "method": "POST", "url": "https://api.example.com/graphql",
                           "body": {"mode": "graphql", "graphql": {
                               "query": "query { me { id } }", "variables": "{\"a\": 1}"}}}}]}]}
        reqs = parse_postman(payload)
        self.assertEqual(len(reqs), 3)
        get = reqs[0]
        self.assertEqual(get.group, "用户")
        self.assertEqual(get.url, "https://api.example.com/users/{{id}}")
        self.assertEqual(get.query, {"page": "1"})
        self.assertNotIn("X-Off", get.headers)
        self.assertEqual(get.headers["Authorization"], "Bearer {{token}}")  # 真实凭据不落盘
        self.assertNotIn("real-secret-token", json.dumps([r.to_dict() for r in reqs]))
        self.assertEqual(reqs[1].body_type, "json")
        self.assertEqual(reqs[2].body_type, "graphql")
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "home")
            f = Path(td) / "c.postman_collection.json"
            f.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(store.import_any(f), (3, "Postman"))
        with self.assertRaises(ApiError):
            parse_postman({"nope": []})

    def test_har_import(self):
        payload = {"log": {"entries": [{
            "request": {"method": "POST", "url": "https://api.example.com/items?page=2",
                        "headers": [{"name": "Authorization", "value": "Bearer har-secret"},
                                    {"name": "Content-Type", "value": "application/json"},
                                    {"name": ":authority", "value": "api.example.com"}],
                        "queryString": [{"name": "page", "value": "2"}],
                        "postData": {"mimeType": "application/json", "text": "{\"a\":1}"}},
            "response": {"status": 201}}]}}
        reqs = parse_har(payload)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0].headers["Authorization"], "Bearer {{token}}")
        self.assertNotIn(":authority", reqs[0].headers)
        self.assertEqual(reqs[0].query, {"page": "2"})
        self.assertEqual(reqs[0].assertions, [{"type": "status", "expected": 201}])
        self.assertNotIn("har-secret", json.dumps(reqs[0].to_dict()))

    def test_data_driven_bail_and_reports(self):
        req = ApiRequest("分页", "GET", "{{base}}/api/items?page={{page}}",
                         assertions=parse_assertion_lines("status=200"))
        env = Environment("本地", {"base": self.base})
        with tempfile.TemporaryDirectory() as td:
            csv_file = Path(td) / "data.csv"
            csv_file.write_text("page\n1\n2\n3\n", encoding="utf-8")
            rows = load_data_rows(csv_file)
            self.assertEqual(rows, [{"page": "1"}, {"page": "2"}, {"page": "3"}])
            json_file = Path(td) / "data.json"
            json_file.write_text('[{"page": 1}]', encoding="utf-8")
            self.assertEqual(load_data_rows(json_file), [{"page": "1"}])
        report = run_collection([req], env, allow_private=True, data_rows=rows)
        self.assertEqual((report["total"], report["passed"], report["iterations"]), (3, 3, 3))
        self.assertIn("page=2", report["items"][1]["url"])
        self.assertNotIn("page", env.variables)  # 数据行不污染原环境
        xml = junit_xml(report)
        self.assertIn('tests="3"', xml); self.assertIn("分页 (#2)", xml)
        bad = ApiRequest("坏", "GET", "{{base}}/api/items",
                         assertions=parse_assertion_lines("status=500"))
        bailed = run_collection([bad, req], env, allow_private=True,
                                data_rows=[{"page": "1"}], bail=True)
        self.assertEqual(bailed["total"], 1)
        self.assertIn("<failure", junit_xml(bailed))

    def test_code_generation_masked(self):
        req = ApiRequest("建", "POST", "{{base}}/api/items", body_type="json", body='{"a":1}',
                         headers={"Authorization": "Bearer {{token}}"})
        py = to_code(req, self.env, "python")
        compile(py, "<gen>", "exec")
        self.assertIn("urllib.request", py); self.assertNotIn("super-secret-123", py)
        js = to_code(req, self.env, "fetch")
        self.assertIn("await fetch", js); self.assertNotIn("super-secret-123", js)
        up = ApiRequest("上传", "POST", "{{base}}/up", body_type="multipart",
                        body="note=hi\nfile=@/tmp/不存在也行.txt")
        compile(to_code(up, self.env, "python"), "<gen>", "exec")  # 生成代码不需文件存在
        self.assertIn("FormData", to_code(up, self.env, "fetch"))
        self.assertIn("-F", to_curl(up, self.env))
        with self.assertRaises(ApiError):
            to_code(req, self.env, "ruby")


if __name__ == "__main__":
    unittest.main()
