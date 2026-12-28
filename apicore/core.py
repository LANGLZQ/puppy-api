"""小狗接口测试核心：纯标准库。请求构建/发送、环境变量、集合、历史、断言、cURL、安全防护。

全部自写，只借鉴同类工具的通用概念（集合/环境/断言），不复制任何第三方代码。
"""
import base64
import csv
import datetime
import io
import ipaddress
import json
import mimetypes
import secrets as _secrets
import os
import re
import shlex
import socket
import time
import urllib.error
import uuid
from xml.sax.saxutils import escape as _xml_escape, quoteattr as _xml_quote
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path

VERSION = "1.2.0"
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
BODY_TYPES = ["none", "json", "form", "raw", "multipart", "graphql"]
MAX_UPLOAD = 20 * 1024 * 1024  # multipart 单文件上限
MAX_BODY = 5 * 1024 * 1024          # 响应读取上限 5MB
MAX_IMPORT = 2 * 1024 * 1024        # 导入集合文件上限 2MB
HISTORY_CAP = 200
VAR_RE = re.compile(r"\{\{\s*(\$?[A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
SECRET_HINT = re.compile(r"(token|secret|password|passwd|api[_-]?key|authorization|cookie)", re.I)


class ApiError(Exception):
    pass


class BlockedAddress(ApiError):
    """目标（或重定向目标）是内网/本机地址且未显式允许。"""


# ---------------------------------------------------------------- 数据模型
@dataclass
class ApiRequest:
    name: str = "未命名请求"
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    query: dict = field(default_factory=dict)
    body_type: str = "none"          # none/json/form/raw
    body: str = ""                   # json/raw 为文本；form 为 k=v 行或 JSON 对象文本
    timeout: float = 30.0
    group: str = "默认"
    assertions: list = field(default_factory=list)  # [{type,...}]
    extracts: list = field(default_factory=list)    # [{var, source: json|header, path}] 响应提取链

    def validate(self):
        if self.method.upper() not in METHODS:
            raise ApiError(f"不支持的方法: {self.method}（支持 {','.join(METHODS)}）")
        self.method = self.method.upper()
        if self.body_type not in BODY_TYPES:
            raise ApiError(f"不支持的 Body 类型: {self.body_type}")
        if not (0 < float(self.timeout) <= 300):
            raise ApiError("超时须在 0~300 秒之间")
        _check_safe_name(self.name, "请求名")
        _check_safe_name(self.group, "分组名")
        for e in self.extracts or []:
            if not isinstance(e, dict) or e.get("source") not in ("json", "header") \
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", str(e.get("var", ""))) \
                    or not str(e.get("path", "")).strip():
                raise ApiError(f"提取规则不合法: {e}（例 token=json:data.token）")
        return self

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        if not isinstance(d, dict):
            raise ApiError("请求必须是对象")
        allowed = {f for f in cls.__dataclass_fields__}
        unknown = set(d) - allowed
        if unknown:
            raise ApiError(f"请求含未知字段: {sorted(unknown)}")
        r = cls(**{k: d[k] for k in d})
        if not isinstance(r.headers, dict) or not isinstance(r.query, dict):
            raise ApiError("headers/query 必须是对象")
        r.headers = {str(k): str(v) for k, v in r.headers.items()}
        r.query = {str(k): str(v) for k, v in r.query.items()}
        if not isinstance(r.assertions, list) or not isinstance(r.extracts, list):
            raise ApiError("assertions/extracts 必须是数组")
        return r.validate()


@dataclass
class Environment:
    name: str = "默认"
    variables: dict = field(default_factory=dict)
    secret_keys: list = field(default_factory=list)  # 敏感变量名：打码显示、不落日志/历史

    def is_secret(self, key):
        return key in self.secret_keys or bool(SECRET_HINT.search(key))

    def secret_values(self):
        return [str(v) for k, v in self.variables.items() if self.is_secret(k) and str(v)]

    def display(self):
        """打码后的变量表（给 UI/日志用）。"""
        return {k: ("••••••" if self.is_secret(k) else v) for k, v in self.variables.items()}

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        e = cls(name=str(d.get("name", "默认")),
                variables={str(k): str(v) for k, v in (d.get("variables") or {}).items()},
                secret_keys=[str(x) for x in (d.get("secret_keys") or [])])
        _check_safe_name(e.name, "环境名")
        return e


@dataclass
class ApiResponse:
    status: int = 0
    reason: str = ""
    headers: dict = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    size: int = 0
    url: str = ""
    warnings: list = field(default_factory=list)
    set_cookies: list = field(default_factory=list)  # 原始 Set-Cookie（多条不合并丢失）

    @property
    def ok(self):
        return 200 <= self.status < 300

    def json(self):
        return json.loads(self.body)

    def pretty_body(self):
        try:
            return json.dumps(json.loads(self.body), ensure_ascii=False, indent=2)
        except Exception:
            return self.body

    def summary(self):
        return f"{self.status} {self.reason} · {self.elapsed_ms:.0f} ms · {self.size} B"


def _check_safe_name(name, what="名称"):
    """防路径穿越：名称里不许出现路径分隔/.. /绝对路径/控制字符。"""
    s = str(name or "").strip()
    if not s:
        raise ApiError(f"{what}不能为空")
    if len(s) > 120 or any(c in s for c in "/\\\0") or s in (".", "..") or ".." in s \
            or any(ord(c) < 32 for c in s):
        raise ApiError(f"{what}不合法（防路径穿越）: {name!r}")
    return s


def safe_join(base, filename):
    """把 filename 安全拼到 base 下，穿越则拒绝。"""
    base = Path(base).resolve()
    target = (base / filename).resolve()
    if base != target and base not in target.parents:
        raise ApiError(f"路径穿越被拒绝: {filename}")
    return target


# ---------------------------------------------------------------- 变量替换/打码
def substitute(text, env):
    """把 {{变量}} 替换为环境值；缺失变量报错（不静默发错请求）。"""
    if text is None:
        return text
    variables = env.variables if env else {}
    missing = []

    def repl(m):
        key = m.group(1)
        if key.startswith("$"):  # Postman 式动态变量，每次生成新值
            now = datetime.datetime.now(datetime.timezone.utc)
            dyn = {"$timestamp": str(int(now.timestamp())),
                   "$isoTimestamp": now.isoformat().replace("+00:00", "Z"),
                   "$uuid": str(uuid.uuid4()), "$guid": str(uuid.uuid4()),
                   "$randomInt": str(_secrets.randbelow(1001))}
            if key in dyn:
                return dyn[key]
            missing.append(key); return m.group(0)
        if key not in variables:
            missing.append(key)
            return m.group(0)
        return str(variables[key])

    out = VAR_RE.sub(repl, str(text))
    if missing:
        raise ApiError(f"环境变量未定义: {', '.join(sorted(set(missing)))}"
                       f"（当前环境: {env.name if env else '无'}）")
    return out


def mask_secrets(text, env=None, extra=()):
    """把敏感值与 Authorization 等从文本里打码（日志/历史/cURL 默认用）。"""
    out = str(text or "")
    values = list(extra)
    if env:
        values += env.secret_values()
    for v in sorted({v for v in values if v and len(v) >= 3}, key=len, reverse=True):
        out = out.replace(v, "••••••")
    out = re.sub(r"(?i)(authorization\s*[:=]\s*)(bearer\s+|basic\s+)?[^\s'\"]+",
                 r"\1\2••••••", out)
    out = re.sub(r"(?i)(cookie\s*[:=]\s*)[^\s'\"]+(?:;[^'\"]*)?", r"\1••••••", out)
    return out


def parse_kv_lines(text):
    """解析 k=v / k: v 行（Headers/Query/环境变量/表单共用），# 开头为注释。"""
    out = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sep = "=" if "=" in line and (":" not in line or line.index("=") < line.index(":")) else ":"
        if sep not in line:
            raise ApiError(f"无法解析行（需 k=v 或 k: v）: {line}")
        k, v = line.split(sep, 1)
        out[k.strip()] = v.strip()
    return out


def kv_to_lines(d):
    return "\n".join(f"{k}={v}" for k, v in (d or {}).items())


# ---------------------------------------------------------------- SSRF 防护
def _ip_is_private(ip):
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified)


def host_is_private(host, resolve=True):
    """判断主机是否内网/本机。域名会解析全部 A/AAAA，任一内网即视为内网（防 DNS 指向内网）。"""
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return True
    if h in ("localhost",) or h.endswith(".localhost") or h.endswith(".local") \
            or h.endswith(".internal") or h.endswith(".lan"):
        return True
    try:
        return _ip_is_private(ipaddress.ip_address(h))
    except ValueError:
        pass
    if not resolve:
        return False
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError:
        return False  # 解析失败交给 urllib 报错；解析不到也连不上内网
    for info in infos:
        try:
            if _ip_is_private(ipaddress.ip_address(info[4][0])):
                return True
        except ValueError:
            continue
    return False


def check_url_allowed(url, allow_private=False):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ApiError(f"只支持 http/https，收到: {parts.scheme or '(无协议)'}")
    if not parts.hostname:
        raise ApiError(f"URL 缺主机名: {url}")
    if parts.username or parts.password:
        raise ApiError("URL 里不要内嵌账号密码，请改用 Headers（如 Authorization）")
    if not allow_private and host_is_private(parts.hostname):
        raise BlockedAddress(
            f"已拒绝内网/本机地址: {parts.hostname}。本地开发请显式勾选/加 --allow-private。")
    return parts


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private):
        self.allow_private = allow_private
        self.warnings = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.allow_private:
            host = urllib.parse.urlsplit(newurl).hostname or ""
            if host_is_private(host):
                raise BlockedAddress(
                    f"重定向指向内网/本机地址，已拦截不跟随: {newurl}。"
                    "本地开发请显式允许内网后重试。")
        self.warnings.append(f"重定向 {code} → {newurl}")
        if len(self.warnings) > 5:
            raise ApiError("重定向次数过多（>5）")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# ---------------------------------------------------------------- 请求构建/发送
def build_final(req, env=None):
    """变量替换 + Query 拼接 + Body 编码，返回 (url, headers, body_bytes|None)。"""
    req.validate()
    url = substitute(req.url.strip(), env)
    if not url:
        raise ApiError("URL 不能为空")
    if "://" not in url:
        url = "https://" + url
    headers = {substitute(k, env): substitute(v, env) for k, v in req.headers.items()}
    query = {substitute(k, env): substitute(v, env) for k, v in req.query.items()}
    if query:
        parts = urllib.parse.urlsplit(url)
        existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        merged = existing + list(query.items())
        url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(merged)))
    body = None
    raw_body = substitute(req.body or "", env)
    if req.body_type == "json" and raw_body.strip():
        try:
            obj = json.loads(raw_body)
        except json.JSONDecodeError as e:
            raise ApiError(f"JSON Body 不合法: {e}")
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        headers.setdefault("Content-Type", "application/json; charset=utf-8")
    elif req.body_type == "form" and raw_body.strip():
        if raw_body.strip().startswith("{"):
            form = {str(k): str(v) for k, v in json.loads(raw_body).items()}
        else:
            form = parse_kv_lines(raw_body)
        body = urllib.parse.urlencode(form).encode("utf-8")
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif req.body_type == "raw" and raw_body:
        body = raw_body.encode("utf-8")
    elif req.body_type == "graphql":
        if not raw_body.strip():
            raise ApiError("GraphQL Body 为空（写查询语句；变量另起一行 ---variables--- 后跟 JSON）")
        query_text, sep, var_text = raw_body.partition("---variables---")
        payload = {"query": query_text.strip()}
        if sep and var_text.strip():
            try:
                variables = json.loads(var_text)
            except json.JSONDecodeError as e:
                raise ApiError(f"GraphQL variables 不是合法 JSON: {e}")
            if not isinstance(variables, dict):
                raise ApiError("GraphQL variables 必须是 JSON 对象")
            payload["variables"] = variables
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.setdefault("Content-Type", "application/json; charset=utf-8")
    elif req.body_type == "multipart" and raw_body.strip():
        body, ctype = _build_multipart(raw_body)
        for k in [k for k in headers if k.lower() == "content-type"]:
            del headers[k]
        headers["Content-Type"] = ctype
    headers.setdefault("User-Agent", f"puppy-api/{VERSION}")
    headers.setdefault("Accept", "application/json, */*")
    return url, headers, body


def _multipart_fields(raw_body):
    """multipart Body 每行 k=v（文本字段）或 k=@文件路径（文件上传）。"""
    fields = []
    for line in str(raw_body or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ApiError(f"multipart 行需 k=v 或 k=@文件: {line}")
        k, v = line.split("=", 1)
        fields.append((k.strip(), v.strip()))
    if not fields:
        raise ApiError("multipart Body 为空（每行 k=v 或 k=@文件路径）")
    return fields


def _build_multipart(raw_body):
    boundary = "puppyapi" + _secrets.token_hex(12)
    chunks = []
    for k, v in _multipart_fields(raw_body):
        safe_k = k.replace('"', "").replace("\r", "").replace("\n", "")
        if v.startswith("@"):
            fpath = Path(v[1:]).expanduser()
            if not fpath.is_file():
                raise ApiError(f"上传文件不存在: {fpath}")
            if fpath.stat().st_size > MAX_UPLOAD:
                raise ApiError(f"上传文件过大（>{MAX_UPLOAD // 1024 // 1024}MB）: {fpath}")
            data = fpath.read_bytes()
            mime = mimetypes.guess_type(fpath.name)[0] or "application/octet-stream"
            fname = fpath.name.replace('"', "")
            chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                          f'name="{safe_k}"; filename="{fname}"\r\n'
                          f"Content-Type: {mime}\r\n\r\n".encode() + data + b"\r\n")
        else:
            chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                          f'name="{safe_k}"\r\n\r\n{v}\r\n'.encode())
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class CookieSession:
    """集合运行内的 Cookie 会话：吸收 Set-Cookie，后续请求自动带上（不落盘/不进报告值）。
    简化版：按名保存，Max-Age<=0 或空值删除；不做域名/路径作用域（只打自己有权测的服务）。"""
    def __init__(self):
        self.cookies = {}
    def absorb(self, set_cookies):
        for raw in set_cookies or []:
            parts = [x.strip() for x in str(raw).split(";")]
            if not parts or "=" not in parts[0]:
                continue
            name, value = parts[0].split("=", 1)
            attrs = {x.split("=", 1)[0].lower(): (x.split("=", 1)[1] if "=" in x else "")
                     for x in parts[1:] if x}
            try:
                expired = int(attrs.get("max-age", "1")) <= 0
            except ValueError:
                expired = False
            if expired or value == "":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        return sorted(self.cookies)
    def header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())


def send(req, env=None, allow_private=False, cookies=None):
    """真发请求（urllib）。HTTP 错误状态也返回响应（方便断言 4xx/5xx），网络错误抛 ApiError。
    cookies=CookieSession 时自动带/收 Cookie（显式 Cookie 头优先，不覆盖）。"""
    url, headers, body = build_final(req, env)
    if cookies is not None and cookies.header() \
            and not any(k.lower() == "cookie" for k in headers):
        headers["Cookie"] = cookies.header()
    check_url_allowed(url, allow_private)
    guard = _GuardedRedirect(allow_private)
    opener = urllib.request.build_opener(guard)
    request = urllib.request.Request(url, data=body, headers=headers, method=req.method)
    start = time.perf_counter()
    try:
        with opener.open(request, timeout=float(req.timeout)) as resp:
            data = resp.read(MAX_BODY + 1)
            status, reason, resp_headers, final_url = resp.status, resp.reason, dict(resp.headers), resp.geturl()
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        data = e.read(MAX_BODY + 1)
        status, reason, resp_headers, final_url = e.code, e.reason, dict(e.headers or {}), e.geturl()
        set_cookies = (e.headers.get_all("Set-Cookie") or []) if e.headers else []
    except BlockedAddress:
        raise
    except Exception as e:  # URLError/timeout/SSL 等
        raise ApiError(mask_secrets(f"请求失败: {e}", env))
    elapsed = (time.perf_counter() - start) * 1000
    warnings = list(guard.warnings)
    if len(data) > MAX_BODY:
        warnings.append(f"响应超过 {MAX_BODY // 1024 // 1024}MB，已截断显示")
        data = data[:MAX_BODY]
    text = data.decode("utf-8", errors="replace")
    if cookies is not None:
        cookies.absorb(set_cookies)
    return ApiResponse(status=status, reason=reason or "", headers=resp_headers, body=text,
                       elapsed_ms=elapsed, size=len(data), url=final_url, warnings=warnings,
                       set_cookies=list(set_cookies))


# ---------------------------------------------------------------- 断言
def _json_path(obj, path):
    """取 a.b[0].c 路径；不存在抛 KeyError。"""
    cur = obj
    for token in re.findall(r"[^.\[\]]+|\[\d+\]", str(path)):
        if token.startswith("["):
            cur = cur[int(token[1:-1])]
        else:
            if not isinstance(cur, dict) or token not in cur:
                raise KeyError(path)
            cur = cur[token]
    return cur


def run_assertions(assertions, resp):
    """返回 [{type, ok, detail}]。类型: status / json_field / contains / elapsed_max / header。"""
    results = []
    for a in assertions or []:
        t = a.get("type")
        try:
            if t == "status":
                exp = int(a["expected"]); ok = resp.status == exp
                detail = f"状态码 {resp.status} {'==' if ok else '!='} 期望 {exp}"
            elif t == "json_field":
                path = a["path"]
                try:
                    val = _json_path(resp.json(), path)
                except Exception:
                    results.append({"type": t, "ok": False, "detail": f"JSON 字段 {path} 不存在或响应非 JSON"})
                    continue
                if "expected" in a:
                    ok = val == a["expected"]
                    detail = f"{path} = {val!r} {'==' if ok else '!='} 期望 {a['expected']!r}"
                else:
                    ok = True; detail = f"{path} 存在 = {val!r}"
            elif t == "status_in":
                exp = [int(x) for x in a["expected"]]; ok = resp.status in exp
                detail = f"状态码 {resp.status} {'在' if ok else '不在'} {exp} 中"
            elif t == "json_type":
                path, want = a["path"], str(a["expected"]).lower()
                try:
                    val = _json_path(resp.json(), path)
                except Exception:
                    results.append({"type": t, "ok": False, "detail": f"JSON 字段 {path} 不存在或响应非 JSON"})
                    continue
                got = ("null" if val is None else "boolean" if isinstance(val, bool)
                       else "integer" if isinstance(val, int) else "number" if isinstance(val, float)
                       else "string" if isinstance(val, str) else "array" if isinstance(val, list)
                       else "object")
                ok = got == want or (want == "number" and got == "integer")
                detail = f"{path} 类型 {got} {'==' if ok else '!='} 期望 {want}"
            elif t == "not_contains":
                needle = str(a["expected"]); ok = needle not in resp.body
                detail = f"响应{'不包含' if ok else '不应包含但包含'} {needle!r}"
            elif t == "contains":
                needle = str(a["expected"]); ok = needle in resp.body
                detail = f"响应{'包含' if ok else '不包含'} {needle!r}"
            elif t == "elapsed_max":
                limit = float(a["expected"]); ok = resp.elapsed_ms <= limit
                detail = f"耗时 {resp.elapsed_ms:.0f}ms {'≤' if ok else '>'} 上限 {limit:.0f}ms"
            elif t == "header":
                name = str(a["path"]); val = next((v for k, v in resp.headers.items()
                                                   if k.lower() == name.lower()), None)
                if "expected" in a:
                    ok = val is not None and str(a["expected"]) in val
                    detail = f"响应头 {name} = {val!r}"
                else:
                    ok = val is not None; detail = f"响应头 {name} {'存在' if ok else '不存在'}"
            else:
                ok, detail = False, f"未知断言类型: {t}"
        except Exception as e:
            ok, detail = False, f"断言执行错误: {e}"
        results.append({"type": t, "ok": bool(ok), "detail": detail})
    return results


def parse_assertion_lines(text):
    """GUI/CLI 友好格式，每行一条：
    status=200 / json:data.id=1 / json:data.name（只查存在）/ contains=hello / elapsed<=1000 / header:Content-Type~json
    """
    out = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("status-in="):
            out.append({"type": "status_in",
                        "expected": [int(x) for x in line.split("=", 1)[1].split(",") if x.strip()]})
        elif low.startswith("status="):
            out.append({"type": "status", "expected": int(line.split("=", 1)[1])})
        elif low.startswith("json-type:"):
            path, _, want = line[len("json-type:"):].partition("=")
            if want.strip().lower() not in ("string", "number", "integer", "boolean",
                                            "object", "array", "null"):
                raise ApiError(f"json-type 类型不合法: {line}")
            out.append({"type": "json_type", "path": path.strip(), "expected": want.strip().lower()})
        elif low.startswith("not-contains="):
            out.append({"type": "not_contains", "expected": line.split("=", 1)[1]})
        elif low.startswith("json:"):
            rest = line[5:]
            if "=" in rest:
                path, raw = rest.split("=", 1)
                try:
                    expected = json.loads(raw)
                except Exception:
                    expected = raw
                out.append({"type": "json_field", "path": path.strip(), "expected": expected})
            else:
                out.append({"type": "json_field", "path": rest.strip()})
        elif low.startswith("contains="):
            out.append({"type": "contains", "expected": line.split("=", 1)[1]})
        elif low.startswith("elapsed<="):
            out.append({"type": "elapsed_max", "expected": float(line.split("<=", 1)[1])})
        elif low.startswith("header:"):
            rest = line[7:]
            if "~" in rest:
                name, exp = rest.split("~", 1)
                out.append({"type": "header", "path": name.strip(), "expected": exp.strip()})
            else:
                out.append({"type": "header", "path": rest.strip()})
        else:
            raise ApiError(f"无法解析断言行: {line}（例 status=200 / json:data.id=1 / contains=x / elapsed<=1000）")
    return out


def assertions_to_lines(assertions):
    lines = []
    for a in assertions or []:
        t = a.get("type")
        if t == "status":
            lines.append(f"status={a.get('expected')}")
        elif t == "status_in":
            lines.append("status-in=" + ",".join(str(x) for x in a.get("expected", [])))
        elif t == "json_type":
            lines.append(f"json-type:{a.get('path')}={a.get('expected')}")
        elif t == "not_contains":
            lines.append(f"not-contains={a.get('expected')}")
        elif t == "json_field":
            lines.append(f"json:{a.get('path')}" + (f"={json.dumps(a['expected'], ensure_ascii=False)}"
                                                    if "expected" in a else ""))
        elif t == "contains":
            lines.append(f"contains={a.get('expected')}")
        elif t == "elapsed_max":
            lines.append(f"elapsed<={a.get('expected')}")
        elif t == "header":
            lines.append(f"header:{a.get('path')}" + (f"~{a['expected']}" if "expected" in a else ""))
    return "\n".join(lines)


# ---------------------------------------------------------------- 变量提取链
def parse_extract_lines(text):
    """每行一条：token=json:data.token / sid=header:X-Session。提取值供后续请求 {{变量}} 用。"""
    out = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(json|header):(.+)", line)
        if not m:
            raise ApiError(f"无法解析提取行: {line}（例 token=json:data.token / sid=header:X-Session）")
        out.append({"var": m.group(1), "source": m.group(2), "path": m.group(3).strip()})
    return out


def extracts_to_lines(extracts):
    return "\n".join(f"{e.get('var')}={e.get('source')}:{e.get('path')}" for e in extracts or [])


def apply_extracts(req, resp, env):
    """把响应字段提取进环境变量（供集合后续请求链式使用）。返回 (变量名列表, 错误列表)。
    变量名含 token/secret 等自动标记敏感，报告只列名不列值。"""
    names, errors = [], []
    if env is None:
        return names, (["无环境，无法保存提取变量"] if req.extracts else [])
    for e in req.extracts or []:
        try:
            if e["source"] == "json":
                val = _json_path(resp.json(), e["path"])
            else:
                val = next((v for k, v in resp.headers.items()
                            if k.lower() == e["path"].lower()), None)
                if val is None:
                    raise KeyError(e["path"])
        except Exception:
            errors.append(f"提取 {e['var']} 失败：{e['source']}:{e['path']} 不存在")
            continue
        env.variables[e["var"]] = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        if env.is_secret(e["var"]) and e["var"] not in env.secret_keys:
            env.secret_keys.append(e["var"])
        names.append(e["var"])
    return names, errors


# ---------------------------------------------------------------- cURL
def to_curl(req, env=None, mask=True):
    if req.body_type == "multipart":  # 生成命令不需文件真存在
        clone = ApiRequest.from_dict({**req.to_dict(), "body_type": "none", "body": ""})
        url, headers, body = build_final(clone, env)
    else:
        url, headers, body = build_final(req, env)
    parts = [f"curl -X {req.method}", shlex.quote(url)]
    for k, v in headers.items():
        if req.body_type == "multipart" and k.lower() == "content-type":
            continue  # -F 会自带 multipart 头
        parts.append("-H " + shlex.quote(f"{k}: {v}"))
    if req.body_type == "multipart":
        for k, v in _multipart_fields(substitute(req.body or "", env)):
            parts.append("-F " + shlex.quote(f"{k}={v}"))
    elif body is not None:
        parts.append("--data-raw " + shlex.quote(body.decode("utf-8", errors="replace")))
    cmd = " \\\n  ".join(parts)
    return mask_secrets(cmd, env) if mask else cmd


def parse_curl(text):
    """基础解析：-X/--request、-H/--header、-d/--data*/--json、-u、URL；忽略 -s/-L/-k 等开关。"""
    s = str(text or "").strip().replace("\\\n", " ")
    if not s:
        raise ApiError("cURL 命令为空")
    try:
        tokens = shlex.split(s)
    except ValueError as e:
        raise ApiError(f"cURL 解析失败（引号不配对？）: {e}")
    if tokens and tokens[0] in ("curl", "curl.exe"):
        tokens = tokens[1:]
    method, url, headers, data = None, "", {}, None
    form_parts, use_get = [], False
    i = 0
    value_flags = {"-o", "--output", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie",
                   "-x", "--proxy", "--connect-timeout", "-m", "--max-time"}
    while i < len(tokens):
        tok = tokens[i]
        def nxt():
            nonlocal i
            i += 1
            if i >= len(tokens):
                raise ApiError(f"cURL 参数 {tok} 缺值")
            return tokens[i]
        if tok in ("-X", "--request"):
            method = nxt().upper()
        elif tok in ("-H", "--header"):
            h = nxt()
            if ":" in h:
                k, v = h.split(":", 1); headers[k.strip()] = v.strip()
        elif tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json"):
            data = nxt()
            if tok == "--json":
                headers.setdefault("Content-Type", "application/json")
        elif tok in ("-F", "--form", "--form-string"):
            form_parts.append(nxt())
        elif tok in ("-G", "--get"):
            use_get = True
        elif tok in ("-u", "--user"):
            import base64
            headers["Authorization"] = "Basic " + base64.b64encode(nxt().encode()).decode()
        elif tok == "--url":
            url = nxt()
        elif tok in value_flags:
            v = nxt()
            if tok in ("-A", "--user-agent"):
                headers["User-Agent"] = v
            elif tok in ("-b", "--cookie"):
                headers["Cookie"] = v
        elif tok.startswith("-") and tok != "-":
            pass  # -s/-L/-k/-i/-v/--compressed 等开关忽略
        else:
            url = tok
        i += 1
    if not url:
        raise ApiError("cURL 里没找到 URL")
    query = {}
    if use_get and data is not None:
        query = dict(urllib.parse.parse_qsl(data, keep_blank_values=True))
        data = None
    if method is None:
        method = "GET" if use_get else ("POST" if (data is not None or form_parts) else "GET")
    if form_parts:
        return ApiRequest(name="cURL 导入", method=method, url=url, headers=headers,
                          query=query, body_type="multipart",
                          body="\n".join(form_parts)).validate()
    body_type = "none"
    if data is not None:
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        if "json" in ctype:
            body_type = "json"
        elif "form-urlencoded" in ctype:
            body_type = "form"
        else:
            try:
                json.loads(data); body_type = "json"
            except Exception:
                body_type = "raw"
    return ApiRequest(name="cURL 导入", method=method, url=url, headers=headers, query=query,
                      body_type=body_type, body=data or "").validate()



def to_code(req, env=None, lang="python", mask=True):
    """代码生成（学 Paw/Apifox/Scalar 的通用能力，自写模板）：python(urllib)/fetch。
    默认打码敏感值；multipart 生成 FormData/文件读取代码。"""
    if lang not in ("python", "fetch"):
        raise ApiError(f"不支持的代码语言: {lang}（支持 python/fetch）")
    if req.body_type == "multipart":
        clone = ApiRequest.from_dict({**req.to_dict(), "body_type": "none", "body": ""})
        url, headers, body = build_final(clone, env)
    else:
        url, headers, body = build_final(req, env)
    body_text = body.decode("utf-8", errors="replace") if body is not None else None
    if lang == "fetch":
        hdrs = {k: v for k, v in headers.items()
                if not (req.body_type == "multipart" and k.lower() == "content-type")}
        lines = [f"const resp = await fetch({json.dumps(url, ensure_ascii=False)}, {{",
                 f"  method: {json.dumps(req.method)},",
                 f"  headers: {json.dumps(hdrs, ensure_ascii=False, indent=2)},"]
        if req.body_type == "multipart":
            lines.insert(0, "const form = new FormData();")
            for k, v in _multipart_fields(substitute(req.body or "", env)):
                if v.startswith("@"):
                    lines.insert(1, f"// 文件字段 {k}: 浏览器里换成 File 对象再 form.append({json.dumps(k)}, file)")
                else:
                    lines.insert(1, f"form.append({json.dumps(k)}, {json.dumps(v, ensure_ascii=False)});")
            lines.append("  body: form,")
        elif body_text is not None and req.method not in ("GET", "HEAD"):
            lines.append(f"  body: {json.dumps(body_text, ensure_ascii=False)},")
        lines += ["});", "console.log(resp.status, await resp.text());"]
        code = "\n".join(lines)
    else:
        lines = ["import urllib.request", ""]
        if req.body_type == "multipart":
            fields = _multipart_fields(substitute(req.body or "", env))
            lines += ["import mimetypes, os, uuid",
                      f"fields = {fields!r}  # k=@路径 为文件上传",
                      "boundary = '----puppy' + uuid.uuid4().hex",
                      "chunks = []",
                      "for k, v in fields:",
                      "    if v.startswith('@'):",
                      "        path = v[1:]; data = open(path, 'rb').read()",
                      "        mime = mimetypes.guess_type(path)[0] or 'application/octet-stream'",
                      "        head = ('--' + boundary + '\\r\\nContent-Disposition: form-data; '",
                      "                'name=' + chr(34) + k + chr(34) + '; filename=' + chr(34) + os.path.basename(path) + chr(34) + '\\r\\n'",
                      "                'Content-Type: ' + mime + '\\r\\n\\r\\n').encode()",
                      "        chunks.append(head + data + b'\\r\\n')",
                      "    else:",
                      "        chunks.append(('--' + boundary + '\\r\\nContent-Disposition: form-data; '",
                      "                      'name=' + chr(34) + k + chr(34) + '\\r\\n\\r\\n' + v + '\\r\\n').encode())",
                      "chunks.append(('--' + boundary + '--\\r\\n').encode())",
                      "body = b''.join(chunks)"]
            hdrs = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            lines += [f"headers = {hdrs!r}",
                      "headers['Content-Type'] = f'multipart/form-data; boundary={boundary}'"]
        else:
            lines += [f"headers = {headers!r}",
                      f"body = {body_text!r}.encode() if {body_text is not None!r} else None"]
        lines += [f"req = urllib.request.Request({url!r}, data=body, headers=headers, method={req.method!r})",
                  "with urllib.request.urlopen(req, timeout=30) as resp:",
                  "    print(resp.status, resp.read().decode('utf-8', 'replace'))"]
        code = "\n".join(lines)
    return mask_secrets(code, env) if mask else code

# ---------------------------------------------------------------- 存储：集合/环境/历史
def default_home():
    return Path(os.environ.get("PUPPY_API_HOME") or (Path.home() / ".puppy-api"))


class Store:
    """单文件 JSON 存储：collections{组:[请求]} / environments / history（历史已打码）。"""

    def __init__(self, home=None):
        self.home = Path(home) if home else default_home()
        self.file = self.home / "store.json"
        self.data = {"collections": {}, "environments": [], "history": [], "active_env": ""}
        self.load()

    def load(self):
        if self.file.exists():
            try:
                d = json.loads(self.file.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    self.data.update({k: d[k] for k in self.data if k in d})
            except Exception:
                pass  # 损坏则从空开始，不崩
        return self

    def save(self):
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.file)

    # 集合
    def save_request(self, req):
        req.validate()
        group = self.data["collections"].setdefault(req.group, [])
        for idx, old in enumerate(group):
            if old.get("name") == req.name:
                group[idx] = req.to_dict(); self.save(); return req
        group.append(req.to_dict()); self.save(); return req

    def list_collections(self):
        return {g: [r.get("name") for r in reqs] for g, reqs in self.data["collections"].items()}

    def get_requests(self, group=None):
        groups = [group] if group else list(self.data["collections"])
        out = []
        for g in groups:
            for r in self.data["collections"].get(g, []):
                out.append(ApiRequest.from_dict(r))
        return out

    def delete_request(self, group, name):
        reqs = self.data["collections"].get(group, [])
        self.data["collections"][group] = [r for r in reqs if r.get("name") != name]
        self.save()

    def export_collection(self, path, group=None):
        payload = {"app": "puppy-api", "version": VERSION, "kind": "collection",
                   "collections": {g: reqs for g, reqs in self.data["collections"].items()
                                   if group is None or g == group}}
        # 导出不含环境/敏感变量值
        Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return sum(len(v) for v in payload["collections"].values())

    def import_collection(self, path):
        p = Path(path)
        if p.stat().st_size > MAX_IMPORT:
            raise ApiError("导入文件过大（>2MB）")
        payload = json.loads(p.read_text(encoding="utf-8"))
        return self.import_payload(payload)

    def import_payload(self, payload):
        if not isinstance(payload, dict) or not isinstance(payload.get("collections"), dict):
            raise ApiError("不是 puppy-api 集合文件（缺 collections）")
        count = 0
        for group, reqs in payload["collections"].items():
            _check_safe_name(group, "分组名")          # 防穿越：../ 等直接拒绝
            if not isinstance(reqs, list) or len(reqs) > 500:
                raise ApiError(f"分组 {group} 请求数异常")
            for r in reqs:
                req = ApiRequest.from_dict(r)           # 内部校验名称/方法/字段
                req.group = group
                self.save_request(req); count += 1
        return count

    def import_openapi(self, path, group=None):
        p = Path(path)
        if p.stat().st_size > MAX_IMPORT:
            raise ApiError("导入文件过大（>2MB）")
        payload = json.loads(p.read_text(encoding="utf-8"))
        reqs = parse_openapi(payload, group=group)
        for r in reqs:
            self.save_request(r)
        return len(reqs)

    def _read_import_json(self, path):
        p = Path(path)
        if p.stat().st_size > MAX_IMPORT:
            raise ApiError("导入文件过大（>2MB）")
        try:
            return json.loads(p.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as e:
            raise ApiError(f"导入文件不是合法 JSON: {e}")

    def import_postman(self, path, group=None):
        reqs = parse_postman(self._read_import_json(path), group=group)
        for r in reqs:
            self.save_request(r)
        return len(reqs)

    def import_har(self, path, group=None):
        reqs = parse_har(self._read_import_json(path), group=group)
        for r in reqs:
            self.save_request(r)
        return len(reqs)

    def import_any(self, path, group=None):
        """自动识别：puppy-api 集合 / Postman v2 / OpenAPI / HAR。返回 (数量, 格式名)。"""
        payload = self._read_import_json(path)
        if isinstance(payload, dict) and isinstance(payload.get("collections"), dict):
            return self.import_payload(payload), "puppy-api"
        if isinstance(payload, dict) and isinstance(payload.get("paths"), dict):
            reqs = parse_openapi(payload, group=group)
            for r in reqs: self.save_request(r)
            return len(reqs), "OpenAPI"
        if isinstance(payload, dict) and isinstance(payload.get("item"), list):
            reqs = parse_postman(payload, group=group)
            for r in reqs: self.save_request(r)
            return len(reqs), "Postman"
        if isinstance(payload, dict) and isinstance((payload.get("log") or {}).get("entries"), list):
            reqs = parse_har(payload, group=group)
            for r in reqs: self.save_request(r)
            return len(reqs), "HAR"
        raise ApiError("无法识别的导入格式（支持 puppy-api/Postman/OpenAPI/HAR 的 JSON）")

    # 环境
    def save_environment(self, env):
        _check_safe_name(env.name, "环境名")
        envs = [e for e in self.data["environments"] if e.get("name") != env.name]
        envs.append(env.to_dict())
        self.data["environments"] = envs
        if not self.data["active_env"]:
            self.data["active_env"] = env.name
        self.save(); return env

    def get_environment(self, name=None):
        name = name or self.data.get("active_env") or ""
        for e in self.data["environments"]:
            if e.get("name") == name:
                return Environment.from_dict(e)
        return Environment(name=name or "默认")

    def list_environments(self):
        return [e.get("name") for e in self.data["environments"]]

    def set_active_env(self, name):
        self.data["active_env"] = name; self.save()

    # 历史（打码后落盘）
    def add_history(self, req, resp, env=None):
        entry = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "name": req.name, "method": req.method,
            "url": mask_secrets(substitute(req.url, env) if env else req.url, env),
            "status": resp.status, "elapsed_ms": round(resp.elapsed_ms, 1), "size": resp.size,
        }
        self.data["history"] = ([entry] + self.data["history"])[:HISTORY_CAP]
        self.save()
        return entry

    def history(self, limit=50):
        return self.data["history"][:limit]


def parse_openapi(payload, group=None):
    """导入 OpenAPI 3 / Swagger 2（JSON）：paths×方法 -> 请求集合。
    路径参数 {id} 转 {{id}}，query/header 参数与请求体 example 尽量带上，成功响应码转断言。"""
    if not isinstance(payload, dict) or not isinstance(payload.get("paths"), dict):
        raise ApiError("不是 OpenAPI 文档（缺 paths）")
    base = ""
    servers = payload.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        base = str(servers[0]["url"]).rstrip("/")
        for var, spec in (servers[0].get("variables") or {}).items():
            base = base.replace("{" + var + "}", str((spec or {}).get("default", "")))
    elif payload.get("host"):
        scheme = (payload.get("schemes") or ["https"])[0]
        base = f"{scheme}://{payload['host']}{payload.get('basePath', '')}".rstrip("/")
    if not base or base.startswith("/"):
        base = "{{base}}" + base
    reqs = []
    for path, ops in payload["paths"].items():
        if not isinstance(ops, dict):
            continue
        shared_params = ops.get("parameters") or []
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options") \
                    or not isinstance(op, dict):
                continue
            url = base + re.sub(r"\{([^{}]+)\}", r"{{\1}}", str(path))
            headers, query = {}, {}
            for prm in list(shared_params) + list(op.get("parameters") or []):
                if not isinstance(prm, dict) or not prm.get("name"):
                    continue
                name, where = str(prm["name"]), prm.get("in")
                schema = prm.get("schema") or {}
                default = prm.get("example", schema.get("example", schema.get("default")))
                value = str(default) if default is not None else "{{" + name + "}}"
                if where == "query":
                    query[name] = value
                elif where == "header":
                    headers[name] = value
                elif where == "formData":
                    pass  # 下面按请求体处理
            body_type, body = "none", ""
            content = ((op.get("requestBody") or {}).get("content") or {})
            for ctype, spec in content.items():
                if not isinstance(spec, dict):
                    continue
                example = spec.get("example")
                if example is None:
                    example = (spec.get("schema") or {}).get("example")
                if "json" in ctype:
                    body_type = "json"
                    body = json.dumps(example, ensure_ascii=False) if example is not None else "{}"
                elif "multipart" in ctype:
                    body_type = "multipart"
                    props = ((spec.get("schema") or {}).get("properties") or {})
                    body = "\n".join(f"{k}=" + ("@文件路径" if (v or {}).get("format") == "binary"
                                                  else "{{" + k + "}}")
                                      for k, v in props.items()) or "file=@文件路径"
                elif "form" in ctype:
                    body_type = "form"
                    props = ((spec.get("schema") or {}).get("properties") or {})
                    body = "\n".join(f"{k}={{{{{k}}}}}" for k in props)
                break
            assertions = []
            for code in (op.get("responses") or {}):
                if str(code).isdigit() and 200 <= int(code) < 300:
                    assertions = [{"type": "status", "expected": int(code)}]
                    break
            raw_name = str(op.get("summary") or op.get("operationId")
                           or f"{method.upper()} {path}")
            name = re.sub(r"[/\\\\]+", "-", raw_name).strip()[:120] or f"{method.upper()} {path}"
            grp = group or str((op.get("tags") or ["OpenAPI 导入"])[0])
            grp = re.sub(r"[/\\\\]+", "-", grp).strip()[:120] or "OpenAPI 导入"
            reqs.append(ApiRequest(name=name, method=method.upper(), url=url,
                                   headers=headers, query=query, body_type=body_type,
                                   body=body, group=grp, assertions=assertions).validate())
            if len(reqs) > 500:
                raise ApiError("OpenAPI 请求数过多（>500）")
    if not reqs:
        raise ApiError("OpenAPI 文档里没有可导入的操作")
    return reqs



def _sanitize_import_name(name, fallback):
    name = re.sub(r"[/\\]+", "-", str(name or "")).replace("..", "-").strip()[:120]
    return name or fallback


def _sanitize_import_headers(headers):
    """导入的真实凭据不落盘：Authorization/Cookie/API-Key 改成 {{变量}} 占位（已是变量则保留）。"""
    out = {}
    for k, v in (headers or {}).items():
        lk, v = str(k), str(v)
        low = lk.lower()
        if low in ("host", "content-length") or low.startswith(":"):
            continue
        if "{{" not in v:
            if low == "authorization":
                v = "Bearer {{token}}" if v.lower().startswith("bearer") else "{{authorization}}"
            elif low == "cookie":
                v = "{{cookie}}"
            elif low in ("x-api-key", "api-key", "apikey", "x-auth-token"):
                v = "{{api_key}}"
        out[lk] = v
    return out


def _strip_url_credentials(url):
    parts = urllib.parse.urlsplit(str(url))
    if parts.username or parts.password:
        host = parts.hostname or ""
        if parts.port:
            host += f":{parts.port}"
        url = urllib.parse.urlunsplit(parts._replace(netloc=host))
    return url


def _postman_auth_headers(auth, headers, query):
    if not isinstance(auth, dict):
        return
    kind = str(auth.get("type") or "").lower()
    pairs = {}
    for entry in auth.get(kind) or []:
        if isinstance(entry, dict) and entry.get("key"):
            pairs[str(entry["key"])] = str(entry.get("value") or "")
    if kind == "bearer" and pairs.get("token"):
        tok = pairs["token"]
        headers.setdefault("Authorization", tok if tok.lower().startswith("bearer") else f"Bearer {tok}")
    elif kind == "basic" and (pairs.get("username") or pairs.get("password")):
        u, pw = pairs.get("username", ""), pairs.get("password", "")
        if "{{" in u or "{{" in pw:
            headers.setdefault("Authorization", "Basic {{basic_auth}}")
        else:
            headers.setdefault("Authorization",
                               "Basic " + base64.b64encode(f"{u}:{pw}".encode()).decode())
    elif kind == "apikey" and pairs.get("key"):
        if pairs.get("in") == "query":
            query.setdefault(pairs["key"], pairs.get("value", "{{api_key}}"))
        else:
            headers.setdefault(pairs["key"], pairs.get("value", "{{api_key}}"))


def parse_postman(payload, group=None):
    """导入 Postman Collection v2.0/v2.1 JSON（只读公开格式、自写解析；JS 脚本不执行/不导入）。
    文件夹→分组（嵌套用 - 连接），auth 继承，disabled 跳过，真实凭据改 {{变量}}。"""
    if not isinstance(payload, dict) or not isinstance(payload.get("item"), list):
        raise ApiError("不是 Postman Collection（缺 item 数组）")
    reqs = []

    def walk(items, folder, inherited_auth):
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                name = _sanitize_import_name(item.get("name"), "文件夹")
                walk(item["item"], folder + [name], item.get("auth") or inherited_auth)
                continue
            raw_req = item.get("request")
            if raw_req is None:
                continue
            if isinstance(raw_req, str):
                raw_req = {"method": "GET", "url": raw_req}
            headers, query = {}, {}
            for h in raw_req.get("header") or []:
                if isinstance(h, dict) and h.get("key") and not h.get("disabled"):
                    headers[str(h["key"])] = str(h.get("value") or "")
            url_obj = raw_req.get("url")
            if isinstance(url_obj, dict):
                url = str(url_obj.get("raw") or "")
                for q in url_obj.get("query") or []:
                    if isinstance(q, dict) and q.get("key") and not q.get("disabled"):
                        query[str(q["key"])] = str(q.get("value") or "")
                if query and "?" in url:
                    url = url.split("?", 1)[0]  # query 列表为准，避免重复
                if not url:
                    host = ".".join(str(x) for x in url_obj.get("host") or [])
                    path = "/".join(str(x) for x in url_obj.get("path") or [])
                    url = f"{url_obj.get('protocol') or 'https'}://{host}/{path}"
            else:
                url = str(url_obj or "")
            url = re.sub(r"/:([A-Za-z_][A-Za-z0-9_]*)", r"/{{\1}}", url)
            url = _strip_url_credentials(url)
            _postman_auth_headers(raw_req.get("auth") or inherited_auth, headers, query)
            body_type, body = "none", ""
            b = raw_req.get("body") or {}
            mode = b.get("mode") if isinstance(b, dict) else None
            if mode == "raw" and b.get("raw"):
                body = str(b["raw"])
                lang = (((b.get("options") or {}).get("raw") or {}).get("language") or "")
                if lang == "json":
                    body_type = "json"
                else:
                    try:
                        json.loads(body); body_type = "json"
                    except Exception:
                        body_type = "raw"
            elif mode == "urlencoded":
                body_type = "form"
                body = "\n".join(f"{x['key']}={x.get('value','')}" for x in b.get("urlencoded") or []
                                 if isinstance(x, dict) and x.get("key") and not x.get("disabled"))
            elif mode == "formdata":
                body_type = "multipart"
                lines = []
                for x in b.get("formdata") or []:
                    if not isinstance(x, dict) or not x.get("key") or x.get("disabled"):
                        continue
                    if x.get("type") == "file":
                        src = x.get("src") or "文件路径"
                        lines.append(f"{x['key']}=@{src if isinstance(src, str) else '文件路径'}")
                    else:
                        lines.append(f"{x['key']}={x.get('value','')}")
                body = "\n".join(lines)
            elif mode == "graphql":
                gql = b.get("graphql") or {}
                body_type = "graphql"
                body = str(gql.get("query") or "")
                variables = gql.get("variables")
                if variables:
                    body += "\n---variables---\n" + (variables if isinstance(variables, str)
                                                     else json.dumps(variables, ensure_ascii=False))
            grp = group or (" - ".join(folder) if folder else
                            _sanitize_import_name((payload.get("info") or {}).get("name"), "Postman 导入"))
            reqs.append(ApiRequest(
                name=_sanitize_import_name(item.get("name"), "Postman 请求"),
                method=str(raw_req.get("method") or "GET").upper(), url=url,
                headers=_sanitize_import_headers(headers), query=query,
                body_type=body_type, body=body, group=_sanitize_import_name(grp, "Postman 导入")
            ).validate())
            if len(reqs) > 500:
                raise ApiError("Postman 请求数过多（>500）")

    walk(payload["item"], [], payload.get("auth"))
    if not reqs:
        raise ApiError("Postman Collection 里没有可导入的请求")
    return reqs


def parse_har(payload, group=None):
    """导入 HAR（浏览器 DevTools 导出）：请求→集合，响应状态码→断言，凭据改 {{变量}}。"""
    entries = ((payload or {}).get("log") or {}).get("entries") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ApiError("不是 HAR 文件（缺 log.entries）")
    reqs = []
    for entry in entries[:500]:
        r = (entry or {}).get("request") or {}
        url = _strip_url_credentials(str(r.get("url") or ""))
        if not url.startswith(("http://", "https://")):
            continue
        headers = {str(h["name"]): str(h.get("value") or "") for h in r.get("headers") or []
                   if isinstance(h, dict) and h.get("name")}
        query = {str(q["name"]): str(q.get("value") or "") for q in r.get("queryString") or []
                 if isinstance(q, dict) and q.get("name")}
        if query and "?" in url:
            url = url.split("?", 1)[0]
        post = r.get("postData") or {}
        mime, text = str(post.get("mimeType") or ""), str(post.get("text") or "")
        body_type, body = "none", ""
        if post.get("params"):
            if "multipart" in mime:
                body_type = "multipart"
                body = "\n".join(
                    f"{x['name']}=" + (f"@{x['fileName']}" if x.get("fileName") else str(x.get("value") or ""))
                    for x in post["params"] if isinstance(x, dict) and x.get("name"))
            else:
                body_type = "form"
                body = "\n".join(f"{x['name']}={x.get('value','')}" for x in post["params"]
                                 if isinstance(x, dict) and x.get("name"))
        elif text:
            body = text
            body_type = "json" if "json" in mime else "form" if "form-urlencoded" in mime else "raw"
        status = ((entry.get("response") or {}).get("status") or 0)
        path = urllib.parse.urlsplit(url).path or "/"
        reqs.append(ApiRequest(
            name=_sanitize_import_name(f"{str(r.get('method') or 'GET').upper()} {path}", "HAR 请求"),
            method=str(r.get("method") or "GET").upper(), url=url,
            headers=_sanitize_import_headers(headers), query=query,
            body_type=body_type, body=body, group=group or "HAR 导入",
            assertions=[{"type": "status", "expected": int(status)}] if status else []).validate())
    if not reqs:
        raise ApiError("HAR 里没有可导入的 http/https 请求")
    return reqs


def load_data_rows(path):
    """数据驱动文件（Newman -d 思路）：CSV（首行表头）或 JSON 数组（每项对象）。上限 1000 行/2MB。"""
    p = Path(path)
    if p.stat().st_size > MAX_IMPORT:
        raise ApiError("数据文件过大（>2MB）")
    text = p.read_text(encoding="utf-8-sig")
    if p.suffix.lower() == ".csv" or not text.lstrip().startswith(("[", "{")):
        rows = [{str(k): ("" if v is None else str(v)) for k, v in row.items() if k}
                for row in csv.DictReader(io.StringIO(text))]
    else:
        data = json.loads(text)
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise ApiError("JSON 数据文件须是对象数组，如 [{\"id\":1},{\"id\":2}]")
        rows = [{str(k): v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
                 for k, v in row.items()} for row in data]
    if not rows:
        raise ApiError("数据文件没有数据行")
    if len(rows) > 1000:
        raise ApiError("数据行过多（>1000）")
    return rows


def run_collection(requests, env=None, allow_private=False, store=None,
                   data_rows=None, bail=False, use_cookies=True):
    """批量跑集合+断言，返回报告 dict。单个失败不中断（bail=True 时首败即停）。
    data_rows：每行变量跑一轮（数据驱动）；Cookie 会话在每轮内共享、轮间重置。"""
    items, passed, failed = [], 0, 0
    rows = data_rows if data_rows else [None]
    stop = False
    for iteration, row in enumerate(rows, 1):
        if stop:
            break
        if row is None:
            run_env = env
            if run_env is None and any(getattr(r, "extracts", None) for r in requests):
                run_env = Environment()
        else:
            base = env or Environment()
            run_env = Environment(base.name, dict(base.variables), list(base.secret_keys))
            for k, v in row.items():
                run_env.variables[str(k)] = str(v)
                if run_env.is_secret(str(k)) and str(k) not in run_env.secret_keys:
                    run_env.secret_keys.append(str(k))
        cookies = CookieSession() if use_cookies else None
        for req in requests:
            try:
                resp = send(req, run_env, allow_private, cookies=cookies)
                _extra = list(cookies.cookies.values()) if cookies else []
                results = [{**r, "detail": mask_secrets(r["detail"], run_env, _extra)}
                           for r in run_assertions(req.assertions, resp)]
                extracted, extract_errors = apply_extracts(req, resp, run_env)
                ok = (all(r["ok"] for r in results) if results else resp.ok) and not extract_errors
                item = {"name": req.name, "group": req.group, "method": req.method,
                        "url": mask_secrets(resp.url, run_env), "status": resp.status,
                        "elapsed_ms": round(resp.elapsed_ms, 1), "size": resp.size,
                        "ok": ok, "assertions": results, "warnings": resp.warnings,
                        "extracted": extracted, "extract_errors": extract_errors,
                        "iteration": iteration,
                        "cookies": sorted(cookies.cookies) if cookies else []}
                if store:
                    store.add_history(req, resp, run_env)
            except Exception as e:
                ok = False
                item = {"name": req.name, "group": req.group, "method": req.method,
                        "url": mask_secrets(req.url, run_env), "status": 0, "elapsed_ms": 0,
                        "size": 0, "ok": False, "assertions": [], "iteration": iteration,
                        "error": mask_secrets(str(e), run_env)}
            items.append(item)
            passed += 1 if ok else 0
            failed += 0 if ok else 1
            if bail and not ok:
                stop = True
                break
    return {"total": len(items), "passed": passed, "failed": failed, "items": items,
            "iterations": len(rows)}


def junit_xml(report):
    """JUnit XML 报告（CI 展示用，学 Newman junit reporter 的通用格式）。"""
    cases = []
    for it in report["items"]:
        name = f"{it['name']} (#{it.get('iteration', 1)})" if report.get("iterations", 1) > 1 else it["name"]
        case = (f'  <testcase classname={_xml_quote(it["group"])} name={_xml_quote(name)} '
                f'time="{it["elapsed_ms"] / 1000:.3f}">')
        if not it["ok"]:
            msgs = [it.get("error", "")] + [a["detail"] for a in it.get("assertions", []) if not a["ok"]] \
                   + list(it.get("extract_errors", []))
            msg = "; ".join(m for m in msgs if m) or f"status={it['status']}"
            case += f'\n    <failure message={_xml_quote(msg)}>{_xml_escape(msg)}</failure>\n  '
        cases.append(case + "</testcase>")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<testsuites tests="{report["total"]}" failures="{report["failed"]}">\n'
            f'<testsuite name="puppy-api" tests="{report["total"]}" failures="{report["failed"]}">\n'
            + "\n".join(cases) + "\n</testsuite>\n</testsuites>\n")


def format_report(report):
    lines = [f"集合运行报告：共 {report['total']} 个，通过 {report['passed']}，失败 {report['failed']}"
             + (f"（数据驱动 {report['iterations']} 轮）" if report.get("iterations", 1) > 1 else "")]
    for it in report["items"]:
        mark = "✓" if it["ok"] else "✗"
        prefix = f"#{it['iteration']} " if report.get("iterations", 1) > 1 else ""
        lines.append(f"{mark} {prefix}[{it['group']}] {it['name']} {it['method']} {it['url']} "
                     f"→ {it['status']} · {it['elapsed_ms']}ms · {it['size']}B")
        if it.get("error"):
            lines.append(f"    错误: {it['error']}")
        for a in it.get("assertions", []):
            lines.append(f"    {'✓' if a['ok'] else '✗'} {a['detail']}")
        if it.get("extracted"):
            lines.append(f"    提取变量（供后续请求）: {', '.join(it['extracted'])}")
        if it.get("cookies"):
            lines.append(f"    Cookie 会话（仅列名）: {', '.join(it['cookies'])}")
        for e in it.get("extract_errors", []):
            lines.append(f"    ✗ {e}")
        for w in it.get("warnings", []):
            lines.append(f"    ⚠ {w}")
    return "\n".join(lines)
