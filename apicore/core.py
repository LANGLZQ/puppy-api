"""小狗接口测试核心：纯标准库。请求构建/发送、环境变量、集合、历史、断言、cURL、安全防护。

全部自写，只借鉴同类工具的通用概念（集合/环境/断言），不复制任何第三方代码。
"""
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
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path

VERSION = "1.1.0"
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
BODY_TYPES = ["none", "json", "form", "raw", "multipart"]
MAX_UPLOAD = 20 * 1024 * 1024  # multipart 单文件上限
MAX_BODY = 5 * 1024 * 1024          # 响应读取上限 5MB
MAX_IMPORT = 2 * 1024 * 1024        # 导入集合文件上限 2MB
HISTORY_CAP = 200
VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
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


def send(req, env=None, allow_private=False):
    """真发请求（urllib）。HTTP 错误状态也返回响应（方便断言 4xx/5xx），网络错误抛 ApiError。"""
    url, headers, body = build_final(req, env)
    check_url_allowed(url, allow_private)
    guard = _GuardedRedirect(allow_private)
    opener = urllib.request.build_opener(guard)
    request = urllib.request.Request(url, data=body, headers=headers, method=req.method)
    start = time.perf_counter()
    try:
        with opener.open(request, timeout=float(req.timeout)) as resp:
            data = resp.read(MAX_BODY + 1)
            status, reason, resp_headers, final_url = resp.status, resp.reason, dict(resp.headers), resp.geturl()
    except urllib.error.HTTPError as e:
        data = e.read(MAX_BODY + 1)
        status, reason, resp_headers, final_url = e.code, e.reason, dict(e.headers or {}), e.geturl()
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
    return ApiResponse(status=status, reason=reason or "", headers=resp_headers, body=text,
                       elapsed_ms=elapsed, size=len(data), url=final_url, warnings=warnings)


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
        if low.startswith("status="):
            out.append({"type": "status", "expected": int(line.split("=", 1)[1])})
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


def run_collection(requests, env=None, allow_private=False, store=None):
    """批量跑集合+断言，返回报告 dict。单个失败不中断。"""
    items, passed, failed = [], 0, 0
    if env is None and any(getattr(r, "extracts", None) for r in requests):
        env = Environment()
    for req in requests:
        try:
            resp = send(req, env, allow_private)
            results = run_assertions(req.assertions, resp)
            extracted, extract_errors = apply_extracts(req, resp, env)
            ok = (all(r["ok"] for r in results) if results else resp.ok) and not extract_errors
            item = {"name": req.name, "group": req.group, "method": req.method,
                    "url": mask_secrets(resp.url, env), "status": resp.status,
                    "elapsed_ms": round(resp.elapsed_ms, 1), "size": resp.size,
                    "ok": ok, "assertions": results, "warnings": resp.warnings,
                    "extracted": extracted, "extract_errors": extract_errors}
            if store:
                store.add_history(req, resp, env)
        except Exception as e:
            ok = False
            item = {"name": req.name, "group": req.group, "method": req.method,
                    "url": mask_secrets(req.url, env), "status": 0, "elapsed_ms": 0,
                    "size": 0, "ok": False, "assertions": [], "error": mask_secrets(str(e), env)}
        items.append(item)
        passed += 1 if ok else 0
        failed += 0 if ok else 1
    return {"total": len(items), "passed": passed, "failed": failed, "items": items}


def format_report(report):
    lines = [f"集合运行报告：共 {report['total']} 个，通过 {report['passed']}，失败 {report['failed']}"]
    for it in report["items"]:
        mark = "✓" if it["ok"] else "✗"
        lines.append(f"{mark} [{it['group']}] {it['name']} {it['method']} {it['url']} "
                     f"→ {it['status']} · {it['elapsed_ms']}ms · {it['size']}B")
        if it.get("error"):
            lines.append(f"    错误: {it['error']}")
        for a in it.get("assertions", []):
            lines.append(f"    {'✓' if a['ok'] else '✗'} {a['detail']}")
        if it.get("extracted"):
            lines.append(f"    提取变量（供后续请求）: {', '.join(it['extracted'])}")
        for e in it.get("extract_errors", []):
            lines.append(f"    ✗ {e}")
        for w in it.get("warnings", []):
            lines.append(f"    ⚠ {w}")
    return "\n".join(lines)
