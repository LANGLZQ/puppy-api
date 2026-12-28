"""tkinter GUI：分组工具栏（请求/环境/集合/工具），深浅色一致切换。"""
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

from .core import (VERSION, METHODS, ApiRequest, Environment, Store, apply_extracts,
                   assertions_to_lines, extracts_to_lines, format_report, kv_to_lines,
                   mask_secrets, parse_assertion_lines, parse_curl, parse_extract_lines,
                   parse_kv_lines, run_assertions, run_collection, send, to_code, to_curl)


def run_gui(store=None, smoke=False):
    store = store or Store()
    root = tk.Tk(); root.title(f"小狗接口测试 v{VERSION}"); root.geometry("1220x720")
    dark = {"on": False}
    themed = []

    def group(parent, title):
        f = ttk.LabelFrame(parent, text=title)
        f.pack(side="left", padx=4, pady=4, fill="y")
        return f

    def text_widget(parent, height=8):
        t = tk.Text(parent, height=height, wrap="word")
        t.pack(fill="both", expand=True, pady=2)
        themed.append(t)
        return t

    # ---- 顶部请求行
    top = ttk.Frame(root); top.pack(fill="x", padx=8, pady=6)
    method = tk.StringVar(value="GET")
    ttk.Combobox(top, textvariable=method, values=METHODS, width=9, state="readonly").pack(side="left")
    url = tk.StringVar(value="{{base}}/api/items")
    ttk.Entry(top, textvariable=url).pack(side="left", fill="x", expand=True, padx=6)
    allow_private = tk.BooleanVar(value=False)
    status = tk.StringVar(value="就绪（默认拒绝内网，本地开发请勾选允许内网）")

    body_frame = ttk.Frame(root); body_frame.pack(fill="both", expand=True, padx=8)
    # ---- 左：集合/历史
    left = ttk.Frame(body_frame); left.pack(side="left", fill="y")
    ttk.Label(left, text="集合（分组/请求）").pack(anchor="w")
    coll_list = tk.Listbox(left, width=30, height=16); coll_list.pack(fill="y", expand=True)
    themed.append(coll_list)
    ttk.Label(left, text="历史（已打码）").pack(anchor="w", pady=(6, 0))
    hist_list = tk.Listbox(left, width=30, height=9); hist_list.pack(fill="y")
    themed.append(hist_list)

    # ---- 中右：编辑 + 响应
    right = ttk.Frame(body_frame); right.pack(side="left", fill="both", expand=True, padx=8)
    name_v, group_v = tk.StringVar(value="未命名请求"), tk.StringVar(value="默认")
    timeout_v, body_type = tk.StringVar(value="30"), tk.StringVar(value="json")
    meta = ttk.Frame(right); meta.pack(fill="x")
    for label, var, w in [("名称", name_v, 18), ("分组", group_v, 12), ("超时秒", timeout_v, 6)]:
        ttk.Label(meta, text=label).pack(side="left", padx=(4, 2))
        ttk.Entry(meta, textvariable=var, width=w).pack(side="left")
    ttk.Label(meta, text="Body").pack(side="left", padx=(8, 2))
    ttk.Combobox(meta, textvariable=body_type, values=["none", "json", "form", "raw", "multipart", "graphql"],
                 width=10, state="readonly").pack(side="left")

    tabs = ttk.Notebook(right); tabs.pack(fill="both", expand=True, pady=4)
    editors = {}
    for title, key, hint in [("Headers", "headers", "Authorization=Bearer {{token}}"),
                             ("Query", "query", "page=1"),
                             ("Body", "body", '{"name": "小狗"}'),
                             ("断言", "assertions", "status=200\njson:data.id=1\nelapsed<=2000"),
                             ("提取变量", "extracts", "access_token=json:data.token（集合运行时供后续请求）"),
                             ("环境变量", "env", "base=https://api.example.com\ntoken=...（敏感名自动打码）")]:
        frame = ttk.Frame(tabs); tabs.add(frame, text=title)
        ttk.Label(frame, text=f"示例：{hint}").pack(anchor="w")
        editors[key] = text_widget(frame, height=9)
    editors["headers"].insert("1.0", "Authorization=Bearer {{token}}")
    editors["assertions"].insert("1.0", "status=200")
    editors["env"].insert("1.0", "base=https://api.example.com")

    ttk.Label(right, text="响应").pack(anchor="w")
    resp_text = text_widget(right, height=13)

    def current_env():
        env_name = env_v.get().strip() or "默认"
        variables = parse_kv_lines(editors["env"].get("1.0", "end"))
        old = store.get_environment(env_name)
        for k, v in list(variables.items()):  # 打码占位符不覆盖已存的真实敏感值
            if v == "••••••" and k in old.variables:
                variables[k] = old.variables[k]
        env = Environment(env_name, variables, old.secret_keys)
        return env

    def current_request():
        return ApiRequest(
            name=name_v.get().strip() or "未命名请求", method=method.get(), url=url.get().strip(),
            headers=parse_kv_lines(editors["headers"].get("1.0", "end")),
            query=parse_kv_lines(editors["query"].get("1.0", "end")),
            body_type=body_type.get(), body=editors["body"].get("1.0", "end").strip(),
            timeout=float(timeout_v.get() or 30), group=group_v.get().strip() or "默认",
            assertions=parse_assertion_lines(editors["assertions"].get("1.0", "end")),
            extracts=parse_extract_lines(editors["extracts"].get("1.0", "end"))).validate()

    def show(text):
        resp_text.delete("1.0", "end"); resp_text.insert("1.0", text)

    def refresh_lists():
        coll_list.delete(0, "end")
        for g, names in store.list_collections().items():
            for n in names:
                coll_list.insert("end", f"[{g}] {n}")
        hist_list.delete(0, "end")
        for h in store.history(30):
            hist_list.insert("end", f"{h['method']} {h['status']} {h['url']}")

    def load_selected(_=None):
        sel = coll_list.curselection()
        if not sel:
            return
        label = coll_list.get(sel[0])
        g, n = label[1:].split("] ", 1)
        for req in store.get_requests(g):
            if req.name == n:
                name_v.set(req.name); group_v.set(req.group); method.set(req.method)
                url.set(req.url); body_type.set(req.body_type); timeout_v.set(str(req.timeout))
                for key, val in [("headers", kv_to_lines(req.headers)), ("query", kv_to_lines(req.query)),
                                 ("body", req.body), ("assertions", assertions_to_lines(req.assertions)),
                                 ("extracts", extracts_to_lines(req.extracts))]:
                    editors[key].delete("1.0", "end"); editors[key].insert("1.0", val)
                status.set(f"已载入 [{g}] {n}")
    coll_list.bind("<<ListboxSelect>>", load_selected)

    def do_send():
        try:
            req, env = current_request(), current_env()
        except Exception as e:
            messagebox.showerror("请求有误", str(e)); return
        status.set("发送中…")

        def work():
            try:
                resp = send(req, env, allow_private=allow_private.get())
                store.add_history(req, resp, env)
                lines = [f"{resp.summary()}  {mask_secrets(resp.url, env)}"]
                lines += [f"⚠ {w}" for w in resp.warnings]
                lines += [f"{k}: {v}" for k, v in resp.headers.items()]
                lines += ["", resp.pretty_body(), ""]
                lines += [f"{'✓' if r['ok'] else '✗'} {mask_secrets(r['detail'], env)}"
                          for r in run_assertions(req.assertions, resp)]
                extracted, extract_errors = apply_extracts(req, resp, env)
                if extracted:
                    lines.append(f"提取变量: {', '.join(extracted)}（集合批量运行时供后续请求）")
                lines += [f"✗ {e}" for e in extract_errors]
                text, st = "\n".join(lines), f"完成：{resp.summary()}"
            except Exception as e:
                text, st = f"错误：{e}", "发送失败"
            root.after(0, lambda: (show(text), status.set(st), refresh_lists()))
        threading.Thread(target=work, daemon=True).start()

    def do_save():
        try:
            req = current_request(); store.save_request(req)
            store.save_environment(current_env()); store.set_active_env(env_v.get().strip() or "默认")
            refresh_lists(); status.set(f"已保存 [{req.group}] {req.name} 与环境")
        except Exception as e:
            messagebox.showerror("保存失败", str(e))

    def do_run():
        reqs = store.get_requests()
        if not reqs:
            messagebox.showinfo("小狗接口测试", "集合为空，先保存几个请求"); return
        env = current_env(); status.set("批量运行中…")

        def work():
            report = run_collection(reqs, env, allow_private=allow_private.get(), store=store)
            root.after(0, lambda: (show(format_report(report)),
                                   status.set(f"集合运行：通过 {report['passed']}/{report['total']}"),
                                   refresh_lists()))
        threading.Thread(target=work, daemon=True).start()

    def do_export():
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            status.set(f"已导出 {store.export_collection(path)} 个请求（不含敏感变量）")

    def do_import():
        path = filedialog.askopenfilename(filetypes=[("JSON", "*.json")])
        if path:
            try:
                count, fmt = store.import_any(path)
                status.set(f"已导入 {count} 个请求（{fmt} 格式）"); refresh_lists()
            except Exception as e:
                messagebox.showerror("导入失败", str(e))

    def do_import_openapi():
        path = filedialog.askopenfilename(filetypes=[("OpenAPI JSON", "*.json")])
        if path:
            try:
                status.set(f"已从 OpenAPI 导入 {store.import_openapi(path)} 个请求")
                refresh_lists()
            except Exception as e:
                messagebox.showerror("OpenAPI 导入失败", str(e))

    def do_curl_gen():
        try:
            show("cURL（敏感值已打码）：\n\n" + to_curl(current_request(), current_env()))
        except Exception as e:
            messagebox.showerror("生成失败", str(e))

    def do_code_gen():
        try:
            show("Python 代码（敏感值已打码）：\n\n" + to_code(current_request(), current_env(), "python"))
        except Exception as e:
            messagebox.showerror("生成失败", str(e))

    def do_curl_import():
        cmd = simpledialog.askstring("导入 cURL", "粘贴 cURL 命令：", parent=root)
        if not cmd:
            return
        try:
            req = parse_curl(cmd)
            name_v.set(req.name); method.set(req.method); url.set(req.url)
            body_type.set(req.body_type)
            editors["headers"].delete("1.0", "end"); editors["headers"].insert("1.0", kv_to_lines(req.headers))
            editors["body"].delete("1.0", "end"); editors["body"].insert("1.0", req.body)
            status.set("已导入 cURL（敏感头请改成 {{变量}} 再保存）")
        except Exception as e:
            messagebox.showerror("导入失败", str(e))

    def toggle_theme():
        dark["on"] = not dark["on"]
        bg, fg = ("#1e1e1e", "#e8e8e8") if dark["on"] else ("white", "black")
        for w in themed:
            try:
                w.configure(bg=bg, fg=fg, insertbackground=fg)
            except Exception:
                pass
        status.set("深色" if dark["on"] else "浅色")

    # ---- 分组工具栏
    bar = ttk.Frame(root); bar.pack(fill="x", padx=8, pady=4)
    g = group(bar, "请求")
    ttk.Button(g, text="▶ 发送", command=do_send).pack(side="left", padx=2, pady=4)
    ttk.Checkbutton(g, text="允许内网", variable=allow_private).pack(side="left", padx=2)
    g = group(bar, "环境")
    env_v = tk.StringVar(value=store.data.get("active_env") or "默认")
    env_box = ttk.Combobox(g, textvariable=env_v, width=12,
                           values=store.list_environments() or ["默认"])
    env_box.pack(side="left", padx=2, pady=4)

    def load_env(_=None):
        env = store.get_environment(env_v.get())
        editors["env"].delete("1.0", "end")
        editors["env"].insert("1.0", kv_to_lines(env.display()) if env.variables else "base=https://api.example.com")
        status.set(f"环境 [{env.name}]（敏感变量打码显示；改值请重新输入）")
    env_box.bind("<<ComboboxSelected>>", load_env)
    g = group(bar, "集合")
    for label, fn in [("保存请求", do_save), ("批量运行", do_run), ("导入", do_import),
                      ("导入OpenAPI", do_import_openapi), ("导出", do_export)]:
        ttk.Button(g, text=label, command=fn).pack(side="left", padx=2, pady=4)
    g = group(bar, "工具")
    for label, fn in [("生成cURL", do_curl_gen), ("生成代码", do_code_gen),
                      ("导入cURL", do_curl_import), ("深/浅色", toggle_theme)]:
        ttk.Button(g, text=label, command=fn).pack(side="left", padx=2, pady=4)
    ttk.Label(root, textvariable=status).pack(anchor="w", padx=8, pady=4)

    refresh_lists()
    if smoke:
        root.update_idletasks(); root.update()
        print(f"GUI smoke OK: {root.title()} widgets={len(themed)}")
        root.destroy()
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_gui())
