#!/usr/bin/env python3
"""校验 catalog.json 与 packages/*.stardock：manifest/权限/哈希/大小/基础恶意扫描。"""
import json, hashlib, os, sys, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_PERMS = {"network","lan","storage","camera","microphone","location","clipboard","downloads","notifications"}
MAX_SIZE = 50 * 1024 * 1024
BAD_PATTERNS = [b"eval(atob(", b"document.cookie", b"coinhive", b"cryptonight"]
errors = []

def err(m): errors.append(m)

catalog = json.load(open(os.path.join(ROOT, "catalog.json")))
seen = set()
for app in catalog.get("apps", []):
    slug = app.get("slug", "?")
    if slug in seen: err(f"{slug}: slug 重复")
    seen.add(slug)
    path = os.path.join(ROOT, "packages", f"{slug}.stardock")
    if not os.path.exists(path):
        err(f"{slug}: 包文件缺失"); continue
    data = open(path, "rb").read()
    if len(data) > MAX_SIZE: err(f"{slug}: 超过 50MB 上限")
    if app.get("size") != len(data): err(f"{slug}: size 与实际不符")
    if app.get("sha256") != hashlib.sha256(data).hexdigest(): err(f"{slug}: sha256 不符")
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        err(f"{slug}: 不是有效 ZIP: {e}"); continue
    names = z.namelist()
    for n in names:
        if n.startswith("/") or ".." in n.split("/"):
            err(f"{slug}: 路径穿越条目 {n}")
    if "manifest.json" not in names:
        err(f"{slug}: 缺 manifest.json"); continue
    m = json.loads(z.read("manifest.json"))
    if m.get("formatVersion") != 1: err(f"{slug}: formatVersion 须为 1")
    if not m.get("name"): err(f"{slug}: manifest 缺 name")
    entry = m.get("entry", "index.html")
    if entry not in names: err(f"{slug}: 入口 {entry} 不存在")
    perms = set(m.get("permissions", []))
    if not perms <= ALLOWED_PERMS: err(f"{slug}: 未知权限 {perms - ALLOWED_PERMS}")
    if perms != set(app.get("permissions", [])): err(f"{slug}: catalog 权限与 manifest 不一致")
    for n in names:
        if n.endswith((".html", ".js")):
            body = z.read(n).lower()
            for pat in BAD_PATTERNS:
                if pat in body: err(f"{slug}: 基础扫描命中 {pat.decode()} 于 {n}")

# packages 目录里未登记的包也报错，防止绕过 catalog
for f in os.listdir(os.path.join(ROOT, "packages")):
    if f.endswith(".stardock") and f[:-9] not in seen:
        err(f"{f}: 未登记进 catalog.json")

if errors:
    print("校验失败:"); [print(" -", e) for e in errors]; sys.exit(1)
print(f"校验通过: {len(seen)} 个内容包")
