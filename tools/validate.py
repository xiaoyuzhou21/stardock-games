#!/usr/bin/env python3
"""校验 catalog.json 与 packages/*.stardock：manifest/权限/哈希/大小/基础恶意扫描，
并校验旗舰 10 构成（派对5/工具3/原生2）、联邦字段、marks.json 标记名单、
联邦模板与目录 Ed25519 签名（若存在）。"""
import base64, json, hashlib, os, re, sys, zipfile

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

# --- 条目级联邦字段：https 直链、sha256 格式 ---
for app in catalog.get("apps", []):
    slug = app.get("slug", "?")
    for field in ("downloadURL", "icon"):
        if not str(app.get(field, "")).startswith("https://"):
            err(f"{slug}: {field} 必须为 https://")
    if not re.fullmatch(r"[0-9a-f]{64}", str(app.get("sha256", ""))):
        err(f"{slug}: sha256 格式不正确")

# --- 旗舰 10：派对5/工具3/原生2，rank 1-10 唯一，旗舰无 network，派对须联机 ---
flagships = [a for a in catalog.get("apps", []) if a.get("flagship")]
if len(flagships) != 10:
    err(f"旗舰须恰好 10 件，当前 {len(flagships)}")
from collections import Counter
cats = Counter(a["flagship"].get("category") for a in flagships)
if cats != Counter({"party": 5, "tool": 3, "native": 2}):
    err(f"旗舰构成须为 party5/tool3/native2，当前 {dict(cats)}")
ranks = sorted(a["flagship"].get("rank", 0) for a in flagships)
if ranks != list(range(1, 11)):
    err(f"旗舰 rank 须为 1-10 各一，当前 {ranks}")
for a in flagships:
    if "network" in a.get("permissions", []):
        err(f"{a['slug']}: 旗舰不得带 network 权限")
    if a["flagship"].get("category") == "party" and not (a.get("lan") or {}).get("supported"):
        err(f"{a['slug']}: 派对旗舰必须支持局域网联机")

# --- 源级联邦字段 ---
if catalog.get("official") is not True:
    err("官方 catalog 必须 official: true")
if catalog.get("source") != "https://github.com/xiaoyuzhou21/stardock-games":
    err("官方 catalog source 必须指向官方仓库")
pub = catalog.get("publisher") or {}
if not pub.get("name") or not str(pub.get("homepage", "")).startswith("https://"):
    err("catalog 缺 publisher.name / publisher.homepage(https)")
if not catalog.get("updatedAt"):
    err("catalog 缺 updatedAt")
if not str(catalog.get("marksURL", "")).startswith("https://"):
    err("catalog 缺 marksURL(https)")

# --- marks.json 标记名单 ---
try:
    marks = json.load(open(os.path.join(ROOT, "marks.json")))
    if marks.get("formatVersion") != 1: err("marks.json formatVersion 须为 1")
    if marks.get("officialSource") != "https://github.com/xiaoyuzhou21/stardock-games":
        err("marks.json officialSource 必须指向官方仓库")
    for key in ("reviewed", "revoked"):
        if not isinstance(marks.get(key), list):
            err(f"marks.json {key} 须为数组"); continue
        for item in marks[key]:
            if not str(item.get("sourceURL", "")).startswith("https://"):
                err(f"marks.json {key} 条目缺 sourceURL(https)")
            if not item.get("date"):
                err(f"marks.json {key} 条目缺 date（审核/撤销日期须公开）")
            if key == "revoked" and not (item.get("reason") and item.get("evidenceURL")):
                err("marks.json revoked 条目须附 reason 与 evidenceURL")
except FileNotFoundError:
    err("缺 marks.json 标记名单")

# --- 联邦模板：第三方源不得冒充官方 ---
try:
    tpl = json.load(open(os.path.join(ROOT, "federation-template", "catalog.json")))
    if tpl.get("official") is not False:
        err("联邦模板 official 必须为 false")
    if not (tpl.get("publisher") or {}).get("name"):
        err("联邦模板缺 publisher.name")
    for app in tpl.get("apps", []):
        if not str(app.get("downloadURL", "")).startswith("https://"):
            err("联邦模板 downloadURL 必须为 https://")
        if not re.fullmatch(r"[0-9a-f]{64}", str(app.get("sha256", ""))):
            err("联邦模板 sha256 格式不正确（占位亦须为 64 位十六进制）")
except FileNotFoundError:
    err("缺 federation-template/catalog.json")

# --- 目录签名（若存在）：Ed25519 纯 Python 验签 ---
def _canonical(obj):
    if obj is None or not isinstance(obj, (dict, list)):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, list):
        return "[" + ",".join(_canonical(x) for x in obj) + "]"
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _canonical(obj[k])
                           for k in sorted(obj)) + "}"

def _ed25519_verify(pubkey32, msg, sig64):
    q = 2**255 - 19
    d = (-121665 * pow(121666, q - 2, q)) % q
    def decode_point(s):
        y = int.from_bytes(s, "little") & (2**255 - 1)
        sign = (s[31] >> 7) & 1
        x = pow((y * y - 1) * pow(d * y * y + 1, q - 2, q) % q, (q + 3) // 8, q)
        if (x * x - (y * y - 1) * pow(d * y * y + 1, q - 2, q)) % q != 0:
            x = x * pow(2, (q - 1) // 4, q) % q
        if x & 1 != sign:
            x = q - x
        return x, y
    def add(P, Q):
        x1, y1 = P; x2, y2 = Q
        t = d * x1 * x2 * y1 * y2 % q
        return ((x1 * y2 + x2 * y1) * pow(1 + t, q - 2, q) % q,
                (y1 * y2 + x1 * x2) * pow(1 - t, q - 2, q) % q)
    def mul(P, e):
        Q = (0, 1)
        while e:
            if e & 1: Q = add(Q, P)
            P = add(P, P); e >>= 1
        return Q
    by = 4 * pow(5, q - 2, q) % q
    B = decode_point(by.to_bytes(32, "little"))
    A = decode_point(pubkey32)
    R = decode_point(sig64[:32])
    S = int.from_bytes(sig64[32:], "little")
    if S >= 2**252 + 27742317777372353535851937790883648493:
        return False
    h = int.from_bytes(hashlib.sha512(sig64[:32] + pubkey32 + msg).digest(), "little")
    return mul(B, S) == add(R, mul(A, h))

sig = catalog.get("signature")
if sig is not None:
    if sig.get("alg") != "Ed25519":
        err("catalog signature.alg 须为 Ed25519")
    else:
        try:
            spki = base64.b64decode(sig["publicKey"])
            raw_pub = spki[-32:]  # Ed25519 SPKI DER 末 32 字节为原始公钥
            body = {k: v for k, v in catalog.items() if k != "signature"}
            if not _ed25519_verify(raw_pub, _canonical(body).encode("utf-8"),
                                   base64.b64decode(sig["value"])):
                err("catalog Ed25519 签名验签失败")
        except Exception as e:
            err(f"catalog 签名解析失败: {e}")

if errors:
    print("校验失败:"); [print(" -", e) for e in errors]; sys.exit(1)
print(f"校验通过: {len(seen)} 个内容包（旗舰 {len(flagships)} 件 party5/tool3/native2，"
      f"marks reviewed={len(marks.get('reviewed', []))} revoked={len(marks.get('revoked', []))}）")
