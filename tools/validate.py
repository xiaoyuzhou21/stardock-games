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
    if not isinstance(app.get("size"), int) or isinstance(app.get("size"), bool) or app["size"] <= 0:
        err(f"{slug}: size 必填且须为正整数（官方条目 sha256+size 必填，客户端拦截缺失）")
    elif app.get("size") != len(data): err(f"{slug}: size 与实际不符")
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
            if key == "revoked" and not (item.get("reason") and
                    str(item.get("evidenceURL", "")).startswith("https://")):
                err("marks.json revoked 条目须附 reason 与 evidenceURL(https)（客户端只渲染 https 证据链接）")
            if key == "reviewed" and not (item.get("reviewer") and item.get("conclusion")
                                          and str(item.get("evidenceURL", "")).startswith("https://")):
                err("marks.json reviewed 条目须附 reviewer/conclusion/evidenceURL(https)（结论公开）")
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

# --- 防回滚字段（可选新字段）：serial/expiresAt 出现即须格式正确 ---
# 客户端口径：缺失=过渡兼容；畸形/过期/serial 回滚一律拦截。
# 发布侧若带这两个字段，serial 须单调递增、expiresAt 须为未来 ISO 时间。
from datetime import datetime, timezone
def check_freshness(doc, label):
    if "serial" in doc:
        v = doc["serial"]
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            err(f"{label} serial 须为非负整数")
    if "expiresAt" in doc:
        try:
            exp = datetime.fromisoformat(str(doc["expiresAt"]).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                err(f"{label} expiresAt 须带时区（ISO 8601）")
            elif exp <= datetime.now(timezone.utc):
                err(f"{label} expiresAt 已过期，客户端会拦截")
        except ValueError:
            err(f"{label} expiresAt 须为 ISO 8601 时间")
check_freshness(catalog, "catalog")
try:
    check_freshness(marks, "marks")
except NameError:
    pass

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

def _sig_parts(sig, label):
    # 畸形签名归 invalid：严格 base64、SPKI 固定 44 字节含 Ed25519 头、
    # 签名固定 64 字节；不许靠截取末 32 字节把畸形公钥蒙混过关。
    spki = base64.b64decode(sig["publicKey"], validate=True)
    if len(spki) != 44 or spki[:12] != bytes.fromhex("302a300506032b6570032100"):
        raise ValueError(f"{label} publicKey 不是 Ed25519 SPKI（44 字节）")
    value = base64.b64decode(sig["value"], validate=True)
    if len(value) != 64:
        raise ValueError(f"{label} signature.value 须为 64 字节")
    return spki[12:], value

sig = catalog.get("signature")
if sig is not None:
    if not isinstance(sig, dict) or sig.get("alg") != "Ed25519":
        err("catalog signature.alg 须为 Ed25519")
    else:
        try:
            raw_pub, sig_value = _sig_parts(sig, "catalog")
            body = {k: v for k, v in catalog.items() if k != "signature"}
            if not _ed25519_verify(raw_pub, _canonical(body).encode("utf-8"),
                                   sig_value):
                err("catalog Ed25519 签名验签失败")
        except Exception as e:
            err(f"catalog 签名解析失败: {e}")

# --- 通用签名校验（catalog/marks/示范源共用） ---
def check_signature(doc, label, expect_pub=None):
    sig = doc.get("signature")
    if sig is None:
        return None
    if not isinstance(sig, dict) or sig.get("alg") != "Ed25519":
        err(f"{label} signature.alg 须为 Ed25519"); return None
    if expect_pub and sig.get("publicKey") != expect_pub:
        err(f"{label} 签名公钥与登记公钥不一致")
    try:
        raw_pub, sig_value = _sig_parts(sig, label)
        body = {k: v for k, v in doc.items() if k != "signature"}
        if not _ed25519_verify(raw_pub, _canonical(body).encode("utf-8"),
                               sig_value):
            err(f"{label} Ed25519 签名验签失败")
    except Exception as e:
        err(f"{label} 签名解析失败: {e}")
    return sig.get("publicKey")

# --- 官方公钥登记：pending-custody 时官方文件必须未签名冒充；active 时必须已签名且公钥一致 ---
try:
    registry = json.load(open(os.path.join(ROOT, "keys", "official.pub.json")))
    status = registry.get("status")
    if status not in ("pending-custody", "active"):
        err("keys/official.pub.json status 须为 pending-custody/active")
    if status == "active":
        pub_key = registry.get("publicKey")
        if not pub_key:
            err("官方登记 status=active 但缺 publicKey")
        else:
            fp = hashlib.sha256(base64.b64decode(pub_key)).hexdigest()
            if registry.get("fingerprintSha256") != fp:
                err("官方登记指纹与公钥不符")
            if check_signature(catalog, "catalog", pub_key) is None:
                err("官方公钥已登记但 catalog 未签名（CI 签名未跑或 Secret 未配置）")
            if check_signature(marks, "marks", pub_key) is None:
                err("官方公钥已登记但 marks 未签名")
    else:
        # 过渡期：允许未签名，但若已签名必须验签通过（防假签名混入）
        check_signature(catalog, "catalog")
        check_signature(marks, "marks")
except FileNotFoundError:
    err("缺 keys/official.pub.json 官方公钥登记")

# --- 示范第三方源：独立目录、非官方、已签名、包哈希一致、已列入 reviewed ---
demo_dir = os.path.join(ROOT, "examples", "third-party-source")
try:
    demo = json.load(open(os.path.join(demo_dir, "catalog.json")))
    if demo.get("official") is not False:
        err("示范源 official 必须为 false")
    if check_signature(demo, "示范源") is None:
        err("示范源必须带 Ed25519 签名（身份已验证实证）")
    check_freshness(demo, "示范源")
    demo_url = ("https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/"
                "main/examples/third-party-source/catalog.json")
    if not any(i.get("sourceURL") == demo_url for i in marks.get("reviewed", [])):
        err("示范源未列入 marks.json reviewed（审核实证缺失）")
    for app in demo.get("apps", []):
        slug = app.get("slug", "?")
        path = os.path.join(demo_dir, "packages", f"{slug}.stardock")
        if not os.path.exists(path):
            err(f"示范源 {slug}: 包文件缺失"); continue
        data = open(path, "rb").read()
        if app.get("size") != len(data):
            err(f"示范源 {slug}: size 与实际不符")
        if app.get("sha256") != hashlib.sha256(data).hexdigest():
            err(f"示范源 {slug}: sha256 不符")
        z = zipfile.ZipFile(path)
        m = json.loads(z.read("manifest.json"))
        if set(m.get("permissions", [])) != set(app.get("permissions", [])):
            err(f"示范源 {slug}: catalog 权限与 manifest 不一致")
except FileNotFoundError:
    err("缺 examples/third-party-source 示范第三方源")


if errors:
    print("校验失败:"); [print(" -", e) for e in errors]; sys.exit(1)
print(f"校验通过: {len(seen)} 个内容包（旗舰 {len(flagships)} 件 party5/tool3/native2，"
      f"marks reviewed={len(marks.get('reviewed', []))} revoked={len(marks.get('revoked', []))}，"
      f"官方签名状态={registry.get('status')}，示范源 {len(demo.get('apps', []))} 件已签名）")
