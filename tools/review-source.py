#!/usr/bin/env python3
"""第三方联邦源自动校验：审核流程的机器关（人工清单见 docs/source-review.md）。

用法:
  python3 tools/review-source.py <catalog.json 本地路径 | https://…/catalog.json>
      [--packages-dir DIR]   # 本地包目录（默认取 catalog 同目录 packages/，若存在）
      [--fetch-packages]     # 按 downloadURL 下载包做哈希/manifest/扫描校验
      [--report FILE.md]     # 另写 Markdown 报告
退出码: 0=无 FAIL（可进人工审核） 1=有 FAIL 2=用法/拉取错误
检查项对应审核清单编号 R1..R10；WARN 不阻断，但人工审核须逐条回应。
"""
import base64, hashlib, json, os, re, sys, urllib.request, zipfile, io

ALLOWED_PERMS = {"network", "lan", "storage", "camera", "microphone",
                 "location", "clipboard", "downloads", "notifications"}
SENSITIVE = {"network", "camera", "microphone", "location"}
BAD_PATTERNS = [b"eval(atob(", b"document.cookie", b"coinhive", b"cryptonight"]
OFFICIAL = "https://github.com/xiaoyuzhou21/stardock-games"
MAX_SIZE = 50 * 1024 * 1024
rows = []  # (level, code, message) level: PASS/WARN/FAIL


def add(level, code, msg):
    rows.append((level, code, msg))


def canonical(obj):
    if obj is None or not isinstance(obj, (dict, list)):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, list):
        return "[" + ",".join(canonical(x) for x in obj) + "]"
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(obj[k])
                          for k in sorted(obj)) + "}"


def ed25519_verify(pubkey32, msg, sig64):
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

    def addp(P, Q):
        x1, y1 = P; x2, y2 = Q
        t = d * x1 * x2 * y1 * y2 % q
        return ((x1 * y2 + x2 * y1) * pow(1 + t, q - 2, q) % q,
                (y1 * y2 + x1 * x2) * pow(1 - t, q - 2, q) % q)

    def mul(P, e):
        Q = (0, 1)
        while e:
            if e & 1:
                Q = addp(Q, P)
            P = addp(P, P); e >>= 1
        return Q

    by = 4 * pow(5, q - 2, q) % q
    B = decode_point(by.to_bytes(32, "little"))
    A = decode_point(pubkey32)
    R = decode_point(sig64[:32])
    S = int.from_bytes(sig64[32:], "little")
    if S >= 2**252 + 27742317777372353535851937790883648493:
        return False
    h = int.from_bytes(hashlib.sha512(sig64[:32] + pubkey32 + msg).digest(), "little")
    return mul(B, S) == addp(R, mul(A, h))


def check_package(slug, data, app):
    """R5/R6/R7：包级校验。data 为 .stardock 字节。"""
    if len(data) > MAX_SIZE:
        add("FAIL", "R5", f"{slug}: 超过 50MB 上限")
    if app.get("size") != len(data):
        add("FAIL", "R5", f"{slug}: size 与实际不符（catalog={app.get('size')} 实际={len(data)}）")
    if app.get("sha256") != hashlib.sha256(data).hexdigest():
        add("FAIL", "R5", f"{slug}: sha256 与实际不符")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        add("FAIL", "R6", f"{slug}: 不是有效 ZIP: {e}")
        return
    names = z.namelist()
    for n in names:
        if n.startswith("/") or ".." in n.split("/"):
            add("FAIL", "R6", f"{slug}: 路径穿越条目 {n}")
    if "manifest.json" not in names:
        add("FAIL", "R6", f"{slug}: 缺 manifest.json")
        return
    m = json.loads(z.read("manifest.json"))
    if m.get("formatVersion") != 1:
        add("FAIL", "R6", f"{slug}: manifest formatVersion 须为 1")
    if m.get("id") != app.get("id"):
        add("FAIL", "R6", f"{slug}: manifest id 与 catalog id 不一致")
    if m.get("version") != app.get("version"):
        add("WARN", "R6", f"{slug}: manifest version 与 catalog 不一致")
    entry = m.get("entry", "index.html")
    if entry not in names:
        add("FAIL", "R6", f"{slug}: 入口 {entry} 不存在")
    perms = set(m.get("permissions", []))
    if not perms <= ALLOWED_PERMS:
        add("FAIL", "R7", f"{slug}: 未知权限 {sorted(perms - ALLOWED_PERMS)}")
    if perms != set(app.get("permissions", [])):
        add("FAIL", "R7", f"{slug}: catalog 权限与 manifest 不一致")
    if perms & SENSITIVE:
        add("WARN", "R7", f"{slug}: 含敏感权限 {sorted(perms & SENSITIVE)}，人工审核须核对行为与说明")
    if not m.get("license"):
        add("WARN", "R9", f"{slug}: manifest 未声明 license")
    for n in names:
        if n.endswith((".html", ".js")):
            body = z.read(n).lower()
            for pat in BAD_PATTERNS:
                if pat in body:
                    add("FAIL", "R8", f"{slug}: 基础扫描命中 {pat.decode()} 于 {n}")
            if b"http://" in body:
                add("WARN", "R8", f"{slug}: {n} 含 http:// 明文链接，人工确认去向")


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__); return 2
    target = args[0]
    fetch_packages = "--fetch-packages" in args
    packages_dir = None
    report_path = None
    for i, a in enumerate(args):
        if a == "--packages-dir" and i + 1 < len(args):
            packages_dir = args[i + 1]
        if a == "--report" and i + 1 < len(args):
            report_path = args[i + 1]

    if target.startswith("https://"):
        try:
            with urllib.request.urlopen(target, timeout=30) as r:
                catalog = json.loads(r.read().decode("utf-8"))
        except Exception as e:
            print(f"拉取失败: {e}"); return 2
        base_dir = None
    elif target.startswith("http://"):
        print("源地址必须为 https://"); return 2
    else:
        catalog = json.load(open(target, encoding="utf-8"))
        base_dir = os.path.dirname(os.path.abspath(target))
        if packages_dir is None:
            cand = os.path.join(base_dir, "packages")
            packages_dir = cand if os.path.isdir(cand) else None

    # R1 身份与不冒充官方
    if catalog.get("official") is True and catalog.get("source") != OFFICIAL:
        add("FAIL", "R1", "official=true 但 source 不是官方仓库（冒充官方）")
    elif catalog.get("official") is True:
        add("WARN", "R1", "这是官方源本身，不走第三方审核")
    else:
        add("PASS", "R1", "official 非 true，未冒充官方")
    pub = catalog.get("publisher") or {}
    if pub.get("name") and str(pub.get("homepage", "")).startswith("https://"):
        add("PASS", "R2", f"publisher 已声明：{pub['name']}")
    else:
        add("FAIL", "R2", "缺 publisher.name / publisher.homepage(https)")
    if not pub.get("contact"):
        add("WARN", "R2", "publisher 未留 contact，申诉/下架联系不便")
    if catalog.get("formatVersion") != 1:
        add("FAIL", "R3", "formatVersion 须为 1")
    if not catalog.get("name") or not catalog.get("updatedAt"):
        add("FAIL", "R3", "缺 name / updatedAt")
    apps = catalog.get("apps")
    if not isinstance(apps, list) or not apps:
        add("FAIL", "R3", "apps 须为非空数组")
        apps = apps or []

    # R4 签名（身份已验证的前提；未签名可审核，但拿不到 🔒）
    sig = catalog.get("signature")
    if not sig:
        add("WARN", "R4", "目录未签名：可审核推荐，但无「身份已验证」标记，建议签名")
    elif sig.get("alg") != "Ed25519":
        add("FAIL", "R4", "signature.alg 须为 Ed25519")
    else:
        try:
            raw_pub = base64.b64decode(sig["publicKey"])[-32:]
            body = {k: v for k, v in catalog.items() if k != "signature"}
            ok = ed25519_verify(raw_pub, canonical(body).encode("utf-8"),
                                base64.b64decode(sig["value"]))
            fp = hashlib.sha256(base64.b64decode(sig["publicKey"])).hexdigest()[:16]
            add("PASS" if ok else "FAIL", "R4",
                f"Ed25519 签名{'有效' if ok else '验签失败'}（公钥指纹 sha256:{fp}…）")
        except Exception as e:
            add("FAIL", "R4", f"签名解析失败: {e}")

    seen_ids, seen_slugs = set(), set()
    for app in apps:
        slug = app.get("slug", "?")
        # R3 条目字段
        for field in ("id", "slug", "name", "author", "version", "description", "license"):
            if not app.get(field):
                add("FAIL", "R3", f"{slug}: 缺 {field}")
        if app.get("id") in seen_ids:
            add("FAIL", "R3", f"{slug}: id 重复")
        seen_ids.add(app.get("id"))
        if slug in seen_slugs:
            add("FAIL", "R3", f"{slug}: slug 重复")
        seen_slugs.add(slug)
        if app.get("flagship"):
            add("WARN", "R1", f"{slug}: 第三方自封 flagship 只显示为「源内推荐」，无官方含义")
        # R5 链接与哈希格式
        for field in ("downloadURL", "icon"):
            if not str(app.get(field, "")).startswith("https://"):
                add("FAIL", "R5", f"{slug}: {field} 必须为 https://")
        if not re.fullmatch(r"[0-9a-f]{64}", str(app.get("sha256", ""))):
            add("FAIL", "R5", f"{slug}: sha256 格式不正确")
        if not isinstance(app.get("size"), int) or app["size"] <= 0:
            add("FAIL", "R5", f"{slug}: size 须为正整数")
        perms = set(app.get("permissions", []))
        if not perms <= ALLOWED_PERMS:
            add("FAIL", "R7", f"{slug}: 未知权限 {sorted(perms - ALLOWED_PERMS)}")
        # 包级校验：本地包优先，其次按需下载
        data = None
        if packages_dir:
            p = os.path.join(packages_dir, f"{slug}.stardock")
            if os.path.exists(p):
                data = open(p, "rb").read()
        if data is None and fetch_packages:
            try:
                with urllib.request.urlopen(app["downloadURL"], timeout=60) as r:
                    data = r.read()
            except Exception as e:
                add("FAIL", "R5", f"{slug}: 包下载失败 {e}")
        if data is not None:
            check_package(slug, data, app)
        else:
            add("WARN", "R5", f"{slug}: 未做包级校验（无本地包且未 --fetch-packages）")

    fails = [r for r in rows if r[0] == "FAIL"]
    warns = [r for r in rows if r[0] == "WARN"]
    title = f"第三方源自动校验报告：{catalog.get('name', target)}（{len(apps)} 件）"
    lines = [f"# {title}", "",
             f"- 目标：`{target}`",
             f"- 结论：{'❌ 有 FAIL，不能进人工审核' if fails else '✅ 无 FAIL，可进人工审核'}"
             f"（FAIL {len(fails)} / WARN {len(warns)} / PASS {len(rows)-len(fails)-len(warns)}）",
             "- 说明：自动校验只查机器可查项；能运行/行为一致/版权等见人工清单"
             " docs/source-review.md，逐条结论公开。", ""]
    icon = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌"}
    for level, code, msg in rows:
        lines.append(f"- {icon[level]} [{code}] {msg}")
    report = "\n".join(lines) + "\n"
    print(report)
    if report_path:
        open(report_path, "w", encoding="utf-8").write(report)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
