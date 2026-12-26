#!/usr/bin/env python3
"""未来上传分发预埋：上传校验门禁（离线工具 + 规范）。

口径（不回退）：公开上传与投稿审核通道当前关闭，精选仅官方渠道发布。
本工具只是为将来可能的受控上传预埋校验门禁：它不开任何入口、不收任何
文件、不发布任何内容；所有结论 publishable 恒为 False。将来若要开放，
须作者另行决策并改 PUBLIC_UPLOAD_ENABLED，且仍须过完本门禁 + 人工审核。

门禁六件套：
  1. 内容扫描：ZIP 结构、路径穿越/绝对路径/符号链接、可执行文件、
     条目数/解压总量/压缩比、manifest 完整性、基础恶意模式、入口页。
  2. 权限：manifest 权限须在白名单内，申报权限须与 manifest 一致；
     敏感权限（network/camera/microphone/location）强制人工审核，
     永不自动通过。
  3. 哈希：申报 sha256+size 必填且须与包实际字节一致。
  4. 签名：申报单可带 Ed25519 签名（签规范化申报 JSON，排除 signature
     字段本身，与目录签名同口径）。畸形签名归 invalid 直接拒绝；
     未签名不拒绝但强制人工审核（身份未验证）。
  5. 配额：单包大小、条目数、解压总量上限；发布者当日件数/字节配额
     （由调用方传入账本 JSON，本工具不存状态）。
  6. 审核状态机：submitted -> scanning -> pending_review ->
     approved/rejected/quarantined；approved -> published 仅在
     PUBLIC_UPLOAD_ENABLED 为 True 且角色为 publisher_ops 时合法，
     当前恒非法。上传者不能审核自己的件；扫描不过只能去
     rejected/quarantined；approved 须扫描通过 + 签名有效 + reviewer。

用法：
  python3 tools/upload-gate.py spec
  python3 tools/upload-gate.py check <package.stardock> --descriptor <submission.json>
      [--quota-ledger <ledger.json>] [--channel internal|public]
  python3 tools/upload-gate.py transition <from> <to> --role <role>
      [--scan-passed] [--signature-verified]
  python3 tools/upload-gate.py --selftest

申报单 submission.json 字段：
  {id, name, version, author, publisher, sha256, size, permissions[],
   downloadURL?(https), serial?, expiresAt?, signature?{alg,publicKey,value}}

退出码：0=门禁结论 pending_review（或 transition 合法/spec/selftest 通过），
2=拒绝/隔离/非法迁移，1=用法错误。
"""
import base64
import hashlib
import io
import json
import os
import re
import sys
import zipfile
from datetime import datetime, timezone

# 公开上传关闭口径：恒 False。本工具不提供任何开关改它；
# 改这一行等于开放上传，须作者决策 + 同步改客户端与文档口径。
PUBLIC_UPLOAD_ENABLED = False

ALLOWED_PERMS = {"network", "lan", "storage", "camera", "microphone",
                 "location", "clipboard", "downloads", "notifications"}
SENSITIVE_PERMS = {"network", "camera", "microphone", "location"}

QUOTA = {
    "max_package_bytes": 50 * 1024 * 1024,      # 与 validate.py MAX_SIZE 一致
    "max_entries": 2000,
    "max_uncompressed_bytes": 200 * 1024 * 1024,
    "max_compression_ratio": 100,               # zip 炸弹防线
    "publisher_daily_submissions": 5,
    "publisher_daily_bytes": 100 * 1024 * 1024,
}

EXECUTABLE_EXTS = {".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd",
                   ".ps1", ".apk", ".ipa", ".msi", ".com", ".scr", ".jar",
                   ".class", ".dex", ".elf", ".bin"}
BAD_PATTERNS = [b"eval(atob(", b"document.cookie", b"coinhive",
                b"cryptonight", b"stratum+tcp"]
TEXT_EXTS = (".html", ".htm", ".js", ".mjs", ".json", ".css")

# 审核状态机：from -> {to: 允许角色集合}
# system=门禁自动流程；reviewer=人工审核；publisher_ops=发布运维；
# uploader=上传者（只能撤回自己的件，不能批准/发布）。
TRANSITIONS = {
    "submitted": {
        "scanning": {"system"},
        "rejected": {"system", "reviewer"},     # 申报单本身不合格
        "withdrawn": {"uploader"},
    },
    "scanning": {
        "pending_review": {"system"},           # 扫描通过才进人工队列
        "rejected": {"system"},                 # 扫描硬失败
        "quarantined": {"system", "reviewer"},  # 可疑，隔离待查
    },
    "pending_review": {
        "approved": {"reviewer"},
        "rejected": {"reviewer"},
        "quarantined": {"reviewer"},
        "withdrawn": {"uploader"},
    },
    "quarantined": {
        "pending_review": {"reviewer"},         # 复查后放回队列
        "rejected": {"reviewer"},
    },
    "approved": {
        "published": {"publisher_ops"},         # 另受 PUBLIC_UPLOAD_ENABLED 门控
        "quarantined": {"reviewer", "publisher_ops"},  # 发布前发现问题可拉回
    },
    "published": {
        "quarantined": {"publisher_ops"},       # 下架隔离
    },
    "rejected": {},
    "withdrawn": {},
}


def canonical(obj):
    if obj is None or not isinstance(obj, (dict, list)):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, list):
        return "[" + ",".join(canonical(x) for x in obj) + "]"
    return "{" + ",".join(
        json.dumps(k, ensure_ascii=False) + ":" + canonical(obj[k])
        for k in sorted(obj)) + "}"


def _ed25519_verify(pubkey32, msg, sig64):
    """纯 Python Ed25519 验签（与 tools/validate.py 同实现）。"""
    q = 2**255 - 19
    d = (-121665 * pow(121666, q - 2, q)) % q

    def decode_point(s):
        y = int.from_bytes(s, "little") & (2**255 - 1)
        sign = (s[31] >> 7) & 1
        x = pow((y * y - 1) * pow(d * y * y + 1, q - 2, q) % q,
                (q + 3) // 8, q)
        if (x * x - (y * y - 1) * pow(d * y * y + 1, q - 2, q)) % q != 0:
            x = x * pow(2, (q - 1) // 4, q) % q
        if x & 1 != sign:
            x = q - x
        return x, y

    def add(P, Q):
        x1, y1 = P
        x2, y2 = Q
        t = d * x1 * x2 * y1 * y2 % q
        return ((x1 * y2 + x2 * y1) * pow(1 + t, q - 2, q) % q,
                (y1 * y2 + x1 * x2) * pow(1 - t, q - 2, q) % q)

    def mul(P, e):
        Q = (0, 1)
        while e:
            if e & 1:
                Q = add(Q, P)
            P = add(P, P)
            e >>= 1
        return Q

    by = 4 * pow(5, q - 2, q) % q
    B = decode_point(by.to_bytes(32, "little"))
    A = decode_point(pubkey32)
    R = decode_point(sig64[:32])
    S = int.from_bytes(sig64[32:], "little")
    if S >= 2**252 + 27742317777372353535851937790883648493:
        return False
    h = int.from_bytes(
        hashlib.sha512(sig64[:32] + pubkey32 + msg).digest(), "little")
    return mul(B, S) == add(R, mul(A, h))


def check_transition(frm, to, role, scan_passed=False,
                     signature_verified=False):
    """审核状态机迁移校验。返回 (合法?, 原因)。"""
    allowed = TRANSITIONS.get(frm, {}).get(to)
    if allowed is None:
        return False, f"非法迁移 {frm} -> {to}"
    if role not in allowed:
        return False, f"角色 {role} 无权执行 {frm} -> {to}（须 {'/'.join(sorted(allowed))}）"
    if to == "approved":
        if not scan_passed:
            return False, "approved 须内容扫描通过"
        if not signature_verified:
            return False, "approved 须申报签名验签通过（未签名件只能停在 pending_review）"
    if to == "published" and not PUBLIC_UPLOAD_ENABLED:
        return False, "公开上传通道关闭：published 当前恒非法（精选仅官方渠道发布）"
    return True, "ok"


def scan_package(data):
    """内容扫描。返回 (errors, warnings, manifest_or_None, stats)。"""
    errors, warnings = [], []
    stats = {"entries": 0, "uncompressed_bytes": 0}
    if len(data) > QUOTA["max_package_bytes"]:
        errors.append(f"包大小 {len(data)} 超过上限 {QUOTA['max_package_bytes']}")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        return [f"不是有效 ZIP: {e}"], warnings, None, stats
    infos = z.infolist()
    stats["entries"] = len(infos)
    if len(infos) > QUOTA["max_entries"]:
        errors.append(f"条目数 {len(infos)} 超过上限 {QUOTA['max_entries']}")
    names = []
    for info in infos:
        name = info.filename
        names.append(name)
        stats["uncompressed_bytes"] += info.file_size
        if name.startswith("/") or ".." in name.split("/"):
            errors.append(f"路径穿越条目 {name}")
        # Unix 符号链接条目（external_attr 高位文件类型 0o120000）
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            errors.append(f"符号链接条目 {name}")
        ext = os.path.splitext(name)[1].lower()
        if ext in EXECUTABLE_EXTS:
            errors.append(f"可执行文件条目 {name}（内容包只许 HTML/资源）")
        if info.compress_size > 0 and \
                info.file_size / info.compress_size > QUOTA["max_compression_ratio"]:
            errors.append(f"条目 {name} 压缩比异常（疑似 zip 炸弹）")
    if stats["uncompressed_bytes"] > QUOTA["max_uncompressed_bytes"]:
        errors.append(f"解压总量 {stats['uncompressed_bytes']} 超过上限 "
                      f"{QUOTA['max_uncompressed_bytes']}")
    if len(set(names)) != len(names):
        errors.append("存在同名条目（解压覆盖风险）")
    manifest = None
    if "manifest.json" not in names:
        errors.append("缺 manifest.json")
    else:
        try:
            manifest = json.loads(z.read("manifest.json"))
        except Exception as e:
            errors.append(f"manifest.json 解析失败: {e}")
    if isinstance(manifest, dict):
        if manifest.get("formatVersion") != 1:
            errors.append("manifest formatVersion 须为 1")
        if not manifest.get("name"):
            errors.append("manifest 缺 name")
        entry = manifest.get("entry", "index.html")
        if entry not in names:
            errors.append(f"入口 {entry} 不存在")
        elif not str(entry).lower().endswith((".html", ".htm")):
            errors.append(f"入口 {entry} 须为 HTML")
    for info in infos:
        if info.filename.lower().endswith(TEXT_EXTS) and \
                info.file_size <= 8 * 1024 * 1024:
            try:
                body = z.read(info.filename).lower()
            except Exception:
                errors.append(f"条目 {info.filename} 读取失败（损坏/加密）")
                continue
            for pat in BAD_PATTERNS:
                if pat in body:
                    errors.append(f"基础扫描命中 {pat.decode()} 于 {info.filename}")
    return errors, warnings, manifest, stats


def check_submission(data, descriptor, quota_ledger=None, channel="internal"):
    """完整门禁。返回报告 dict；decision ∈ pending_review/rejected/quarantined。"""
    checks = []

    def record(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    errors, warnings = [], []

    # 通道口径：公开上传关闭，public 通道直接拒绝，不进扫描。
    if channel == "public" and not PUBLIC_UPLOAD_ENABLED:
        return {
            "decision": "rejected", "publishable": False,
            "publicUploadEnabled": PUBLIC_UPLOAD_ENABLED,
            "state": "rejected",
            "checks": [{"check": "channel", "ok": False,
                        "detail": "公开上传通道已关闭，精选仅官方渠道发布"}],
            "errors": ["公开上传通道已关闭"], "warnings": [],
        }
    record("channel", True, f"channel={channel}（内部预埋校验，非公开入口）")

    if not isinstance(descriptor, dict):
        descriptor = {}
        errors.append("申报单须为 JSON 对象")

    # 哈希：sha256+size 必填且与实际一致
    actual_sha = hashlib.sha256(data).hexdigest()
    decl_sha = str(descriptor.get("sha256", "")).lower()
    decl_size = descriptor.get("size")
    if not re.fullmatch(r"[0-9a-f]{64}", decl_sha):
        errors.append("申报 sha256 必填且须为 64 位十六进制")
        record("hash", False, "sha256 缺失/格式错")
    elif decl_sha != actual_sha:
        errors.append("申报 sha256 与包实际哈希不一致")
        record("hash", False, "sha256 不一致")
    elif not isinstance(decl_size, int) or isinstance(decl_size, bool) \
            or decl_size != len(data):
        errors.append("申报 size 必填且须与包实际大小一致")
        record("hash", False, "size 缺失/不一致")
    else:
        record("hash", True, f"sha256+size 一致（{len(data)} 字节）")

    # 申报基本字段与下载地址
    for field in ("id", "name", "version", "author", "publisher"):
        if not descriptor.get(field):
            errors.append(f"申报缺 {field}")
    dl = descriptor.get("downloadURL")
    if dl is not None and not str(dl).startswith("https://"):
        errors.append("downloadURL 必须为 https://")
    record("descriptor", not any("申报" in e or "downloadURL" in e
                                 for e in errors), "申报字段检查")

    # 防回滚字段（可选，出现即强制格式；与客户端口径一致）
    if "serial" in descriptor:
        v = descriptor["serial"]
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            errors.append("serial 须为非负整数")
    if "expiresAt" in descriptor:
        try:
            exp = datetime.fromisoformat(
                str(descriptor["expiresAt"]).replace("Z", "+00:00"))
            if exp.tzinfo is None or exp <= datetime.now(timezone.utc):
                errors.append("expiresAt 须为带时区的未来 ISO 时间")
        except ValueError:
            errors.append("expiresAt 须为 ISO 8601 时间")
    record("freshness", not any("serial" in e or "expiresAt" in e
                                for e in errors), "serial/expiresAt 格式")

    # 内容扫描
    scan_errors, scan_warnings, manifest, stats = scan_package(data)
    errors.extend(scan_errors)
    warnings.extend(scan_warnings)
    record("content-scan", not scan_errors,
           f"{stats['entries']} 条目，解压 {stats['uncompressed_bytes']} 字节"
           + ("；" + "；".join(scan_errors) if scan_errors else ""))

    # 权限：白名单 + 申报与 manifest 一致 + 敏感权限强制人工
    manifest_perms = set()
    if isinstance(manifest, dict):
        manifest_perms = set(manifest.get("permissions", []) or [])
    decl_perms = set(descriptor.get("permissions", []) or [])
    perm_errors = []
    if not manifest_perms <= ALLOWED_PERMS:
        perm_errors.append(f"manifest 未知权限 {sorted(manifest_perms - ALLOWED_PERMS)}")
    if decl_perms != manifest_perms:
        perm_errors.append("申报权限与 manifest 不一致")
    errors.extend(perm_errors)
    sensitive = sorted(manifest_perms & SENSITIVE_PERMS)
    if sensitive:
        warnings.append(f"敏感权限 {sensitive}：强制人工审核，永不自动通过")
    record("permissions", not perm_errors,
           f"权限 {sorted(manifest_perms)}" +
           (f"，敏感 {sensitive}" if sensitive else ""))

    # 签名：畸形归 invalid 拒绝；未签名强制人工；有效记录身份已验证
    sig = descriptor.get("signature")
    signature_verified = False
    if sig is None:
        warnings.append("申报未签名：身份未验证，强制人工审核且不可 approved")
        record("signature", True, "未签名（人工审核）")
    elif not isinstance(sig, dict) or sig.get("alg") != "Ed25519":
        errors.append("signature.alg 须为 Ed25519")
        record("signature", False, "alg 不合法")
    else:
        try:
            spki = base64.b64decode(sig["publicKey"], validate=True)
            value = base64.b64decode(sig["value"], validate=True)
            if len(spki) != 44 or \
                    spki[:12] != bytes.fromhex("302a300506032b6570032100"):
                raise ValueError("publicKey 不是 Ed25519 SPKI（44 字节）")
            if len(value) != 64:
                raise ValueError("signature.value 须为 64 字节")
            body = {k: v for k, v in descriptor.items() if k != "signature"}
            if _ed25519_verify(spki[12:], canonical(body).encode("utf-8"), value):
                signature_verified = True
                record("signature", True, "Ed25519 验签通过（身份已验证）")
            else:
                errors.append("申报签名验签失败")
                record("signature", False, "验签失败")
        except Exception as e:
            errors.append(f"申报签名畸形（invalid）: {e}")
            record("signature", False, f"畸形签名: {e}")

    # 配额：发布者当日账本（调用方传入，本工具不存状态）
    quota_errors = []
    if quota_ledger is not None:
        publisher = str(descriptor.get("publisher", ""))
        entry = (quota_ledger or {}).get(publisher, {}) \
            if isinstance(quota_ledger, dict) else {}
        subs_today = entry.get("submissionsToday", 0)
        bytes_today = entry.get("bytesToday", 0)
        if subs_today + 1 > QUOTA["publisher_daily_submissions"]:
            quota_errors.append(
                f"发布者当日投稿件数配额已满（{subs_today}/"
                f"{QUOTA['publisher_daily_submissions']}）")
        if bytes_today + len(data) > QUOTA["publisher_daily_bytes"]:
            quota_errors.append("发布者当日投稿字节配额已满")
    errors.extend(quota_errors)
    record("quota", not quota_errors,
           "配额检查" + ("；" + "；".join(quota_errors) if quota_errors else "通过"))

    # 结论：硬错误 -> rejected；扫描可疑模式已含在 errors。
    # 通过全部硬门禁也只到 pending_review：人工审核 + 公开通道关闭，
    # publishable 恒 False，绝不自动 approved/published。
    decision = "rejected" if errors else "pending_review"
    return {
        "decision": decision,
        "publishable": False,
        "publicUploadEnabled": PUBLIC_UPLOAD_ENABLED,
        "state": decision,
        "signatureVerified": signature_verified,
        "manualReviewRequired": True,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def spec():
    return {
        "publicUploadEnabled": PUBLIC_UPLOAD_ENABLED,
        "note": "公开上传与投稿审核通道已关闭，精选仅官方渠道发布；"
                "本规范为未来受控上传预埋，不开放任何入口。",
        "quota": QUOTA,
        "allowedPermissions": sorted(ALLOWED_PERMS),
        "sensitivePermissions": sorted(SENSITIVE_PERMS),
        "states": sorted(TRANSITIONS.keys()),
        "transitions": {
            frm: {to: sorted(roles) for to, roles in tos.items()}
            for frm, tos in TRANSITIONS.items()
        },
        "descriptorFields": ["id", "name", "version", "author", "publisher",
                             "sha256", "size", "permissions",
                             "downloadURL?(https)", "serial?", "expiresAt?",
                             "signature?{alg:Ed25519,publicKey,value}"],
        "gates": ["content-scan", "permissions", "hash", "signature",
                  "quota", "review-state-machine"],
    }


def _make_package(manifest, files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest))
        for name, body in files.items():
            z.writestr(name, body)
    return buf.getvalue()


def selftest():
    failures = []

    def check(name, ok):
        print(("✓ " if ok else "✗ ") + name)
        if not ok:
            failures.append(name)

    manifest = {"formatVersion": 1, "name": "测试包", "entry": "index.html",
                "permissions": ["storage"]}
    data = _make_package(manifest, {"index.html": "<html><body>hi</body></html>"})
    desc = {"id": "com.example.test", "name": "测试包", "version": "1.0.0",
            "author": "a", "publisher": "pub",
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "permissions": ["storage"]}

    r = check_submission(data, dict(desc))
    check("合规包 -> pending_review 且不可发布",
          r["decision"] == "pending_review" and r["publishable"] is False
          and r["publicUploadEnabled"] is False)

    r = check_submission(data, dict(desc), channel="public")
    check("公开通道 -> 直接拒绝（关闭口径不回退）",
          r["decision"] == "rejected" and r["publishable"] is False)

    bad = dict(desc, sha256="0" * 64)
    check("哈希不一致 -> rejected",
          check_submission(data, bad)["decision"] == "rejected")

    bad = dict(desc)
    del bad["sha256"]
    check("缺 sha256 -> rejected",
          check_submission(data, bad)["decision"] == "rejected")

    evil = _make_package(manifest, {"index.html": "<html></html>",
                                    "../evil.html": "x"})
    d2 = dict(desc, sha256=hashlib.sha256(evil).hexdigest(), size=len(evil))
    check("路径穿越 -> rejected",
          check_submission(evil, d2)["decision"] == "rejected")

    exe = _make_package(manifest, {"index.html": "<html></html>",
                                   "run.sh": "echo hi"})
    d3 = dict(desc, sha256=hashlib.sha256(exe).hexdigest(), size=len(exe))
    check("可执行文件 -> rejected",
          check_submission(exe, d3)["decision"] == "rejected")

    sens_manifest = dict(manifest, permissions=["storage", "camera"])
    sens = _make_package(sens_manifest, {"index.html": "<html></html>"})
    d4 = dict(desc, sha256=hashlib.sha256(sens).hexdigest(), size=len(sens),
              permissions=["storage", "camera"])
    r = check_submission(sens, d4)
    check("敏感权限 -> pending_review + 强制人工警告",
          r["decision"] == "pending_review"
          and any("敏感权限" in w for w in r["warnings"]))

    d5 = dict(desc, permissions=["network"])
    check("申报权限与 manifest 不一致 -> rejected",
          check_submission(data, d5)["decision"] == "rejected")

    d6 = dict(desc, signature={"alg": "Ed25519", "publicKey": "!!!",
                               "value": "%%%"})
    check("畸形签名 -> rejected（invalid，非 unsupported）",
          check_submission(data, d6)["decision"] == "rejected")

    ledger = {"pub": {"submissionsToday": QUOTA["publisher_daily_submissions"],
                      "bytesToday": 0}}
    check("配额已满 -> rejected",
          check_submission(data, dict(desc),
                           quota_ledger=ledger)["decision"] == "rejected")

    ok, _ = check_transition("pending_review", "approved", "uploader",
                             scan_passed=True, signature_verified=True)
    check("上传者不能批准自己的件", not ok)
    ok, _ = check_transition("pending_review", "approved", "reviewer",
                             scan_passed=True, signature_verified=False)
    check("未签名件不可 approved", not ok)
    ok, _ = check_transition("pending_review", "approved", "reviewer",
                             scan_passed=True, signature_verified=True)
    check("扫描+签名+reviewer 可 approved", ok)
    ok, _ = check_transition("approved", "published", "publisher_ops")
    check("公开上传关闭时 published 恒非法", not ok)
    ok, _ = check_transition("submitted", "published", "publisher_ops")
    check("跳过审核直达 published 非法", not ok)
    ok, _ = check_transition("scanning", "pending_review", "system")
    check("扫描通过进人工队列合法", ok)

    print("selftest " + ("全部通过" if not failures
                         else f"失败 {len(failures)} 项"))
    return 0 if not failures else 2


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if argv == ["spec"]:
        print(json.dumps(spec(), ensure_ascii=False, indent=1))
        return 0
    if len(argv) >= 2 and argv[0] == "transition":
        if len(argv) < 3:
            print(__doc__)
            return 1
        role = None
        scan = "--scan-passed" in argv
        sigv = "--signature-verified" in argv
        if "--role" in argv:
            role = argv[argv.index("--role") + 1]
        if not role:
            print("transition 须带 --role")
            return 1
        ok, reason = check_transition(argv[1], argv[2], role, scan, sigv)
        print(json.dumps({"legal": ok, "reason": reason,
                          "publicUploadEnabled": PUBLIC_UPLOAD_ENABLED},
                         ensure_ascii=False))
        return 0 if ok else 2
    if len(argv) >= 2 and argv[0] == "check":
        pkg_path = argv[1]
        descriptor, ledger, channel = None, None, "internal"
        i = 2
        while i < len(argv):
            if argv[i] == "--descriptor" and i + 1 < len(argv):
                descriptor = json.load(open(argv[i + 1], encoding="utf-8"))
                i += 2
            elif argv[i] == "--quota-ledger" and i + 1 < len(argv):
                ledger = json.load(open(argv[i + 1], encoding="utf-8"))
                i += 2
            elif argv[i] == "--channel" and i + 1 < len(argv):
                channel = argv[i + 1]
                i += 2
            else:
                print(f"未知参数 {argv[i]}")
                return 1
        if descriptor is None:
            print("check 须带 --descriptor <submission.json>")
            return 1
        data = open(pkg_path, "rb").read()
        report = check_submission(data, descriptor, ledger, channel)
        print(json.dumps(report, ensure_ascii=False, indent=1))
        return 0 if report["decision"] == "pending_review" else 2
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
