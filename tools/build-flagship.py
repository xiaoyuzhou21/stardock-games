#!/usr/bin/env python3
"""旗舰 10 件构建：原生增强层注入 + 能力台打包 + catalog 同步。

- 9 件既有旗舰：从 packages/<slug>.stardock 解出 index.html，注入
  tools/flagship-layer.js（触觉/常亮/系统分享，能力探测+如实降级），
  版本升至 FLAGSHIP_VERSION，manifest 描述与 catalog 同步（LAN v2 口径）。
- 星坞能力台：源码在 sources/star-capability/，打包为新旗舰（原生展示）。
- 星壁纸工坊：退出旗舰（仍为精选），旗舰构成保持 派对5/工具3/原生2。
幂等：重复运行先剥离旧注入层，不叠加。确定性打包（固定时间戳/排序）。
"""
import hashlib, io, json, os, re, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAGSHIP_VERSION = "1.1.0"
LAN_V2 = "局域网联机已加密（LAN v2）：扫码加入为已验证加密，手动码为加密未验证，旧端明文会标注；勿传敏感信息。"
NATIVE_NOTE = "旗舰原生增强：触觉反馈、屏幕常亮开关、系统分享（不支持的平台如实降级）。"

# slug -> 增强层配置（primary/success 为按钮选择器，summary 为分享摘要来源）
CONFIG = {
    "draw-guess":     dict(keepAwake=True, primary="#startBtn,#soloBtn,#undoBtn,#clearBtn",
                           success="#guessBtn", summary=["#scores"],
                           shareText="来星坞跟我同 Wi-Fi 玩你画我猜，房主裁判、笔迹同步！"),
    "lan-quiz":       dict(keepAwake=True, primary="#startBtn,#soundBtn",
                           success="#options button", summary=["#myScore"],
                           shareText="来星坞同 Wi-Fi 抢答，15 秒拼手速拼脑速！"),
    "lan-party-wheel":dict(keepAwake=True, primary="#spinBtn,#shuffleBtn",
                           success="#applyBtn", summary=["#result"],
                           shareText="今晚吃什么？星坞大转盘同 Wi-Fi 全员同步转！"),
    "lan-vote":       dict(keepAwake=True, primary="#publishBtn,#demoBtn,#addOptBtn",
                           success="#revealBtn", summary=["#qTitle"],
                           shareText="聚会表决用星坞投票箱，同 Wi-Fi 实时票数！"),
    "lan-reaction":   dict(keepAwake=True, primary="#startBtn,#soloBtn",
                           success="#pad", summary=["#soloStats"],
                           shareText="来比手速！星速反应毫秒对决，同 Wi-Fi 全员排名。"),
    "focus-cabin":    dict(keepAwake=True, primary="#startBtn,#skipBtn,#resetBtn",
                           success="#addTaskBtn", summary=["#todayCount", "#todayMinutes"],
                           shareText="我在星坞专注舱番茄钟专注，数据只存本机。"),
    "light-ledger":   dict(keepAwake=False, primary="#prevMonth,#nextMonth,#segOut,#segIn",
                           success="#add", summary=["#monthTitle", "#sumNet"],
                           shareText="轻记账：随手记收支，账目只存本机。"),
    "star-habit":     dict(keepAwake=False, primary="#presets button",
                           success="#add,#list button", summary=["#sumStreak", "#sumToday"],
                           shareText="星轨习惯：每日打卡点亮星星，我在坚持！"),
    "sync-metronome": dict(keepAwake=True, primary="#tapTempo,#bpmUp,#bpmDown",
                           success="#playBtn", summary=["#bpmNum"],
                           shareText="星坞同步节拍：同 Wi-Fi 全员同拍，误差排行榜见真章。"),
}
TITLES = {"draw-guess": "星坞你画我猜", "lan-quiz": "星光抢答王", "lan-party-wheel": "星坞大转盘",
          "lan-vote": "星坞投票箱", "lan-reaction": "星速反应", "focus-cabin": "专注舱 · 番茄钟",
          "light-ledger": "轻记账", "star-habit": "星轨习惯", "sync-metronome": "星坞同步节拍"}
# manifest 描述过期口径修正（明文 -> LAN v2，与 catalog 一致）
DESC_FIX = {
    "draw-guess": "同一 Wi-Fi 多人你画我猜：房主权威裁判、定向发词、笔迹同步、迟到加入自动同步对局。" + LAN_V2,
    "lan-quiz": "同一 Wi-Fi 多人抢答：出题、15 秒抢答、速度计分与排行榜全同步；无联机时自动单机模式。" + LAN_V2,
    "sync-metronome": "同一 Wi-Fi 多人同步节拍器：房主指挥、全员同拍、踩点误差排行榜。" + LAN_V2,
}

def pack(files):
    """files: {name: bytes} -> 确定性 zip bytes"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 25, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, files[name])
    return buf.getvalue()

def main():
    layer = open(os.path.join(ROOT, "tools", "flagship-layer.js"), encoding="utf-8").read()
    catalog_path = os.path.join(ROOT, "catalog.json")
    catalog = json.load(open(catalog_path, encoding="utf-8"))
    by_slug = {a["slug"]: a for a in catalog["apps"]}

    for slug, cfg in CONFIG.items():
        pkg_path = os.path.join(ROOT, "packages", slug + ".stardock")
        with zipfile.ZipFile(pkg_path) as z:
            files = {n: z.read(n) for n in z.namelist()}
        manifest = json.loads(files["manifest.json"])
        html = files["index.html"].decode("utf-8")
        html = re.sub(r"\n*<!-- sd-flagship-layer -->.*?</script>\n*", "\n", html, flags=re.S)
        conf = dict(cfg, slug=slug, title=TITLES[slug])
        inject = ("\n<!-- sd-flagship-layer -->\n<script>\n"
                  + layer.replace("__CONFIG__", json.dumps(conf, ensure_ascii=False))
                  + "\n</script>\n")
        assert "</body>" in html, slug
        html = html.replace("</body>", inject + "</body>", 1)
        files["index.html"] = html.encode("utf-8")
        manifest["version"] = FLAGSHIP_VERSION
        if slug in DESC_FIX:
            manifest["description"] = DESC_FIX[slug]
        if NATIVE_NOTE not in manifest["description"]:
            manifest["description"] = manifest["description"].rstrip("。") + "。" + NATIVE_NOTE
        files["manifest.json"] = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        data = pack(files)
        open(pkg_path, "wb").write(data)
        entry = by_slug[slug]
        entry["version"] = FLAGSHIP_VERSION
        entry["size"] = len(data)
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        if NATIVE_NOTE not in entry["description"]:
            entry["description"] = entry["description"].rstrip("。") + "。" + NATIVE_NOTE
        print(f"{slug}: v{FLAGSHIP_VERSION} {len(data)}B sha256={entry['sha256'][:12]}…")

    # 星坞能力台（新旗舰，原生展示 #10）
    src = os.path.join(ROOT, "sources", "star-capability")
    files = {n: open(os.path.join(src, n), "rb").read()
             for n in os.listdir(src) if os.path.isfile(os.path.join(src, n))}
    manifest = json.loads(files["manifest.json"])
    data = pack(files)
    open(os.path.join(ROOT, "packages", "star-capability.stardock"), "wb").write(data)
    open(os.path.join(ROOT, "icons", "star-capability.svg"), "wb").write(files["icon.svg"])
    entry = by_slug.get("star-capability")
    if entry is None:
        entry = {"id": manifest["id"], "slug": "star-capability"}
        catalog["apps"].append(entry)
    entry.update({
        "name": manifest["name"], "author": manifest["author"], "version": manifest["version"],
        "description": manifest["description"],
        "icon": "https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/icons/star-capability.svg",
        "downloadURL": "https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/packages/star-capability.stardock",
        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "permissions": manifest["permissions"], "lan": manifest["lan"],
        "license": manifest["license"], "featured": True,
        "provenance": {"officialSource": "https://github.com/xiaoyuzhou21/stardock-games"},
        "flagship": {"category": "native", "rank": 10},
    })
    print(f"star-capability: v{manifest['version']} {len(data)}B sha256={entry['sha256'][:12]}…")

    # 星壁纸工坊退出旗舰（保留精选）
    if "flagship" in by_slug.get("star-wallpaper", {}):
        del by_slug["star-wallpaper"]["flagship"]
        print("star-wallpaper: flagship removed (still featured)")

    catalog["publisher"] = {"name": "xiaoyuzhou21 / 星坞 StarDock",
                            "homepage": "https://github.com/xiaoyuzhou21/htmlshell-ios",
                            "contact": "https://github.com/xiaoyuzhou21/stardock-games/issues"}
    catalog["updatedAt"] = "2026-12-25T14:45:00Z"
    catalog["marksURL"] = "https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/marks.json"
    catalog["description"] = ("星坞 StarDock 官方精选：旗舰 10 件（多人派对 5 / 高频工具 3 / 原生能力展示 2）"
                              "与更多精选内容包，.stardock 格式下载。出于安全原因，公开上传与投稿审核通道已关闭，"
                              "精选内容仅通过官方渠道发布；用户也可订阅自托管的精选源（联邦目录）。")
    json.dump(catalog, open(catalog_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    open(catalog_path, "a", encoding="utf-8").write("\n")
    print(f"catalog: {len(catalog['apps'])} apps")

if __name__ == "__main__":
    main()
