#!/usr/bin/env python3
"""折星数独打包：sources/star-sudoku/ -> packages/star-sudoku.stardock
确定性打包（固定时间戳/排序）+ icons/ 同步 + catalog.json 条目同步
（provenance/权限/大小/哈希）。幂等：重复运行结果一致。
旗舰 10 构成不变（本件为旗舰级精选，不占旗舰席位）。"""
import hashlib, io, json, os, zipfile
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "sources", "star-sudoku")
SLUG = "star-sudoku"


def pack(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 26, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, files[name])
    return buf.getvalue()


def main():
    names = ["index.html", "manifest.json", "icon.svg"]
    files = {n: open(os.path.join(SRC, n), "rb").read() for n in names}
    manifest = json.loads(files["manifest.json"])
    assert manifest["id"] == "com.xiaoyuzhou21.star-sudoku"
    assert manifest["permissions"] == ["storage"], "只许 storage，无 network"
    assert b"http://" not in files["index.html"] and b"https://" not in files["index.html"], \
        "单文件零外链"
    data = pack(files)
    open(os.path.join(ROOT, "packages", SLUG + ".stardock"), "wb").write(data)
    open(os.path.join(ROOT, "icons", SLUG + ".svg"), "wb").write(files["icon.svg"])

    catalog_path = os.path.join(ROOT, "catalog.json")
    catalog = json.load(open(catalog_path, encoding="utf-8"))
    entry = next((a for a in catalog["apps"] if a["slug"] == SLUG), None)
    if entry is None:
        entry = {"id": manifest["id"], "slug": SLUG}
        catalog["apps"].append(entry)
    entry.update({
        "name": manifest["name"], "author": manifest["author"],
        "version": manifest["version"], "description": manifest["description"],
        "icon": "https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/icons/star-sudoku.svg",
        "downloadURL": "https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/packages/star-sudoku.stardock",
        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "permissions": manifest["permissions"], "lan": manifest["lan"],
        "license": manifest["license"], "featured": True,
        "provenance": {"officialSource": "https://github.com/xiaoyuzhou21/stardock-games"},
    })
    entry.pop("flagship", None)  # 旗舰级精选，不占旗舰 10 席位
    catalog["updatedAt"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(catalog_path, "w", encoding="utf-8") as f:
        json.dump(catalog, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(f"{SLUG}: v{manifest['version']} {len(data)}B "
          f"sha256={entry['sha256'][:12]}… catalog {len(catalog['apps'])} apps")


if __name__ == "__main__":
    main()
