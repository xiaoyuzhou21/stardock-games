# 投稿指南

## 格式

官方默认 `.stardock`：ZIP 根目录含 `manifest.json`（formatVersion=1、name 必填、icon、entry、permissions 九枚举未声明默认拒绝、lan 联机标记）。规范：https://github.com/xiaoyuzhou21/htmlshell-ios/blob/main/docs/stardock-package.md

只有 HTML/ZIP 也可投稿，Issue 附文件即可；建议用主仓库 `tools/pack-stardock` 自行打包，入选更快。

## PR 投稿步骤

1. 包放 `packages/<slug>.stardock`（≤50MB），图标放 `icons/<slug>.png|svg`。
2. `catalog.json` 的 `apps` 加一条：id/slug/name/author/version/description/icon/downloadURL/size/sha256/permissions/lan/license。
3. 本地跑 `python3 tools/validate.py` 通过后发 PR。
4. CI 自动校验：manifest 合法、权限枚举、哈希与大小一致、路径穿越、基础恶意扫描。审核通过合并即入选精选库，展示页自动更新。

## 版权声明

投稿即声明：作品为本人原创或已获充分授权，不侵犯他人版权/商标；同意本库标注作者分发；商业授权口径在 manifest `license` 写明，未写明默认仅个人自用、商用联系作者。侵权内容经举报核实后下架。
