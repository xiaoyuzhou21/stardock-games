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

## 联邦源：不投稿也能被订阅

不想进官方精选也可以自建源：复制 `federation-template/` 的 `catalog.json`，把包与图标放任意静态 HTTPS 托管，用户在星坞精选页粘贴你的源 URL 即可订阅。官方只做审核推荐与安全标记（`marks.json`），不审核上架资格。源稳定后可开「申请官方审核推荐」Issue：先过自动校验（`python3 tools/review-source.py <源URL> --fetch-packages`），再按人工清单核查，结论与日期公开写入 `marks.json`。完整流程与清单见 [docs/source-review.md](docs/source-review.md)，示范源见 [examples/third-party-source/](examples/third-party-source/README.md)。
