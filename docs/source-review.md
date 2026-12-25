# 第三方源审核流程（官方审核推荐标记）

> 🔒 出于安全原因，公开上传与投稿审核通道已关闭展示，当前不接受第三方源审核申请；精选内容仅通过官方渠道发布。本文为历史流程存档。

官方不做上架审核：任何源用户都可订阅。审核只决定一份公开标记
名单 `marks.json` 里有没有该源的「✅ 官方审核推荐」条目。
未审核不等于危险，审核推荐不等于保证安全。

## 流程（四步，结论全公开）

1. **申请**：托管者开 Issue（模板「申请官方审核推荐」），填源
   URL、托管者、内容一览与四项声明。
2. **自动校验（机器关）**：审核者跑
   `python3 tools/review-source.py <源URL> --fetch-packages`
   （或 GitHub Actions 手动触发 `Third-party source auto-check`
   workflow，报告存 artifact 并贴到运行摘要）。有 FAIL 直接退回
   修正；WARN 须在人工审核中逐条回应。
3. **人工核查**：按下表逐项核，结论写回 Issue。重点是自动校验
   查不了的：真机/浏览器实跑、权限与行为是否一致、数据去向、
   版权。含 `network/camera/microphone/location` 的件逐件核。
4. **落标记**：通过 → `marks.json` 的 `reviewed[]` 追加
   `{sourceURL, name, publisher, date, reviewer, conclusion,
   evidenceURL}`（evidenceURL 指向审核 Issue 或报告），随官方
   签名一同分发。不通过 → Issue 里写明哪项不过、可改后重申。
   已通过源被发现恶意/冒充/侵权确凿 → 移入 `revoked[]` 并附
   `reason` + `evidenceURL`，托管者可申诉，结论公开。

## 审核清单

机器关（`tools/review-source.py`，编号与报告一致）：

| 编号 | 项 | 不过后果 |
|---|---|---|
| R1 | 不冒充官方（official 非 true、自封 flagship 只作源内推荐） | FAIL |
| R2 | publisher 名称/主页(https) 已声明，contact 建议留 | FAIL/WARN |
| R3 | formatVersion/name/updatedAt/apps 与条目必填字段、id/slug 不重复 | FAIL |
| R4 | 目录 Ed25519 签名有效（未签名可审核，但无「身份已验证」） | FAIL/WARN |
| R5 | downloadURL/icon 全 https、sha256/size 与包实际一致 | FAIL |
| R6 | 包为有效 ZIP、无路径穿越、manifest 合法且 id 与 catalog 一致、入口存在 | FAIL |
| R7 | 权限在九枚举内、catalog 与 manifest 一致、敏感权限标出 | FAIL/WARN |
| R8 | 基础恶意扫描（eval(atob(/document.cookie/挖矿特征）、明文 http 链接标出 | FAIL/WARN |
| R9 | 每件 license 已声明 | WARN |

人工关：

| 编号 | 项 |
|---|---|
| H1 | 每件真能运行（浏览器或真机打开，无白屏/报错），离线或降级行为与描述一致 |
| H2 | 权限与行为一致：声明 storage 就只存本机；含 network 的逐件确认请求去向与描述相符，无暗中数据外传 |
| H3 | 无广告跳转、无诱导付费/索取无关个人信息 |
| H4 | 版权清楚：原创或授权可信，license 与内容相符，不冒用他人名义/图标 |
| H5 | 描述不夸大：联机/离线/数据去向等说法与实测相符 |
| H6 | 托管稳定性：URL 长期可达、更新时 sha256/size 同步更新（抽查历史或承诺） |

## 示范：首个通过审核的源

`examples/third-party-source/`（星尘工坊精选，示范第三方源）是
按本流程走完的实证：独立目录托管、独立 Ed25519 签名、自动校验
报告与人工核查结论在该目录 `REVIEW.md`，并已列入 `marks.json`
的 `reviewed[]`。它明确标注为示范（由官方仓库目录托管），
不冒充真实外部第三方；真实托管者把目录换到自己的 HTTPS 托管、
换自己的密钥与内容，流程完全相同。
