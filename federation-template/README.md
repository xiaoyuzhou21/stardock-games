# 联邦精选源模板 · 任何人可托管

星坞精选是**联邦式目录**：官方精选只是默认源，任何人都能托管自己的精选源，用户在星坞内粘贴源 URL 自由订阅/退订，订阅列表只存本机。官方只做**审核推荐与安全标记**（见仓库根 `marks.json`），不做唯一货架、不审核上架资格。

## 三步开自己的源

1. 复制本目录的 `catalog.json`，把源名、`publisher`、条目换成你的；`official` 必须为 `false`（冒充官方会被星坞标注「非官方精选目录」）。
2. 把 `.stardock` 包与图标放到任意**静态 HTTPS** 托管（GitHub Pages、自己的服务器、对象存储均可），`downloadURL`/`icon` 只接受 `https://`；每件必填真实 `size` 与 `sha256`，`permissions` 必须与包内 `manifest.json` 一致——校验不符星坞会拒绝安装。
3. 把你的 `catalog.json` URL 发给用户：星坞 → 精选 → 订阅源 → 粘贴 URL。添加时星坞会先展示源名、托管者、件数与权限面汇总，用户确认后才订阅。

## 可选：给目录签名（身份已验证标记）

```bash
node tools/sign-catalog.mjs keygen my-source-key.pem   # 生成 Ed25519 私钥（自己保管，勿入库）
node tools/sign-catalog.mjs sign catalog.json my-source-key.pem
node tools/sign-catalog.mjs verify catalog.json
```

签名后用户首次订阅会钉扎你的公钥（TOFU）；之后目录被篡改或公钥变更，星坞会强提示。「身份已验证」只证明还是同一个托管者，不代表内容安全。

## 申请官方审核推荐

源稳定运行后，先本地跑自动校验 `python3 tools/review-source.py <你的catalog URL> --fetch-packages` 过机器关，再到本仓库开「申请官方审核推荐」Issue。审核按公开清单核查（[docs/source-review.md](../docs/source-review.md)）：能运行、离线或降级明确、权限与行为一致、无数据外传/广告跳转、版权清楚；结论与日期公开写入 `marks.json`。未审核不等于危险，审核推荐不等于保证安全。已走完流程的示范源：[examples/third-party-source/](../examples/third-party-source/README.md)。

完整协议：主仓库 `docs/flagship-federation.md`。
