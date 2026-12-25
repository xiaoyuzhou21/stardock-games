# 星尘工坊精选（示范第三方源）

联邦生态的首个示范第三方源：**独立目录、独立签名、走完官方审核
流程**并列入 `marks.json` 审核推荐。它由官方仓库的一个独立目录
托管、明确标注「示范」，不冒充真实外部第三方——真实托管者把这套
目录搬到自己的 HTTPS 托管（GitHub Pages/服务器/对象存储）、换上
自己的内容与密钥，流程完全相同。

订阅地址（星坞 → 精选 → 订阅源粘贴）：

```
https://raw.githubusercontent.com/xiaoyuzhou21/stardock-games/main/examples/third-party-source/catalog.json
```

## 这个源示范了什么

- `catalog.json`：`official: false`、publisher 声明、每件
  https 直链 + 真实 `size`/`sha256`、权限与包内 manifest 一致。
- 目录 Ed25519 签名：用户首次订阅钉扎公钥（TOFU），得
  「🔒 身份已验证」标记。**示范密钥为一次性生成、签名后私钥
  已销毁**，所以本示范源内容冻结不再更新；真实托管者必须长期
  保管自己的私钥（丢了就换公钥、用户端会强提示）。
- 两件内容包源码在 `src/<slug>/`（manifest/index.html/icon），
  打包为 `packages/<slug>.stardock`，图标在 `icons/`。
- 审核实证：自动校验 + 人工清单结论见 [`REVIEW.md`](REVIEW.md)，
  流程见 [`docs/source-review.md`](../../docs/source-review.md)。

## 照着开自己的源

1. 复制 `federation-template/` 或本目录结构，换源名/publisher/内容。
2. `node tools/sign-catalog.mjs keygen <仓库外路径.pem>` 生成密钥，
   私钥自己保管绝不入仓；`sign` 签名、`verify` 自检。
3. 本地跑 `python3 tools/review-source.py <你的catalog路径或URL> --fetch-packages`
   先过机器关，再开 Issue 申请审核推荐。
