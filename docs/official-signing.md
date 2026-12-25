# 官方签名：密钥保管与 CI 签名

官方 `catalog.json` 与安全标记 `marks.json` 用 Ed25519 签名，证明
「这份目录/标记确实出自官方、未被镜像或中间人篡改」。签名格式与
第三方源相同：对规范化 JSON（递归键排序、排除 `signature` 本身）
签名，`signature: {alg, publicKey(SPKI base64), value, signedAt}`。

## 信任锚（公钥入仓）

- 公钥登记：本仓库 [`keys/official.pub.json`](../keys/official.pub.json)。
- 客户端内置同一公钥：主仓库三端精选页 `OFFICIAL_PUBLIC_KEY` 常量。
- 两处必须一致；CI 校验签名公钥与登记公钥相同，不一致即失败。
- 当前状态：`pending-custody`——官方私钥尚未由作者生成保管，
  官方目录/标记暂未签名，客户端如实标注过渡期警告。**私钥绝不
  入仓、绝不由代理生成保管、绝不明文出现在聊天/日志里。**

## 作者保管流程（一次性，约 5 分钟）

在自己电脑上（需要 Node.js；没有电脑时可用任意可信终端环境，
但私钥生成后必须只进自己的密码管理器）：

```bash
git clone https://github.com/xiaoyuzhou21/stardock-games
cd stardock-games
node tools/official-keygen.mjs ~/stardock-official-key.pem
```

脚本拒绝把私钥写进 git 仓库内、拒绝覆盖已有文件、不打印私钥。
然后按脚本输出依次做：

1. 把打印的登记 JSON 存为 `keys/official.pub.json` 提交推送
   （只有公钥，可公开；指纹可另行公布供核对）。
2. 私钥全文存入密码管理器安全备注，再离线备份一份
   （加密 U 盘或纸质密封存放）。两份备份缺一不可：
   私钥丢失 = 只能轮换公钥并随新版 App 下发，期间官方目录
   回到未签名过渡状态。
3. GitHub 仓库 Settings → Secrets and variables → Actions
   新建 `STARDOCK_OFFICIAL_SIGNING_KEY`，值 = 私钥 PEM 全文。
   Secrets 只供本仓库 Actions 读取，不回显、不进日志
   （签名工具从环境变量读取，不落盘、不打印）。
4. 把公钥填入主仓库三端 `catalog.html` 的
   `OFFICIAL_PUBLIC_KEY`，随下一版发布。旧版客户端仍可经
   TOFU 路径验签已签名目录，不会中断。
5. 删除本机私钥文件，只保留密码管理器 + 离线备份。

## CI 签名（Secrets 方案）

`.github/workflows/sign-official.yml`：

- 触发：手动 `workflow_dispatch`，或 `catalog.json` /
  `marks.json` / `keys/official.pub.json` 推送到 main。
- 若 Secret 未配置：打印警告并以成功退出（过渡期不把 CI 弄红，
  也不假装签了名）。
- 若已配置：用 `tools/sign-catalog.mjs sign-env` 从环境变量
  读取私钥，给两份文件签名 → 用登记公钥验签 → 有变化才以
  `github-actions[bot]` 提交回 main（`[skip ci]` 防循环）。
- 验签公钥与 `keys/official.pub.json` 不一致时 CI 失败，
  防止误用别的私钥签名。

日常改 catalog/marks 后无需手动签名：推送即自动重签。
手动本地签名（应急）：

```bash
node tools/sign-catalog.mjs sign catalog.json ~/stardock-official-key.pem
node tools/sign-catalog.mjs sign marks.json ~/stardock-official-key.pem
node tools/sign-catalog.mjs verify catalog.json
```

## 客户端验签分级（摘要）

完整分级见主仓库 `docs/federation-signing.md`。要点：官方目录/
标记签名无效或公钥与内置不一致 → **强制拦截**（目录不可导入、
标记不采信）；已内置公钥但目录未签名 → 强制拦截（防降级）；
公钥尚未内置的过渡期 → 警告但可用，如实标注；设备不支持
Ed25519 验签 → 警告但可用，不假装已验证。

## 轮换与撤销

- 计划轮换：生成新密钥对 → 登记文件 `history` 追加旧公钥与
  失效日期、`publicKey` 换新 → 更新 Secret → 新公钥随新版
  App 下发。轮换窗口内旧版客户端会把新签名判为公钥不一致
  并拦截官方目录，故轮换必须与 App 发版同步，并在发行说明
  中明示；非紧急不轮换。
- 私钥疑似泄露：立即按轮换处理，并在 `marks.json` 与仓库
  公告中声明旧指纹作废；已泄露私钥签出的目录在新版客户端
  一律拦截。
