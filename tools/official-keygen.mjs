#!/usr/bin/env node
// 官方密钥仪式（只由作者本人在自己设备上运行；私钥绝不入仓、绝不发给任何人/代理）。
// 用法: node tools/official-keygen.mjs <仓库外的私钥保存路径.pem>
// 例:   node tools/official-keygen.mjs ~/stardock-official-key.pem
// 做三件事: 1) 生成 Ed25519 密钥对，私钥以 0600 写入指定路径（拒绝写进 git 仓库内）
//           2) 打印可直接提交的 keys/official.pub.json 内容（只有公钥）
//           3) 打印后续步骤（备份、GitHub Secrets、客户端常量）
// 私钥内容不会打印到终端。
import {generateKeyPairSync} from 'node:crypto';
import {writeFileSync, existsSync} from 'node:fs';
import {resolve, dirname, sep} from 'node:path';
import {createHash} from 'node:crypto';

const target = process.argv[2];
if (!target) { console.error('用法: official-keygen.mjs <仓库外私钥路径.pem>'); process.exit(1); }
const abs = resolve(target.replace(/^~/, process.env.HOME || '~'));
// 拒绝写进任何 git 工作区：向上找 .git
let dir = dirname(abs), inRepo = false;
while (true) {
  if (existsSync(dir + sep + '.git')) { inRepo = true; break; }
  const parent = dirname(dir);
  if (parent === dir) break;
  dir = parent;
}
if (inRepo) { console.error('拒绝：私钥路径在 git 仓库内（' + abs + '），请选仓库外路径'); process.exit(1); }
if (existsSync(abs)) { console.error('拒绝：文件已存在，不覆盖已有私钥'); process.exit(1); }

const {privateKey, publicKey} = generateKeyPairSync('ed25519');
writeFileSync(abs, privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
const spki = publicKey.export({type: 'spki', format: 'der'});
const pub = spki.toString('base64');
const fp = createHash('sha256').update(spki).digest('hex');
const registry = {
  formatVersion: 1, name: '星坞官方签名公钥登记', alg: 'Ed25519', status: 'active',
  publicKey: pub, fingerprintSha256: fp, createdAt: new Date().toISOString(),
  notes: '官方私钥由作者本人保管，绝不入仓。CI 用 GitHub Secrets 签名；客户端内置此公钥强制验签。轮换见 docs/official-signing.md。',
  history: [],
};
console.log('✅ 私钥已写入 ' + abs + '（0600）。内容未打印，请立即按下面步骤备份。\n');
console.log('① 把下面整段存为 stardock-games 仓库 keys/official.pub.json 并提交（只有公钥，可公开）：\n');
console.log(JSON.stringify(registry, null, 1));
console.log('\n② 私钥备份：存入密码管理器（如 iCloud 钥匙串/1Password 的安全备注），');
console.log('   再离线备份一份（加密 U 盘或纸质密封）。丢了只能轮换公钥并随新版 App 下发。');
console.log('③ GitHub Secrets：stardock-games 仓库 Settings → Secrets and variables → Actions，');
console.log('   新建 STARDOCK_OFFICIAL_SIGNING_KEY，值 = 私钥文件全文（PEM）。之后 CI 自动签名。');
console.log('④ 客户端常量：把公钥填入 htmlshell-ios 三端 catalog.html 的 OFFICIAL_PUBLIC_KEY，');
console.log('   随下一版发布；旧版客户端对已签名目录仍可正常验签（TOFU 路径）。');
console.log('⑤ 本机私钥文件在完成②③后可删除，只留密码管理器与离线备份两份。');
console.log('\n公钥指纹 sha256:' + fp);
