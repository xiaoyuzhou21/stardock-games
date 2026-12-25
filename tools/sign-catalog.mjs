#!/usr/bin/env node
// 联邦目录签名工具：Ed25519 对规范化 catalog JSON 签名。
// 规范化 = 递归键排序的 JSON.stringify，排除顶层 signature 字段本身。
// 用法:
//   node tools/sign-catalog.mjs keygen <私钥文件.pem>
//   node tools/sign-catalog.mjs sign <catalog.json> <私钥文件.pem>
//   node tools/sign-catalog.mjs verify <catalog.json>
// 私钥由托管者自己保管，绝不提交进任何仓库。
import {generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';
import {readFileSync, writeFileSync, existsSync} from 'node:fs';

export function canonical(obj){
  if(obj===null||typeof obj!=='object')return JSON.stringify(obj);
  if(Array.isArray(obj))return '['+obj.map(canonical).join(',')+']';
  return '{'+Object.keys(obj).sort().map(k=>JSON.stringify(k)+':'+canonical(obj[k])).join(',')+'}';
}
export function catalogBytes(catalog){
  const {signature, ...rest}=catalog;
  return Buffer.from(canonical(rest),'utf8');
}
const [cmd,a,b]=process.argv.slice(2);
if(cmd==='keygen'){
  if(!a||existsSync(a)){console.error('用法: keygen <新私钥文件.pem>（文件须不存在）');process.exit(1);}
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  writeFileSync(a,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  console.log('私钥已写入 '+a+'（自己保管，勿入库）');
  console.log('公钥(SPKI base64): '+publicKey.export({type:'spki',format:'der'}).toString('base64'));
}else if(cmd==='sign'){
  const catalog=JSON.parse(readFileSync(a,'utf8'));
  const key=createPrivateKey(readFileSync(b,'utf8'));
  const pub=createPublicKey(key).export({type:'spki',format:'der'}).toString('base64');
  const value=sign(null,catalogBytes(catalog),key).toString('base64');
  catalog.signature={alg:'Ed25519',publicKey:pub,value,signedAt:new Date().toISOString()};
  writeFileSync(a,JSON.stringify(catalog,null,1)+'\n');
  console.log('已签名 '+a+' 公钥 '+pub.slice(0,24)+'…');
}else if(cmd==='verify'){
  const catalog=JSON.parse(readFileSync(a,'utf8'));
  const s=catalog.signature;
  if(!s||s.alg!=='Ed25519'){console.error('无 Ed25519 签名');process.exit(1);}
  const pub=createPublicKey({key:Buffer.from(s.publicKey,'base64'),format:'der',type:'spki'});
  const ok=verify(null,catalogBytes(catalog),pub,Buffer.from(s.value,'base64'));
  console.log(ok?'签名有效 ✓ 公钥 '+s.publicKey.slice(0,24)+'…':'签名无效 ✗');
  process.exit(ok?0:1);
}else{
  console.error('用法: sign-catalog.mjs keygen|sign|verify …');process.exit(1);
}
