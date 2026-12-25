#!/usr/bin/env node
// 旗舰 10 件自测（静态层，零依赖）：构成/版本/原生层/脚本语法/权限面。
// 运行时行为（点击/分享/常亮）由发布前无头浏览器逐件实测，见主仓库
// docs/flagship-federation.md「自测证据」。
import {readFileSync} from 'node:fs';
import {inflateRawSync} from 'node:zlib';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';

const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
function unzip(buf){ // 最小 ZIP 读取（stored/deflate）
  const files={};let i=0;
  while(i<buf.length-4&&buf.readUInt32LE(i)===0x04034b50){
    const method=buf.readUInt16LE(i+8),csize=buf.readUInt32LE(i+18);
    const nlen=buf.readUInt16LE(i+26),elen=buf.readUInt16LE(i+28);
    const name=buf.toString('utf8',i+30,i+30+nlen);
    const start=i+30+nlen+elen,data=buf.subarray(start,start+csize);
    files[name]=method===8?inflateRawSync(data):Buffer.from(data);
    i=start+csize;
  }
  return files;
}
const catalog=JSON.parse(readFileSync(join(ROOT,'catalog.json'),'utf8'));
const flag=catalog.apps.filter(a=>a.flagship).sort((x,y)=>x.flagship.rank-y.flagship.rank);
let fail=0;
const check=(ok,msg)=>{console.log((ok?'  ✓ ':'  ✗ ')+msg);if(!ok)fail++;};
check(flag.length===10,'旗舰恰好 10 件');
check(flag.filter(a=>a.flagship.category==='party').length===5,'多人派对 5');
check(flag.filter(a=>a.flagship.category==='tool').length===3,'高频工具 3');
check(flag.filter(a=>a.flagship.category==='native').length===2,'原生能力展示 2');
for(const a of flag){
  console.log(`#${a.flagship.rank} ${a.name} (${a.slug} v${a.version})`);
  const files=unzip(readFileSync(join(ROOT,'packages',a.slug+'.stardock')));
  const m=JSON.parse(files['manifest.json'].toString('utf8'));
  const html=files[m.entry||'index.html'].toString('utf8');
  check(m.version===a.version,'manifest 版本与 catalog 一致');
  check(JSON.stringify([...m.permissions].sort())===JSON.stringify([...a.permissions].sort()),'权限与 catalog 一致');
  check(!m.permissions.includes('network'),'无 network 权限');
  check(html.includes('viewport-fit=cover')&&html.includes('safe-area'),'安全区适配');
  if(a.slug==='star-capability'){
    check(html.includes('window.StarDock')&&html.includes('capabilities()'),'原生能力探测内置');
    check(['haptics','keepAwake','share','device','openExternal'].every(k=>html.includes(k)),'五项原生能力全覆盖');
  }else{
    check(html.includes('sd-flagship-layer'),'原生增强层已注入');
    check(html.includes('sd-flag-dock'),'常亮/分享 dock');
  }
  const scripts=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(x=>x[1]);
  let syntaxOk=true;
  for(const s of scripts){try{new Function(s);}catch(e){syntaxOk=false;console.log('    脚本语法错误:',e.message);}}
  check(syntaxOk&&scripts.length>0,`内联脚本语法通过（${scripts.length} 段）`);
}
console.log(fail?`\n自测失败 ${fail} 项`:'\n旗舰自测全部通过（10/10）');
process.exit(fail?1:0);
