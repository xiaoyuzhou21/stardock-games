#!/usr/bin/env node
// 折星数独自测（零依赖）：唯一解生成/难度挖空/每日种子/包与 catalog 一致性/
// 单文件零外链/安全区/深浅色/减动效/脚本语法。
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import vm from 'node:vm';

const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
let fail=0;
const check=(ok,msg)=>{console.log((ok?'  ✓ ':'  ✗ ')+msg);if(!ok)fail++;};

const html=readFileSync(join(ROOT,'sources/star-sudoku/index.html'),'utf8');
check(html.includes('lang="zh-CN"'),'中文默认');
check(!/https?:\/\//.test(html),'单文件零外链');
check(html.includes('viewport-fit=cover')&&html.includes('safe-area'),'安全区适配');
check(html.includes('prefers-color-scheme'),'深浅色适配');
check(html.includes('prefers-reduced-motion'),'减动效适配');
check(html.includes('backdrop-filter'),'液态玻璃');

const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];
const ctx={console};vm.createContext(ctx);vm.runInContext(script,ctx);
const S=ctx.__starSudoku;
check(!!S,'纯逻辑层可无 DOM 加载');
function validSolution(g){
  for(let i=0;i<9;i++){
    const row=new Set(),col=new Set(),box=new Set();
    for(let k=0;k<9;k++){
      row.add(g[i*9+k]);col.add(g[k*9+i]);
      box.add(g[(Math.floor(i/3)*3+Math.floor(k/3))*9+(i%3)*3+k%3]);}
    if(row.size!==9||col.size!==9||box.size!==9)return false;}
  return g.every(v=>v>=1&&v<=9);}
for(const diff of ['easy','medium','hard']){
  for(const seed of [1,42,20261226]){
    const t0=Date.now(),g=S.generate(seed,diff),ms=Date.now()-t0;
    check(validSolution(g.solution),`${diff} seed=${seed} 解合法`);
    check(g.puzzle.every((v,i)=>v===0||v===g.solution[i]),`${diff} seed=${seed} 题面与解一致`);
    check(S.countSolutions(g.puzzle,2)===1,`${diff} seed=${seed} 唯一解`);
    check(g.removed>=S.REMOVALS[diff]-6,`${diff} seed=${seed} 挖空 ${g.removed}/${S.REMOVALS[diff]}`);
    check(ms<3000,`${diff} seed=${seed} 生成 ${ms}ms < 3000ms`);}}
const d1=S.dailySeed(new Date(2026,11,26)),d2=S.dailySeed(new Date(2026,11,26)),
      d3=S.dailySeed(new Date(2026,11,27));
check(d1===d2&&d1!==d3,'每日种子同日一致、异日不同');
check(JSON.stringify(S.generate(d1,'medium').puzzle)===
      JSON.stringify(S.generate(d2,'medium').puzzle),'每日题可复现');

// 包与 catalog 一致性
function unzip(buf){const files={};let i=0;
  while(i<buf.length-4&&buf.readUInt32LE(i)===0x04034b50){
    const method=buf.readUInt16LE(i+8),csize=buf.readUInt32LE(i+18);
    const nlen=buf.readUInt16LE(i+26),elen=buf.readUInt16LE(i+28);
    const name=buf.toString('utf8',i+30,i+30+nlen);
    const start=i+30+nlen+elen,data=buf.subarray(start,start+csize);
    files[name]=method===8?inflateRawSync(data):Buffer.from(data);
    i=start+csize;}
  return files;}
const catalog=JSON.parse(readFileSync(join(ROOT,'catalog.json'),'utf8'));
const entry=catalog.apps.find(a=>a.slug==='star-sudoku');
check(!!entry,'catalog 已登记 star-sudoku');
const pkg=readFileSync(join(ROOT,'packages/star-sudoku.stardock'));
check(entry&&entry.size===pkg.length,'catalog size 与包一致');
check(entry&&entry.sha256===createHash('sha256').update(pkg).digest('hex'),'catalog sha256 与包一致');
check(entry&&entry.provenance&&entry.provenance.officialSource===
  'https://github.com/xiaoyuzhou21/stardock-games','provenance 官方源');
check(entry&&!entry.flagship,'旗舰级精选不占旗舰 10 席位');
const files=unzip(pkg);
check(files['index.html'].toString('utf8')===html,'包内 index.html 与源码一致');
const m=JSON.parse(files['manifest.json'].toString('utf8'));
check(m.version===entry.version&&JSON.stringify(m.permissions)==='["storage"]',
  'manifest 版本/权限（仅 storage）');
check(m.provenance&&m.provenance.author==='xiaoyuzhou21','manifest provenance');

console.log(fail?`\n折星数独自测失败 ${fail} 项`:'\n折星数独自测全部通过');
process.exit(fail?1:0);
