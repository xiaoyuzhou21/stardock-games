/* StarDock flagship native layer v1 — injected by tools/build-flagship.py.
   Adds native haptics on primary actions, an optional keep-awake toggle and
   system share, all capability-probed with honest fallback. No network. */
(function(){
'use strict';
var CFG=__CONFIG__;
var SD=window.StarDock||null;
var EN=(navigator.language||'').toLowerCase().indexOf('en')===0;
function caps(){try{return (SD&&SD.capabilities)?SD.capabilities()||{}:{}}catch(e){return{}}}
function haptic(style){try{if(SD&&caps().haptics)SD.haptics(style);}catch(e){}}
document.addEventListener('click',function(ev){
  var t=ev.target.closest?ev.target.closest('button'):null;if(!t)return;
  if(t.closest('#sd-flag-dock'))return;
  if(CFG.success&&t.matches(CFG.success))haptic('success');
  else if(CFG.primary&&t.matches(CFG.primary))haptic('light');
},true);
function summary(){
  var parts=[];
  (CFG.summary||[]).forEach(function(sel){
    var el=document.querySelector(sel);
    if(el&&el.textContent.trim())parts.push(el.textContent.trim().replace(/\s+/g,' '));
  });
  return parts.join(' · ');
}
async function share(){
  var text=CFG.shareText+(summary()?'\n'+summary():'');
  var payload={title:CFG.title,text:text,url:'https://xiaoyuzhou21.github.io/stardock-games/'};
  var ok=false;
  try{if(SD&&caps().share)ok=await SD.share(payload);
      else if(navigator.share){await navigator.share(payload);ok=true;}}catch(e){}
  if(!ok){try{await navigator.clipboard.writeText(text+' '+payload.url);ok=true;flash(EN?'Copied ✓':'已复制 ✓');}catch(e){}}
  if(ok)haptic('success');
  return ok;
}
var awake=false;
async function setAwake(on,btn){
  if(!SD||!caps().keepAwake){flash(EN?'Keep-awake unsupported here':'本平台不支持常亮');return;}
  var ok=false;try{ok=await SD.keepAwake(on);}catch(e){}
  awake=!!(ok&&on);
  try{localStorage.setItem('sd-flag-awake:'+CFG.slug,awake?'1':'0');}catch(e){}
  if(btn){btn.classList.toggle('on',awake);btn.setAttribute('aria-pressed',awake?'true':'false');}
  flash(awake?(EN?'Screen will stay on':'屏幕常亮已开'):(EN?'Keep-awake off':'常亮已关'));
  haptic(awake?'success':'light');
}
var toast=null;
function flash(msg){
  if(!toast){toast=document.createElement('div');toast.id='sd-flag-toast';
    toast.setAttribute('aria-live','polite');
    toast.style.cssText='position:fixed;left:50%;bottom:calc(76px + env(safe-area-inset-bottom));transform:translateX(-50%);z-index:99999;background:rgba(10,28,52,.92);color:#fff;border:1px solid rgba(255,255,255,.4);border-radius:999px;padding:9px 16px;font-size:13px;pointer-events:none;transition:opacity .25s';
    document.body.appendChild(toast);}
  toast.textContent=msg;toast.style.opacity='1';
  clearTimeout(flash._t);flash._t=setTimeout(function(){toast.style.opacity='0';},1800);
}
function mount(){
  if(document.getElementById('sd-flag-dock'))return;
  var dock=document.createElement('div');dock.id='sd-flag-dock';
  dock.style.cssText='position:fixed;right:calc(12px + env(safe-area-inset-right));bottom:calc(12px + env(safe-area-inset-bottom));z-index:99998;display:flex;gap:8px';
  var btnCss='font:600 13px -apple-system,"PingFang SC",sans-serif;color:#fff;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.42);border-radius:999px;padding:9px 14px;cursor:pointer;backdrop-filter:blur(14px) saturate(1.6);box-shadow:0 8px 24px rgba(0,0,0,.3)';
  if(CFG.keepAwake){
    var ab=document.createElement('button');ab.type='button';ab.style.cssText=btnCss;
    ab.textContent='☀ '+(EN?'Keep on':'常亮');ab.setAttribute('aria-pressed','false');
    ab.onclick=function(){setAwake(!awake,ab);};
    dock.appendChild(ab);
    var was=false;try{was=localStorage.getItem('sd-flag-awake:'+CFG.slug)==='1';}catch(e){}
    if(was)setAwake(true,ab);
  }
  var sb=document.createElement('button');sb.type='button';sb.style.cssText=btnCss;
  sb.textContent='↗ '+(EN?'Share':'分享');
  sb.onclick=share;
  dock.appendChild(sb);
  document.body.appendChild(dock);
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',mount);
else mount();
})();
