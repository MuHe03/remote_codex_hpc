'use strict';
const fs=require('node:fs'), {spawn}=require('node:child_process'), {once}=require('node:events');
const {setTimeout:wait}=require('node:timers/promises');
const assert=require('node:assert/strict');
module.exports=async function ui({root,base,other,thread}){
 const profile=root+'/chromium';
 const chrome=spawn(process.env.BROWSER,[
   '--headless','--disable-gpu','--disable-background-networking','--disable-dev-shm-usage',
   '--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'
 ],{stdio:'ignore'});
 let ws;
 try{
   for(let i=0;i<150&&!fs.existsSync(profile+'/DevToolsActivePort');i++)await wait(150);
   const port=fs.readFileSync(profile+'/DevToolsActivePort','utf8').split('\n')[0];
   const pages=await (await fetch('http://127.0.0.1:'+port+'/json/list')).json();
   ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
   const waiting=new Map();let seq=0,errors=0;
   ws.onmessage=({data})=>{
     const m=JSON.parse(data);
     if(m.method==='Runtime.exceptionThrown')errors++;
     if(m.id&&waiting.has(m.id)){waiting.get(m.id)(m);waiting.delete(m.id);}
   };
   await once(ws,'open');
   const send=async(method,params={})=>{
     const id=++seq;
     const pending=new Promise(resolve=>waiting.set(id,resolve));
     ws.send(JSON.stringify({id,method,params}));
     const r=await pending;
     if(r.error)throw Error('CDP '+method);
     return r.result;
   };
   const ev=async expression=>{
     const res=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
     if(res.exceptionDetails)throw Error('Browser evaluation failed '+expression.slice(0,60));
     return res.result.value;
   };
   const until=async expr=>{
     for(let i=0;i<75;i++){if(await ev(expr))return;await wait(120);}
     throw Error('Browser timeout '+expr.slice(0,80));
   };
   const size=async(w,h)=>send('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:1,mobile:w<700});
   await send('Page.enable');await send('Runtime.enable');await send('Network.enable');
   await send('Network.setBlockedURLs',{urls:['*jsdelivr.net*','*/vendor/dompurify-*','*/vendor/markdown-it-*']});
   const [name,value]=other.cookie.split('=');
   await send('Network.setCookie',{url:base,name,value,path:'/',httpOnly:true});
   await size(1350,850);
   await send('Page.navigate',{url:base+'/'});
   await until("document.querySelector('.lib-dialog')&&document.querySelector('#auth-gate.hidden')");
   await ev('window.q=s=>document.querySelector(s);window.many=s=>[...document.querySelectorAll(s)];true');
   await ev("q('.detail-actions .lib-launch').click()");
   await until("many('.lib-card').length===60");
   const capture=async n=>{
     const r=await send('Page.captureScreenshot',{format:'png'});
     fs.writeFileSync(root+'/'+n+'.png',Buffer.from(r.data,'base64'));
     console.log('snapshot',n,'width',await ev('innerWidth'),'overflow',await ev("q('.lib-dialog').scrollWidth-q('.lib-dialog').clientWidth"));
   };
   const click=selector=>ev('q('+JSON.stringify(selector)+').click()');
   const type=async(selector,text)=>ev('(()=>{const a=q('+JSON.stringify(selector)+');a.value='+JSON.stringify(text)+';a.dispatchEvent(new Event("input",{bubbles:true}));})()');
   await type('.lib-search input',thread);
   await until("many('.lib-card').length===1");
   await click('.lib-title');
   assert(await ev("many('.lib-source').length===2 && many('.lib-source').every(s=>s.textContent.includes('写入未知')&&s.textContent.includes('元数据')&&!s.textContent.includes('原始标题'))"));
   assert(await ev("q('.lib-card').textContent.includes('运行状态未知')"));
   await click('.lib-title');
   await type('.lib-search input','');
   await click('[title="site0 / p0 / zz-group"]');
   await until("many('.lib-card').length===1");
   await click('.lib-summary .lib-link');
   await click('[title="site0 / p0 / demo-project"]');
   await type('.lib-search input',thread);
   await until("many('.lib-card').length===1");
   await click('.lib-summary .lib-link');
   await click('.lib-manage');
   assert(await ev("['serverId','profileId','nodeId','projectId'].every(k=>q('.lib-form [name='+k+']').readOnly)"));
   await click('.lib-editor .lib-icon');
   console.log('PASS V1 browser two sources, both project memberships, read-only IDs, unknown writer and runtime');
   await click('.lib-more');
   await until("many('.lib-card').length===120");
   await click('.lib-title');
   await capture('desktop');
   await click('[aria-label="Archived"]');await until("many('.lib-card').length===1");
   await click('[aria-label="取消归档"]');await until("many('.lib-card').length===0");
   await click('[aria-label="Favorites"]');await until("many('.lib-card').length===1");
   await click('[aria-label="编辑名称及项目"]');
   await type('.lib-form [name="alias"]','Mobile alias');
   await click('.lib-form button[type="submit"]');
   await until("q('.lib-title strong')?.textContent==='Mobile alias'");
   await click('[aria-label="All Sessions"]');
   await type('.lib-search input','Mobile alias');
   await until("many('.lib-card').length===1");
   await type('.lib-search input','');
   const sid=await ev("many('.lib-id')[1].textContent");
   await type('.lib-search input',sid);await until("many('.lib-card').length===1");
   await type('.lib-search input','');
   await click('.lib-tree-row.depth-0 button[aria-expanded]');
   await until("many('.depth-2').length===6");
   await click('.lib-tree-row.depth-0 button[aria-expanded]');
   await click('.depth-2 button');await until("many('.lib-card').length===60");
   await click('.lib-summary .lib-link');
   await ev("q('.lib-bar select').selectedIndex=1;q('.lib-bar select').dispatchEvent(new Event('change'))");
   await until("q('.lib-summary .lib-link')!==null");
   await click('.lib-summary .lib-link');
   await size(390,844);
   await ev("document.documentElement.dataset.theme='dark-tech'");
   assert(await ev("getComputedStyle(q('.lib-filter')).display!=='none'"));
   await click('.lib-filter');await click('.lib-tree > .lib-branch');
   await click('.lib-manage');
   assert(await ev("q('.lib-editor').open&&q('.lib-form [name=profileId]').readOnly"));
   assert(await ev("q('.lib-form').checkValidity()"));
   await click('.lib-editor .lib-icon');
   await capture('mobile');
   for(const w of [320,375,390,430,768,1350]){
     await size(w,810);await wait(80);
     assert(await ev("['.lib-dialog','.lib-main','.lib-list','.lib-card','.lib-bar'].every(s=>q(s).scrollWidth<=q(s).clientWidth+1)"),'overflow '+w);
   }
   assert.equal(errors,0);
   console.log('PASS browser tabs, search by name + ID, unarchive, alias persistence, tree selection, dark, widths 320-1350; runtime_errors',errors);
   await ev("q('.lib-dialog').close()");
   await until("!q('.lib-dialog').open");
   if(process.env.SCREEN_DIR)for (const n of ['mobile','desktop'])fs.copyFileSync(root+'/'+n+'.png',process.env.SCREEN_DIR+'/'+n+'.png');
 } finally{if(ws)ws.close();chrome.kill('SIGTERM');}
};
