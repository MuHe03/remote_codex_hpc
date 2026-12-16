'use strict';
const fs=require('node:fs'), {spawn}=require('node:child_process'), {once}=require('node:events');
const {setTimeout:wait}=require('node:timers/promises');
const assert=require('node:assert/strict');
module.exports=async function ui({root,base,other,lab,delta,prefix="",total=101,inspect}){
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
   const waiting=new Map();let seq=0,errors=0,forbidden=0;
   ws.onmessage=({data})=>{
     const m=JSON.parse(data);
     if(m.method==='Runtime.exceptionThrown')errors++;
     if(m.method==="Network.requestWillBeSent"&&/\/api\/(sessions\/|agent\/|transcript|files)/.test(m.params.request.url))forbidden++;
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
     for(let i=0;i<180;i++){if(await ev(expr))return;await wait(120);}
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
   await until("many('.lib-card').length===50");
   const click=s=>ev('q('+JSON.stringify(s)+').click()');
   const input=(s,v)=>ev('(()=>{const x=q('+JSON.stringify(s)+');x.value='+JSON.stringify(v)+';x.dispatchEvent(new Event("input",{bubbles:true}));})()');
   const capture=async name=>{
    await wait(200);
    const r=await send('Page.captureScreenshot',{format:'png'});
    fs.writeFileSync(require('../paths.cjs').output()+'/'+prefix+name+'.png',Buffer.from(r.data,'base64'));
    inspect?.(Buffer.from(await ev("q('.lib-dialog').innerText")));
   };
   assert.equal(await ev("Number(q('[aria-label=\"All Sessions\"] span').textContent)"),total);
   await click('.lib-tree-row.depth-0 [aria-expanded]');await until("many('.depth-2').length===0");
   await click('.lib-tree-row.depth-0 [aria-expanded]');await until("many('.depth-2').length>0");
   await click('.lib-next');await until("q('.lib-prev')!==null");
   const anchor=await ev("q('.lib-title').dataset.focusId");
   if(delta){
    await delta();
    await ev("document.dispatchEvent(new Event('visibilitychange'))");
    await until("q('.lib-alert').textContent.includes('位置')");
    assert.equal(await ev("q('.lib-title').dataset.focusId"),anchor);
   }
   await click('.lib-title');await until("q('.lib-source')!==null");
   assert(await ev("q('.lib-source').textContent.includes('写入未知')"));
   await capture('desktop');
   const label='Synthetic focus';
   await click('[aria-label="收藏"]');
   await until("q('[aria-label=\"取消收藏\"]')!==null");
   assert((await lab.api({view:'detail',id:anchor})).item.favorite);
   await click('[aria-label="编辑名称及项目"]');
   for(const [k,v] of Object.entries({alias:label,projectId:'manual',projectName:'Notes'}))await input('.lib-form [name='+k+']',v);
   await click('.lib-form button[type=submit]');
   await until("q('.lib-title strong')?.textContent==='Synthetic focus'");
   await input('.lib-search input',label);
   await until("many('.lib-card').length===1");
   await click('[aria-label="归档"]');await until("many('.lib-card').length===0");
   await click('[aria-label="Archived"]');await until("many('.lib-card').length===1");
   await click('[aria-label="取消归档"]');await until("many('.lib-card').length===0");
   await click('[aria-label="Favorites"]');await until("many('.lib-card').length===1");
   const d=await lab.api({view:'detail',id:anchor});
   assert.equal(d.item.projectId,'manual');
   await lab.api({}, {action:'favorite',id:anchor,value:false,revision:d.revision});
   await ev("document.dispatchEvent(new Event('visibilitychange'))");
   await until("many('.lib-card').length===0");
   await click('[aria-label="All Sessions"]');await until("many('.lib-card').length===1");
   await input('.lib-search input','');
   await until("many('.lib-card').length===50");
   await size(390,844);await ev("document.documentElement.dataset.theme='dark-tech'");
   await click('.lib-title');await until("q('.lib-source')!==null");
   await capture('mobile');
   await click('.lib-filter');await capture('tree');await click('.lib-dismiss');
   for(const w of [320,375,390,430,768,1024,1350,1440]){
    await size(w,820);await wait(90);
    assert(await ev("['.lib-dialog','.lib-bar','.lib-list','.lib-card','.lib-summary'].every(s=>q(s).scrollWidth<=q(s).clientWidth+1)"),'overflow '+w);
   }
   assert.equal(errors,0);assert.equal(forbidden,0);
   console.log('PASS Chromium 320 375 390 430 768 1024 1350 1440 dark tree pagination anchor delta details search archive alias project favorite cross-client zero content calls');
 }finally{ws?.close();chrome.kill('SIGTERM');}
};
