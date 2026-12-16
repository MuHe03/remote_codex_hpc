'use strict';
const fs=require('node:fs');
const {spawn,execFileSync}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const {sleep,clean}=require('./stack.cjs');

module.exports=async function browser(t) {
  const {dir,c}=t;
  execFileSync('python3',['-I','-B',__dirname+'/../trust.py',dir],{stdio:'ignore'});
  const home=dir+'/browser-home', profile=home+'/profile';
  const base='https://'+c.portalName+':8443';
  const chrome=spawn(process.env.BROWSER,['--headless','--disable-gpu','--disable-background-networking',
    '--disable-dev-shm-usage','--remote-debugging-port=0','--user-data-dir='+profile,
    '--host-resolver-rules=MAP '+c.portalName+' '+c.portalIP,'about:blank'],
    {env:{HOME:home,FONTCONFIG_FILE:process.env.FONTCONFIG_FILE,LD_LIBRARY_PATH:process.env.LD_LIBRARY_PATH,
      PATH:process.env.PATH},stdio:'ignore'});
  let ws,errors=0,id=0;
  const pending=new Map();
  async function until(fn) {
    for(let i=0;i<100;i++) {
      if(await fn()) return;
      await sleep(150);
    }
    throw Error('browser timeout');
  }
  async function send(method,params={},sessionId) {
    const n=++id;
    let timer;
    const p=new Promise((resolve,reject)=>{
      pending.set(n,resolve);
      timer=setTimeout(()=>reject(Error('CDP timeout')),10000);
    });
    try {
      ws.send(JSON.stringify({id:n,method,params,sessionId}));
      const r=await p;
      assert(!r.error);
      return r.result;
    } finally {
      clearTimeout(timer);
      pending.delete(n);
    }
  }
  const open=async width=>{
    const {browserContextId}=await send('Target.createBrowserContext');
    const {targetId}=await send('Target.createTarget',{browserContextId,url:'about:blank'});
    const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
    const page=(method,params)=>send(method,params,sessionId);
    const ev=async expression=>{
      const r=await page('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
      assert(!r.exceptionDetails);
      return r.result.value;
    };
    await page('Runtime.enable');
    await page('Network.enable');
    await page('Emulation.setDeviceMetricsOverride',{width,height:840,deviceScaleFactor:1,mobile:width<600});
    assert(!(await page('Page.navigate',{url:base+'/'})).errorText);
    await until(()=>ev('document.readyState==="complete" && !!document.querySelector("#password")'));
    assert.equal(await ev('innerWidth'),width);
    assert.equal((await page('Network.getCookies',{urls:[base+'/']})).cookies.length,0);
    await ev('document.querySelector("#password").value='+JSON.stringify(t.files('login-secret').toString())+
      ';document.querySelector("form").requestSubmit()');
    await until(()=>ev('document.querySelectorAll(".lib-card").length===50'));
    assert(await ev('document.querySelector(".lib-summary").innerText.includes("101")'));
    clean(await ev('document.documentElement.outerHTML'));
    const {cookies}=await page('Network.getCookies',{urls:[base+'/']});
    assert(cookies.length===1 && cookies[0].secure && cookies[0].httpOnly && cookies[0].domain===c.portalName);
    return {ev,cookie:cookies[0].value};
  };
  try {
    const file=profile+'/DevToolsActivePort';
    await until(()=>fs.existsSync(file));
    const [port,endpoint]=fs.readFileSync(file,'utf8').trim().split('\n');
    assert(/^\d+$/.test(port) && endpoint.startsWith('/devtools/browser/'));
    ws=new WebSocket('ws://127.0.0.1:'+port+endpoint);
    ws.onmessage=({data})=>{
      const m=JSON.parse(data);
      if(m.method==='Runtime.exceptionThrown') errors++;
      if(m.method==='Network.requestWillBeSent') {
        const {url}=m.params.request;
        if(!url.startsWith(base+'/') || /\/api\/(?!library)/.test(url)) errors++;
      }
      pending.get(m.id)?.(m);
    };
    await once(ws,'open');
    const mobile=await open(390), desktop=await open(1350);
    assert(mobile.cookie!==desktop.cookie);
    await desktop.ev('document.querySelector(".lib-card button[title=收藏]").click()');
    const favorite='!!document.querySelector(".lib-card button[title=取消收藏]")';
    await until(()=>desktop.ev(favorite));
    await mobile.ev('document.querySelector("button[title=刷新]").click()');
    await until(()=>mobile.ev(favorite));
    for(const {ev} of [mobile,desktop]) {
      await ev('document.querySelector(".lib-next").click()');
      await until(()=>ev('!!document.querySelector(".lib-prev")'));
      clean(await ev('document.documentElement.outerHTML'));
    }
    assert.equal(errors,0);
    console.log('PASS Chromium 390/1350, distinct contexts/cookies, favorite sync, next page, DOM clean, no external requests');
  } finally {
    ws?.close();
    if(chrome.exitCode===null && !chrome.signalCode) {
      const closed=once(chrome,'close');
      chrome.kill('SIGTERM');
      await closed;
    }
  }
};
