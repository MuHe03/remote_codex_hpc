'use strict';
const fs=require('node:fs');
const {spawn,execFileSync}=require('node:child_process');
const {once}=require('node:events');
const {setTimeout:pause}=require('node:timers/promises');
const assert=require('node:assert/strict');

module.exports=async function smoke(root,c,password) {
  execFileSync('python3',['-I','-B',__dirname+'/trust.py',root],{stdio:['ignore','ignore','inherit']});
  const home=root+'/browser-home', profile=home+'/profile';
  const base='https://'+c.portalName+':8443';
  const chrome=spawn(process.env.BROWSER,['--headless','--disable-gpu','--disable-background-networking',
    '--disable-dev-shm-usage','--remote-debugging-port=0','--user-data-dir='+profile,
    '--host-resolver-rules=MAP '+c.portalName+' '+c.portalIP,'about:blank'],
    {env:{HOME:home,FONTCONFIG_FILE:process.env.FONTCONFIG_FILE,LD_LIBRARY_PATH:process.env.LD_LIBRARY_PATH,PATH:process.env.PATH},stdio:'ignore'});
  let ws;
  async function until(fn) {
    for(let i=0;i<100;i++) {
      if(await fn()) return;
      await pause(125);
    }
    throw Error('timeout');
  }
  try {
    const file=profile+'/DevToolsActivePort';
    await until(()=>fs.existsSync(file));
    const port=Number(fs.readFileSync(file,'utf8').split('\n')[0]);
    const pages=await (await fetch('http://127.0.0.1:'+port+'/json/list')).json();
    ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
    const pending=new Map();
    let serial=0, errors=0;
    ws.onmessage=({data})=>{
      const m=JSON.parse(data);
      if(m.method==='Runtime.exceptionThrown') errors++;
      if(m.method==='Network.requestWillBeSent' && !m.params.request.url.startsWith(base+'/')) errors++;
      if(m.id && pending.has(m.id)) {
        pending.get(m.id)(m);
        pending.delete(m.id);
      }
    };
    await once(ws,'open');
    const send=async(method,params={})=>{
      const id=++serial;
      let timeout;
      const result=new Promise((resolve,reject)=>{
        pending.set(id,resolve);
        timeout=setTimeout(()=>reject(Error('CDP timeout')),8000);
      });
      ws.send(JSON.stringify({id,method,params}));
      try { return (await result).result; } finally {clearTimeout(timeout);}
    };
    const ev=async expression=>(await send('Runtime.evaluate',{expression,returnByValue:true})).result.value;
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Emulation.setDeviceMetricsOverride',{width:390,height:840,deviceScaleFactor:1,mobile:true});
    const nav=await send('Page.navigate',{url:base+'/'});
    assert(!nav.errorText);
    await until(()=>ev('!!document.querySelector("#password") && document.readyState==="complete"'));
    await ev('document.querySelector("#password").value='+JSON.stringify(password)+';document.querySelector("form").requestSubmit()');
    await until(()=>ev('document.querySelectorAll(".lib-card").length===50'));
    assert(await ev('document.querySelector(".lib-summary").innerText.includes("101")'));
    await ev('document.querySelector(".lib-next").click()');
    await until(()=>ev('!!document.querySelector(".lib-prev")'));
    assert.equal(errors,0);
    console.log('PASS Chromium HTTPS, local-only requests, login, 390px, 50/101 and next page');
  } finally {
    ws?.close();
    if(chrome.exitCode===null && !chrome.signalCode) {
      const closed=once(chrome,'close');
      chrome.kill('SIGTERM');
      await closed;
    }
  }
};
