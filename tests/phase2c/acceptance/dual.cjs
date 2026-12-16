'use strict';
const {assert,main,Suite,wait,base,scan,emit,now,round}=require('./suite.cjs');
const {roots}=require('./multi.cjs'),{seed}=require('./privacy.cjs');
const fs=require('fs'),{spawn}=require('child_process'),{once}=require('events');
main(async()=>{
 const [t,u]=roots([['demo','home','g1'],['demo','home','g2']]);
 t.write(1,'project',null);for(let i=2;i<=101;i++)t.write(i);seed(t);
 const s=new Suite(t),lab=s.lab;
 let chrome,ws,pending=new Map(),seq=0,errors=0,forbidden=0;
 const profile=fs.mkdtempSync('/tmp/dual-');
 const send=(method,params={},sessionId)=>{
  const id=++seq;const p=new Promise(ok=>pending.set(id,ok));
  ws.send(JSON.stringify({id,method,params,sessionId}));
  return p.then(m=>{if(m.error)throw Error('CDP');return m.result;});
 };
 async function client(width,cookie){
  const {browserContextId}=await send('Target.createBrowserContext');
  const {targetId}=await send('Target.createTarget',{url:'about:blank',browserContextId});
  const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
  const cmd=(method,p)=>send(method,p,sessionId);
  const ev=async expression=>{
    const r=await cmd('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
    if(r.exceptionDetails)throw Error('DOM');
    return r.result.value;
  };
  async function until(expr){
   for(let i=0;i<160;i++){if(await ev(expr))return;await wait(130);}
   emit('timeout',{width,expr});throw Error('timeout');
  }
  const click=sel=>ev('q('+JSON.stringify(sel)+').click()');
  const action=name=>click('.lib-dialog [aria-label="'+name+'"]');
  const input=(sel,val)=>ev('(()=>{const x=q('+JSON.stringify(sel)+');x.value='+JSON.stringify(val)+';x.dispatchEvent(new Event("input",{bubbles:true}))})()');
  const capture=async()=>{
   await wait(250);
   scan(await ev('document.documentElement.outerHTML'),'DOM');
   const r=await cmd('Page.captureScreenshot',{format:'png'});
   fs.writeFileSync(require('../paths.cjs').output()+'/dual-'+width+'.png',Buffer.from(r.data,'base64'));
  };
  await cmd('Page.enable');await cmd('Runtime.enable');await cmd('Network.enable');
  await cmd('Network.setBlockedURLs',{urls:['*jsdelivr.net*','*/vendor/dompurify-*','*/vendor/markdown-it-*']});
  const [name,value]=cookie.split('=');
  await cmd('Network.setCookie',{url:base,name,value,path:'/',httpOnly:true});
  await cmd('Emulation.setDeviceMetricsOverride',{width,height:844,deviceScaleFactor:1,mobile:width<700});
  const start=now();await cmd('Page.navigate',{url:base+'/'});
  await until("document.querySelector('.lib-dialog')&&document.querySelector('#auth-gate.hidden')");
  await ev('window.q=s=>document.querySelector(s);window.many=s=>[...document.querySelectorAll(s)];true');
  if(width<700)await ev("document.documentElement.dataset.theme='dark-tech'");
  const launch=now();await click('.detail-actions .lib-launch');await until("many('.lib-card').length===50");
  assert.equal(await ev("Number(q('[aria-label=\"All Sessions\"] span').textContent)"),101);
  scan(await ev('document.documentElement.outerHTML'),'DOM');
  emit('loaded',{width,total:101,navigationMs:round(now()-start),libraryMs:round(now()-launch)});
  return {browserContextId,ev,until,action,input,click,capture};
 }
 try{
  await s.start();await s.run('init');await s.run('once');await s.run('init',u);
  const first=(await lab.cookie()).cookie;
  const r=await fetch(base+'/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'testonly',password:lab.loginPass})});
  assert.equal(r.status,200);const second=r.headers.get('set-cookie').split(';')[0];
  emit('login',{separateRequests:true,distinctCookies:first!==second});
  chrome=spawn(process.env.BROWSER,['--headless','--disable-gpu','--disable-background-networking','--disable-dev-shm-usage','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'],{stdio:'ignore'});
  for(let i=0;i<300&&!fs.existsSync(profile+'/DevToolsActivePort');i++)await wait(150);
  const [port,path]=fs.readFileSync(profile+'/DevToolsActivePort','utf8').split('\n');
  ws=new WebSocket('ws://127.0.0.1:'+port+path);
  ws.onmessage=({data})=>{
   const m=JSON.parse(data);
   if(m.method==='Runtime.exceptionThrown')errors++;
   if(m.method==='Network.requestWillBeSent'&&/\/api\/(sessions\/|agent\/|transcript|files|execute|resume)/.test(m.params.request.url))forbidden++;
   if(pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id);}
  };
  await once(ws,'open');
  const a=await client(1350,first),b=await client(390,second);
  assert(a.browserContextId!==b.browserContextId);
  await a.click('.lib-next');await a.until("q('.lib-prev')!==null");
  const anchor=await a.ev("q('.lib-title').dataset.focusId");
  t.write(102);assert.equal((await s.run('once')).events[0].kind,'delta');
  await a.action('刷新');await a.until("q('.lib-alert').textContent.includes('位置')");
  assert.equal(await a.ev("q('.lib-title').dataset.focusId"),anchor);
  emit('anchor',{preserved:true});
  for(const c of [a,b]){await c.action('Pending');await c.until("many('.lib-card').length===1&&q('.lib-warn')!==null");}
  const starred="!!q('[aria-label=\"取消收藏\"]')";
  await a.action('收藏');await a.until(starred);await b.action('刷新');await b.until(starred);
  await a.action('编辑名称及项目');
  for(const [k,x] of Object.entries({alias:'Synthetic focus',projectId:'manual',projectName:'Notes'}))await a.input('.lib-form [name='+k+']',x);
  await a.click('.lib-form button[type=submit]');
  const named="q('.lib-title strong')?.textContent==='Synthetic focus'&&q('.lib-meta').textContent.includes('Notes')";
  await a.until(named);await b.action('刷新');await b.until(named);
  await b.action('归档');const archived="!!q('[aria-label=\"取消归档\"]')";
  await b.until(archived);await a.action('刷新');await a.until(archived);
  for(const c of [a,b]){await c.action('Archived');await c.until("q('[aria-label=\"Archived\"]').getAttribute('aria-pressed')==='true'&&"+named);}
  emit('cross',{favorite:true,alias:true,manual:true,archive:true});
  await s.run('once',u);t.write(1);await s.run('once');
  assert.equal((await lab.api({view:'tree'})).counts.total,102);
  const test=named+'&&'+starred+'&&'+archived+"&&!q('.lib-warn')&&q('.lib-line').textContent.includes('0/2')";
  for(const c of [a,b]){await c.action('刷新');await c.until(test);}
  await lab.stop();await lab.start();
  for(const c of [a,b]){
   await c.action('刷新');await c.until(test);
   await c.click('.lib-title');await c.until("many('.lib-source').length===2");await c.capture();
  }
  emit('restart',{merged:true,contexts:2,errors,forbidden,markers:0});
  assert.equal(errors+forbidden,0);
 }finally{ws?.close();chrome?.kill('SIGTERM');await s.stop();}
});
