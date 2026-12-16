'use strict';
const gate=document.querySelector('#auth-gate');
const section=document.querySelector('section');
function signedIn(ok) {
  gate.classList.toggle('hidden',ok);
  section.hidden=!ok;
}
async function fetchJson(url,{timeoutMs=10000,...opts}={}) {
  const abort=new AbortController();
  const timer=setTimeout(()=>abort.abort(),timeoutMs);
  try {
    const resp=await fetch(url,{...opts,mode:'same-origin',signal:abort.signal});
    if(resp.status===401) signedIn(false);
    if(!resp.ok) throw Object.assign(Error(),{status:resp.status});
    return await resp.json();
  } finally { clearTimeout(timer); }
}
function post(url,body) {
  return fetchJson(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
}
gate.onsubmit=async e=>{
  e.preventDefault();
  const input=document.querySelector('#password');
  const promise=post('/login',{password:input.value});
  input.value='';
  try {
    await promise;
    signedIn(true);
    document.querySelector('.lib-launch').click();
  } catch { gate.querySelector('p').textContent='请检查口令和测试窗口。'; }
};
document.querySelector('#logout').onclick=async()=>{
  await post('/logout',{});
  location.reload();
};
fetchJson('/api/library?view=version').then(()=>signedIn(true)).catch(()=>signedIn(false));
