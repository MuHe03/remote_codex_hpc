'use strict';
// Disposable signer for local tests only. No externally supplied CSR or target.
const fs=require('node:fs');
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {create}=require('../resources.cjs');
const {sha}=require('../approval.cjs');
const {host,spki}=require('./files.cjs');
const {issue}=require('./csr.cjs');
function fixture(options={}){
  const dir=create(host);
  const authority=fs.mkdtempSync('/tmp/issuer-test-');
  let work;
  function close(){
    for(const x of [work,authority,dir])if(x)fs.rmSync(x,{recursive:true,force:true});
  }
  try{
    const csr=issue(dir);work=csr.work;
    const reply=work+'/reply/';
    const ssl=(...args)=>execFileSync('/usr/bin/openssl',args,{
      cwd:authority,env:{PATH:'/usr/bin:/bin',LC_ALL:'C'},stdio:'ignore',timeout:5000});
    const put=(name,value)=>fs.writeFileSync(reply+name,value,{mode:0o600});
    const read=name=>fs.readFileSync(authority+'/'+name);
    const ec=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes'];
    ssl('req','-x509',...ec,'-days','1','-subj','/CN='+(options.ca||'Synthetic Test Root'),
      '-addext','basicConstraints=critical,CA:TRUE','-keyout','ca.key','-out','ca.crt');
    put('ca.crt',read('ca.crt'));
    ssl('req','-new',...ec,'-subj','/CN=Test Server','-keyout','server.key','-out','server.csr');
    fs.copyFileSync(work+'/public/client.csr',authority+'/client.csr');
    for(const name of ['client','server']){
      const client=name==='client';
      fs.writeFileSync(authority+'/ext','basicConstraints=critical,CA:FALSE\nextendedKeyUsage='+
        (client?(options.eku||'clientAuth'):'serverAuth\nsubjectAltName=IP:127.0.0.1')+'\n');
      ssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key','-set_serial',client?'3':'2',
        '-days','1','-extfile','ext',...(client&&options.cn?['-subj','/CN='+options.cn]:[]),'-out',name+'.crt');
      put(name+'.crt',read(name+'.crt'));
    }
    const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
    const pub=publicKey.export({format:'pem',type:'spki'}),anchor=sha(pub);
    put('approver.pub',pub);
    const cert=name=>new crypto.X509Certificate(read(name+'.crt'));
    const start=Date.now()-1000;
    const grant={...JSON.parse(fs.readFileSync(work+'/public/request.json')),approval:'synthetic-selftest-v1',
      ip:'127.0.0.1',host:'127.0.0.1',port:9443,start,end:start+600000,caSha256:sha(cert('ca').raw),
      clientSha256:sha(cert('client').raw),serverSpkiSha256:spki(cert('server').publicKey)};
    function sign(change={}){
      const raw=Buffer.from(JSON.stringify({...grant,...change},null,2)+'\n');
      put('approval.json',raw);
      put('approval.sig',crypto.sign(null,raw,privateKey));
    }
    sign();
    return {dir,work,reply,csr,grant,anchor,sign,put,read,cert,close};
  }catch(e){close();throw e;}
}
module.exports={fixture};
