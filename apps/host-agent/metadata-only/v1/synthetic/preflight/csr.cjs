'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const {must}=require('../../protocol.cjs');
const {sha}=require('../approval.cjs');
const {request,exact,base,host,spki,issueRoot,issued,createFile}=require('./files.cjs');

function req(args,input,cwd='/tmp'){
  const p=spawnSync('/usr/bin/openssl',['req',...args],{
    cwd,input,timeout:5000,maxBuffer:32768,env:{LC_ALL:'C',PATH:'/usr/bin:/bin'}});
  must(p.status===0,'CSR');
  return p;
}
function verifyCsr(csr,key){
  const p=req(['-verify','-noout','-subject','-nameopt','RFC2253','-pubkey'],csr);
  const output=p.stdout.toString();
  // Some older OpenSSL builds report signature failure with status zero.
  must(/^(?:Certificate request self-signature )?verify OK\r?$/im.test(output+"\n"+p.stderr.toString())&&
    output.split(/\r?\n/).includes('subject=CN='+host),'CSR');
  const pub=crypto.createPublicKey(output);
  must(pub.asymmetricKeyType==='ec'&&pub.asymmetricKeyDetails.namedCurve==='prime256v1'&&
    pub.equals(crypto.createPublicKey(crypto.createPrivateKey(key))),'CSR_KEY');
  return spki(pub);
}
function issue(dir){
  const {raw}=request(dir);
  exact(dir,base);
  exact(dir+'/'+host,[]);
  const work=fs.mkdtempSync('/tmp/synthetic-issue-');
  try{
    issueRoot(work);
    for(const d of ['public','reply'])fs.mkdirSync(work+'/'+d,{mode:0o700});
    const {privateKey}=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
    const pem=privateKey.export({type:'pkcs8',format:'pem'});
    createFile(work+'/client.key',pem);
    const csr=req(['-new','-batch','-sha256','-key','client.key','-subj','/CN='+host],undefined,work).stdout;
    const clientSpkiSha256=verifyCsr(csr,issued(work,'client.key'));
    createFile(work+'/public/client.csr',csr);
    createFile(work+'/public/request.json',raw);
    return {work,hostId:host,requestSha256:sha(raw),csrSha256:sha(csr),clientSpkiSha256};
  }catch(e){
    fs.rmSync(work,{recursive:true,force:true});
    throw e;
  }
}
module.exports={issue,verifyCsr};
