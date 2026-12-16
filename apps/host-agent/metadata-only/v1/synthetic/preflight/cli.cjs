'use strict';
process.umask(0o077);
const {must}=require('../../protocol.cjs');
const {issue}=require('./csr.cjs');
const {inspect,installMaterials}=require('./inspect.cjs');
function main(args){
  const [command,dir,third,fourth]=args;
  if(command==='csr'&&args.length===2)return issue(dir);
  if(command==='import'&&args.length===4)return installMaterials(dir,fourth,third);
  if(command==='check'&&[3,4].includes(args.length))return inspect(dir,third,fourth);
  must(false,'USAGE');
}
try{
  console.log(JSON.stringify(main(process.argv.slice(2))));
}catch(e){
  const safe=new Set(['USAGE','ANCHOR','SIGNATURE','REQUEST','REQUEST_BYTES','REQUEST_COPY','REQUEST_MISMATCH',
    'EXPIRING','EXPIRED','HOST','TARGET','PLAN','CERT','CERT_TIME','CHAIN','SERVER','PIN',
    'PATH','ROOT','BINDING','CSR','CSR_KEY','CSR_LEAF','KEY','DATA','COUNT','ISSUE','RESOURCE',
    'STATE','STATE_GRANT','BUDGET','QUOTA','STARTED','DATABASE','INVENTORY','PERMISSION',
    'REPLACEMENT','NOT_INSTALLED','CHANGED','EEXIST','ENOENT','STORAGE']);
  console.error(safe.has(e.code)?e.code:'PREFLIGHT_DENIED');
  process.exitCode=1;
}
