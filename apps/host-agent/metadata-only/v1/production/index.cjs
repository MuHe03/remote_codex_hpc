'use strict';
process.umask(0o077);
const {execute}=require('./guard.cjs');
const stop=new AbortController();
// Publishing reserves time for release. A synchronous scan must remain interruptible.
if(process.argv[2]==='metadata-publish'){
  for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>stop.abort());
}
const args=process.argv.slice(2);
(async()=>{
  if(args.length!==3)throw Error();
  const result=await execute(...args,stop.signal);
  console.log(JSON.stringify(result));
})().catch(e=>{
  const safe=['NODE','ANCHOR','SIGNATURE','GRANT','CONFIG','EXPIRED','INCOMPLETE','BUDGET',
    'STATE','HEAD','SNAPSHOT','CONFLICT','PROGRESS','BUSY','NOT_DUE','PIN','DENIED','BAD_RESPONSE',
    'INSTANCE_BUSY','REGISTER_REQUIRED','UNAVAILABLE','OUT_OF_ORDER','IDENTITY_CONFLICT','PROTOCOL'];
  console.error(safe.includes(e.code)?e.code:'STOPPED');
  process.exitCode=1;
});
