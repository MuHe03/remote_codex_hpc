'use strict';
// Loaded only by the disposable Relay. Times the actual transaction and the separate TEMP projection.
const fs=require('fs');
const {PortalLibrary}=require(process.cwd()+'/apps/relay/portal-library');
const {MetadataStore}=require(process.cwd()+'/apps/relay/metadata-store');
const {CatalogPages}=require(process.cwd()+'/apps/relay/catalog-pages');
const file=process.env.RELAY_STATE_ROOT+'/times.jsonl';
let m=null;
function wrap(proto,name,fn){
 const original=proto[name];proto[name]=function(...args){return fn.call(this,()=>original.apply(this,args),args);};
}
wrap(PortalLibrary.prototype,'transaction',run=>{
 if(!m||m.projecting)return run();
 const start=performance.now();try{return run();}finally{m.tx+=performance.now()-start;}
});
wrap(CatalogPages.prototype,'sync',run=>{
 if(!m)return run();
 m.projecting=true;
 const t=performance.now();
 try{return run();}finally{m.projecting=false;m.temp+=performance.now()-t;}
});
wrap(MetadataStore.prototype,'ingest',(run,args)=>{
 if(args[0]!=='events')return run();
 const t=performance.now();
 m={seq:args[1].seq,tx:0,temp:0};
 try{return run();}finally{
  m.ms=performance.now()-t;fs.appendFileSync(file,JSON.stringify(m)+'\n');m=null;
 }
});
