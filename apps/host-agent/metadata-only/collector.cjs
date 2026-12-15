'use strict';
// Linux only. Pin each enumerated directory via its fd to avoid following a
// swapped parent link. Files are opened only by recognized basenames.
const fs=require('node:fs');
const {randomBytes,createHmac}=require('node:crypto');
const {fromHeader,fromIndex,assemble}=require('./model.cjs');
const {readProjection}=require('./projection.cjs');
const C=fs.constants;
const dirFlags=C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW;
const fileFlags=C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK;
const child=(fd,name)=>'/proc/self/fd/'+fd+'/'+name;
const signature=s=>[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':');
const safeFile=s=>s.isFile() && s.nlink===1n;
const allowedDir=[/^\d{4}$/, /^(?:0[1-9]|1[0-2])$/, /^(?:0[1-9]|[12]\d|3[01])$/];
const filePattern=/^rollout-[a-z0-9T_-]{1,180}\.jsonl$/i;
const filenameUUID=/-([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\.jsonl$/i;

function createCollector(config) {
  if(process.platform!=='linux') throw new Error('LINUX_REQUIRED');
  const key=randomBytes(32);
  const digest=text=>createHmac('sha256',key).update(text).digest('hex').slice(0,32);
  let cache=new Map(), previous=new Map();
  function scan() {
    const metrics={directories:0,statCalls:0,opened:0,hits:0,readCalls:0,bytesRead:0,
      invalidRows:0,mappingChecks:0,skipped:0,errors:0,unstable:0};
    const next=new Map(), records=[];
    const scratch=Buffer.alloc(65536);
    const mark=(obj,op)=>{metrics.statCalls++;return op(obj,{bigint:true});};
    for(const p of config.profiles) {
      const prefix=p.profileId+'|';
      const index=new Map(), covered=new Set(),bindings=new Map();
      function projectBinding(cwd) {
        if (!cwd) return {projectId:null,volatile:false};
        const k=digest(cwd);
        if(!bindings.has(k)) {
          metrics.mappingChecks++;
          bindings.set(k,p.bindingFor(cwd));
        }
        return bindings.get(k);
      }
      function read(parent,name,relative,isIndex) {
        const location=child(parent,name);
        let fd;
        try {
          const st=mark(location,fs.lstatSync);
          if(!safeFile(st)){metrics.skipped++;return;}
          const ref=digest(prefix+relative);
          const sig=signature(st);
          let saved=cache.get(ref);
          if(saved?.sig===sig) {
            metrics.hits++;
            metrics.invalidRows+=saved.invalid;
          } else {
            fd=fs.openSync(location,fileFlags);
            metrics.opened++;
            const before=mark(fd,fs.fstatSync);
            if(!safeFile(before)||signature(before)!==sig){metrics.unstable++;return;}
            const invalid=metrics.invalidRows;
            const data=[];
            const fileId=name.match(filenameUUID)?.[1]||null;
            readProjection(fd,isIndex,row=>{
              data.push(isIndex?fromIndex(row):fromHeader(row,fileId,projectBinding(row.cwd)));
            },metrics,scratch);
            const after=mark(fd,fs.fstatSync);
            if(signature(after)!==sig||signature(mark(location,fs.lstatSync))!==sig){
              metrics.unstable++;return;
            }
            if(!isIndex&&!data.length) data.push(fromHeader({},fileId,projectBinding(null)));
            saved={sig,data,invalid:metrics.invalidRows-invalid};
          }
          if(!saved.data[0]?.volatile) next.set(ref,saved);
          if(isIndex) {
            let pos=0;
            for(const item of saved.data) {
              const id=item.id??digest(ref+'|'+pos);
              const prior=index.get(id);
              if(!prior || (item.updated||'')>=(prior.updated||'')) index.set(id,item);
              pos++;
            }
          } else {
            const entry=saved.data[0];
            if(entry.id) covered.add(entry.id);
            records.push(assemble(config,p,ref,entry,index.get(entry.id)));
          }
        } catch(err) {
          if(!(isIndex && fd===undefined && err.code==='ENOENT')) metrics.errors++;
        } finally { if(fd!==undefined) fs.closeSync(fd); }
      }
      function walk(location,rel,depth) {
        let fd;
        try {
          fd=fs.openSync(location,dirFlags);
          metrics.directories++;
          for(const e of fs.readdirSync(child(fd,'.'),{withFileTypes:true})) {
            if(e.isSymbolicLink()) {metrics.skipped++;continue;}
            if(e.isDirectory() && allowedDir[depth]?.test(e.name)) {
              walk(child(fd,e.name),rel+e.name+'/',depth+1);
            } else if(e.isFile() && filePattern.test(e.name)) {
              read(fd,e.name,rel+e.name,false);
            }
          }
        } catch(err) {
          if(!(depth===0&&fd===undefined&&err.code==='ENOENT'))metrics.errors++;
        } finally { if(fd!==undefined) fs.closeSync(fd); }
      }
      let home;
      try {
        if(fs.realpathSync.native(p.home)!==p.home) throw new Error('HOME_CHANGED');
        home=fs.openSync(p.home,dirFlags);
        read(home,'session_index.jsonl','index',true);
        walk(child(home,'sessions'),'sessions/',0);
      } catch {metrics.errors++;} finally {if(home!==undefined)fs.closeSync(home);}
      for(const [id,item] of index) {
        if(covered.has(id)) continue;
        records.push(assemble(config,p,digest(prefix+'index|'+id),
          {id:item.id,evidence:item.evidence},item));
      }
    }
    const current=new Map(), changed=[];
    for(const item of records) {
      const fingerprint=digest(JSON.stringify(item));
      if(previous.get(item.observationRef)!==fingerprint) changed.push(item);
      current.set(item.observationRef,fingerprint);
    }
    // No deletion protocol. Never turn missing or incomplete scans into tombstones.
    previous=current;
    cache=next;
    return {records,changed,metrics};
  }
  function invalidate() {cache.clear(); previous.clear();}
  return {scan,invalidate,inspectCache:()=>JSON.stringify([Array.from(cache),Array.from(previous)])};
}
module.exports={createCollector};
