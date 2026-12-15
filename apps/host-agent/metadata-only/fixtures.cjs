'use strict';
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const tag='SYNTH_PRIVATE_9F32';
const uuid=i=>'11111111-1111-4111-8111-'+i.toString(16).padStart(12,'0');
const day='2026-01-02T03:04:05Z';
const row=(id,cwd,stamp=day)=>({type:'session_meta',timestamp:stamp,
  payload:{id,cwd,timestamp:stamp,thread_name:tag+'title',base_instructions:{text:tag+'system'},
    credentials:tag+'token',env:tag+'env'}});
const extra=[
  {type:'response_item',payload:{role:'user',text:tag+'prompt'}},
  {type:'response_item',payload:{role:'assistant',text:tag+'reply'}},
  {type:'event_msg',payload:{input:tag+'source',output:tag+'tool'}}
];
function fixture(fn) {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'metadata-only-'));
  try {
    function dir(s) { const v=path.join(root,s);fs.mkdirSync(v,{recursive:true,mode:0o700});return v; }
    const project=dir(tag+'/project'), nested=dir(tag+'/project/nested'), other=dir(tag+'/project-other');
    const homes=[dir('one'),dir('two')];
    const dirs=homes.map(h=>dir(path.relative(root,h)+'/sessions/2026/01/02'));
    const cfg={serverId:'cluster-a',hostSuffix:'catalog',profiles:homes.map((home,i)=>({
      profileId:i?'secondary':'default',home,
      projects:[{root:project,projectId:'research'},{root:nested,projectId:'nested'}]
    }))};
    const file=(id,i=0)=>path.join(dirs[i],'rollout-2026-01-02T03-04-05-'+id+'.jsonl');
    function write(id,header,i=0) {
      const lines=typeof header==='string'?header:[header,...extra].map(v=>JSON.stringify(v)).join('\n')+'\n';
      fs.writeFileSync(file(id,i),lines,{mode:0o600});
    }
    function index(items,i=0) {
      fs.writeFileSync(path.join(homes[i],'session_index.jsonl'),
        items.map(item=>JSON.stringify({...item,thread_name:tag+'title'})).join('\n')+'\n',{mode:0o600});
    }
    return fn({cfg,root,project,nested,other,homes,dirs,file,write,index});
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
function example(f) {
  f.write(uuid(1),row(uuid(1),f.nested));
  f.write(uuid(1),row(uuid(1),f.project),1);
  f.write(uuid(2),{type:'other',thread:{id:uuid(2)}});
  f.index([{id:uuid(1),updated_at:'2026-01-03T00:00:00Z'},{id:uuid(3)}]);
}
module.exports={fixture,example,row,uuid,tag,day};
