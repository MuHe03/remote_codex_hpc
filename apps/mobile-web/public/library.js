(() => {
  'use strict';
  const tabs = {
    all:['All Sessions','全部'], running:['Running','运行中'], history:['History','历史'],
    archived:['Archived','已归档'], favorite:['Favorites','收藏'],
    unclassified:['Unclassified','未分类'],pending:['Pending','待确认'],conflict:['Conflict','写入冲突']
  };
  const icons = {
    book:'M3 4h7v16H3z M14 4h5l2 15-5 1z',close:'M6 6l12 12M18 6L6 18',
    star:'M12 3l2.9 5.9 6.5 1-4.7 4.5 1.1 6.5-5.8-3-5.8 3 1.1-6.5L2.6 10l6.5-1z',
    box:'M3 4h18v4H3z M5 8v12h14V8 M10 12h4',
    undo:'M4 10h10a6 6 0 0 1 0 12H9 M9 5l-5 5 5 5',
    edit:'M4 20l4-1L20 7l-3-3L5 16z M14 7l3 3',
    refresh:'M19 10a8 8 0 1 0-1 7 M19 4v6h-6',
    search:'M16 16l5 5 M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0',
    filter:'M4 6h16 M7 12h10 M10 18h4',
    down:'M6 9l6 6 6-6', server:'M3 4h18v7H3z M3 14h18v6H3z M7 7h1 M7 17h1',
    copy:'M8 8h12v13H8z M4 16V4h12'
  };
  function icon(id) {
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox','0 0 24 24');
    svg.setAttribute('aria-hidden','true');
    const path=document.createElementNS(svg.namespaceURI,'path');
    path.setAttribute('d',icons[id]);
    svg.append(path);
    return svg;
  }
  function el(tag,cls,text) {
    const x=document.createElement(tag);
    if (cls) x.className=cls;
    if (text!=null) x.textContent=text;
    return x;
  }
  function btn(text,fn,cls='',glyph='') {
    const b=el('button',cls,text);
    b.type='button';
    if (glyph) b.prepend(icon(glyph));
    b.onclick=fn;
    return b;
  }
  function tool(text,id,fn,on) {
    const b=btn('',fn,'lib-icon',id);
    b.title=text;
    b.setAttribute('aria-label',text);
    if (on!==undefined) b.setAttribute('aria-pressed',String(on));
    return b;
  }
  const fmt=t=>t ? new Date(t).toLocaleString('zh-CN',{hour12:false}) : '暂无记录';
  const dialog=el('dialog','lib-dialog');
  dialog.setAttribute('aria-label','会话库');
  document.body.append(dialog);
  const head=el('header','lib-head'), brand=el('h2','','会话库');
  brand.prepend(icon('book'));
  const info=el('span','lib-sub'), alerts=el('div','lib-alert');
  alerts.setAttribute('role','status');
  const body=el('div','lib-body'), rail=el('aside','lib-rail'), main=el('div','lib-main');
  const tree=el('div','lib-tree'), tabBar=el('div','lib-tabs'), bar=el('div','lib-bar');
  const list=el('div','lib-list'), search=el('input'), node=el('select'), summary=el('div','lib-summary');
  search.type='search'; search.placeholder='标题、别名、项目或 ID';
  search.setAttribute('aria-label',search.placeholder);
  node.setAttribute('aria-label','按物理节点筛选');
  const query=el('label','lib-search'); query.append(icon('search'),search);
  const filters=btn('分类',()=>{rail.classList.toggle('visible');},'lib-filter','filter');
  bar.append(filters,query,node);
  const setup=btn('管理来源',()=>manage(),'lib-manage','server');
  head.append(brand,info,setup,tool('刷新','refresh',()=>load(true)),tool('关闭会话库','close',()=>dialog.close()));
  rail.append(btn('收起分类',()=>rail.classList.remove('visible'),'lib-dismiss','close'),tree);
  main.append(bar,tabBar,summary,list);
  body.append(rail,main);
  dialog.append(head,alerts,body);
  const editor=el('dialog','lib-dialog lib-editor');
  editor.setAttribute('aria-label','管理会话库');
  document.body.append(editor);
  let data, origins, revision, tab='all', scope=[], generation=0, treeData, selected='', detail;
  let updating=false,timer,fetching=false,debounce;
  const folded=new Set();
  const sort=el('select'),size=el('select');
  sort.setAttribute('aria-label','活动排序'); size.setAttribute('aria-label','每页数量');
  sort.add(new Option('最近活动 ↓','recent'));sort.add(new Option('最早活动 ↑','oldest'));
  for(const n of [25,50,100])size.add(new Option(n+' 条',n));
  size.value='50';
  const pathOf=b=>[b.s,b.p,b.project].filter(v=>v!==undefined);
  const oFor=s=>origins.get(s.origin);
  const nodeKey=o=>JSON.stringify([o.serverId,o.nodeId||o.hostId]);
  const nodeName=o=>o.nodeId||o.hostId;
  const unique=a=>[...new Set(a)];
  const metaOnly=g=>g.sources.every(s=>oFor(s)?.metadataOnly);
  const shortId=g=>(g.thread||g.sources[0].sessionId).slice(0,8);
  const labelOf=g=>g.alias || (metaOnly(g)?'会话 '+shortId(g):g.title || g.sources[0].sessionId);
  const activity=g=>g.lastActivityAt ? fmt(g.lastActivityAt) :
    g.createdAt ? '创建 '+fmt(g.createdAt) : g.lastObservedAt ? '观察 '+fmt(g.lastObservedAt) : '活动时间未知';
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function counts(){
    return treeData.branches.find(b=>same(scope,pathOf(b))) || (scope.length?{}:treeData.counts);
  }
  function note(text) { alerts.textContent=text; }
  function closeAll(){
    editor.close(); dialog.close();
  }
  function reset(){
    selected='';detail=null;note('');list.scrollTop=0;load(true,'',true);
  }
  function pick(path){
    scope=path; rail.classList.remove('visible'); reset();
  }
  function renderTree(){
    const scroll=tree.scrollTop;
    const root=btn('全部服务器',()=>pick([]),'lib-branch','server');
    root.setAttribute('aria-pressed',String(!scope.length));
    tree.replaceChildren(root);
    const paths=new Map();
    for(const b of treeData.branches){
      const ids=pathOf(b);
      let part=paths;
      for(const id of ids){
        if(!part.has(id))part.set(id,{name:b.name,next:new Map(),count:b[tab]});
        part=part.get(id).next;
      }
    }
    for(const o of data.origins){
      const ids=[o.serverId||'',o.profileId||'',o.defaultProject||'unclassified'];
      const names=[o.serverName||'待分类',o.profileName||'未绑定 Profile',o.projectName||'unclassified'];
      let part=paths;
      for(let i=0;i<3;i++){
        const k=ids[i];
        if(!part.has(k))part.set(k,{name:names[i],count:0,next:new Map()});
        part=part.get(k).next;
      }
    }
    root.append(el('small','',treeData.counts[tab]));
    function walk(part,base){
      for (const [id,b] of [...part].sort((a,b)=>a[1].name.localeCompare(b[1].name))){
        const path=[...base,id], code=JSON.stringify(path);
        const row=el('div','lib-tree-row depth-'+base.length);
        if (b.next.size){
          const arrow=tool('展开或折叠 '+b.name,'down',()=>{
            folded.has(code)?folded.delete(code):folded.add(code); renderTree();
          });
          arrow.setAttribute('aria-expanded',String(!folded.has(code))); row.append(arrow);
        }
        const pickBtn=btn(b.name,()=>pick(path),'lib-branch');
        pickBtn.title=path.join(' / ');
        pickBtn.setAttribute('aria-pressed',String(JSON.stringify(scope)===code));
        if ([...part.values()].filter(x=>x.name===b.name).length>1) pickBtn.append(el('small','',id));
        pickBtn.append(el("small","",b.count));row.append(pickBtn);tree.append(row);
        if (!folded.has(code)) walk(b.next,path);
      }
    }
    walk(paths,[]);
    tree.scrollTop=scroll;
  }
  function draw(){
    if (!data) return;
    origins=new Map(data.origins.map(o=>[o.id,o]));
    info.textContent=data.origins.filter(o=>o.online).length+' / '+data.origins.length+' 来源在线';
    renderTree();
    const selectedNode=node.value;
    const entries=new Map(data.origins.map(o=>[nodeKey(o),(o.serverName||'待分类')+' · '+nodeName(o)]));
    node.replaceChildren(new Option('全部节点',''));
    for (const [id,title] of entries) node.add(new Option(title,id));
    if (entries.has(selectedNode)) node.value=selectedNode;
    const rows=data.items,totals=counts();
    const scroll=tabBar.scrollLeft;
    tabBar.replaceChildren();
    for (const [t,[en,cn]] of Object.entries(tabs)){
      const b=btn(cn,()=>{tab=t;reset();});
      b.setAttribute('aria-label',en); b.title=en;
      b.setAttribute('aria-pressed',String(tab===t));
      b.append(el('span','',totals[t]||0));
      tabBar.append(b);
    }
    tabBar.scrollLeft=scroll;
    summary.replaceChildren(el('span','',(totals[tab]||0)+' 个会话'),sort,size);
    if(scope.length||search.value||node.value)summary.append(btn('清除',()=>{search.value='';node.value='';pick([]);},'lib-link'));
    const old=list.scrollTop, oldFocus=document.activeElement;
    const frag=document.createDocumentFragment();
    if(data.previous)frag.append(btn('上一页',()=>page(data.previous),'lib-more lib-prev'));
    for(const g of rows)frag.append(card(selected===g.id&&detail?detail:g));
    if(data.next)frag.append(btn('下一页 · 加载更多',()=>page(data.next),'lib-more lib-next'));
    if (!rows.length) {
      const blank=el('div','lib-blank');
      blank.append(icon('book'),el('strong','',treeData.counts.total||scope.length||search.value?'没有符合条件的会话':'还没有会话记录'),
        el('span','lib-sub',treeData.counts.total||scope.length||search.value?'试试其他筛选条件。':'这里只显示 Relay 已收到的记录，可先在「管理来源」设置分类。'));
      if (data.origins.some(o=>!o.serverId)) blank.append(btn('管理来源',()=>manage(),'lib-primary'));
      frag.append(blank);
    }
    list.replaceChildren(frag);
    list.scrollTop=old;
    if (oldFocus?.dataset?.focusId) [...list.querySelectorAll('[data-focus-id]')].find(x=>x.dataset.focusId===oldFocus.dataset.focusId)?.focus({preventScroll:true});
  }
  function card(g){
    const box=el('article','lib-card'+(g.conflict?' conflict':''));
    const h=el('div','lib-row');
    const open=btn('',()=>{expand(g.id);},'lib-title');
    open.dataset.focusId=g.id;
    open.setAttribute('aria-expanded',String(selected===g.id && !!detail));
    open.append(icon('down'),el('strong','',labelOf(g)));
    const star=tool(g.favorite?'取消收藏':'收藏','star',()=>save({action:'favorite',id:g.id,value:!g.favorite}),g.favorite);
    const archive=tool(g.archived?'取消归档':'归档',g.archived?'undo':'box',()=>save({action:'archived',id:g.id,value:!g.archived}));
    h.append(open,star,tool('编辑名称及项目','edit',()=>edit(g)),archive);
    const first=oFor(g.sources[0]);
    const meta=el('div','lib-meta');
    meta.append(el('span','',[first.serverName||'待分类',first.profileName||'未绑定',g.projectNames?.join('、')||g.projectName||'未分配项目'].join(' / ')),
      el('time','',activity(g)));
    const line=el('div','lib-line');
    const current=g.sources.filter(s=>s.running);
    if (g.conflict) line.append(el('span','lib-bad','多节点写入冲突'));
    if (g.pending) line.append(el('span','lib-warn','身份待确认'));
    if (g.archived) line.append(el('span','lib-pill','已归档'));
    if (current.length) line.append(el('span','lib-on','运行中 · '+unique(current.map(s=>nodeName(oFor(s)))).join('、')));
    else line.append(el('span','lib-sub',g.runtimeStatus==='stopped'?'已停止':'运行状态未知'));
    const online=g.sources.filter(s=>oFor(s).online).length;
    line.append(el('span',online?'lib-on':'lib-sub',online+'/'+g.sources.length+' 来源在线'));
    const id=el('code','lib-id',metaOnly(g) && selected!==g.id ? shortId(g) : g.thread||g.sources[0].sessionId);
    line.append(id); box.append(h,meta,line);
    if (selected===g.id && !!detail){
      if (g.conflict) box.append(el('p','lib-bad','多个物理节点同时报告有效写入，请在原节点核实。会话库不会接管或停止任务。'));
      for (const s of g.sources){
        const o=oFor(s), part=el('section','lib-source');
        part.append(el('strong','',nodeName(o)+' · '+(o.online?'在线':'离线')+' · '+(s.running?'运行中':s.runtimeStatus==='stopped'?'已停止':'运行未知')+' · '+(s.writerActive==null?'写入未知':s.writerActive?'正在写入':'未写入')),
          el('span','','Host '+o.hostId+' · Agent '+(o.instanceId||'未知')),
          el('span','','最后心跳 '+fmt(o.heartbeat)+' · 更新 '+fmt(s.updated)),
          el('span','','Session ID '+s.sessionId),el('span','',(o.metadataOnly?'自动标签 ':'原始标题 ')+s.title));
        if(o.metadataOnly){
          part.append(el('span','',s.evidenceAt?'已授权运行证据 · '+fmt(s.evidenceAt):'无有效运行证据'));
          part.append(el('span','','元数据 · '+s.projectId+' · '+(s.presence==='not_seen'?'上次全量未发现':'已观察')+' · '+fmt(s.lastObservedAt)),
            el('span','','创建 '+fmt(s.createdAt)+' · 最近活动 '+fmt(s.lastActivityAt)+' '+(s.activitySource||'')));
        }
        if (s.reportedBy && s.reportedBy!==o.instanceId) part.append(el('span','','上次报告实例 '+s.reportedBy));
        if (s.candidate) part.append(el('span','',(s.confirmed?'已确认 · '+s.proof:'待核实 UUID')+' · '+s.candidate));
        if (s.candidate && !s.confirmed) part.append(btn('核验原生 UUID',()=>confirmThread(s),'lib-link'));
        part.append(btn('来源分类',()=>manage(o.id),'lib-link'));
        part.append(btn('复制 Session ID',async()=>{
          try {await navigator.clipboard.writeText(s.sessionId); note('已复制 Session ID');}
          catch {note('请长按 Session ID 复制。');}
        },'lib-link','copy'));
        box.append(part);
      }
    }
    return box;
  }
  function form(title,blurb,fields,onSave){
    editor.replaceChildren();
    const f=el('form','lib-form');
    const header=el('header','lib-head');
    header.append(el('h2','',title),tool('关闭编辑','close',()=>editor.close()));
    const message=el('div','lib-alert');
    message.setAttribute('role','alert');
    const values={};
    f.append(el('p','lib-sub',blurb));
    for (const [key,name,value,required=true,locked=false] of fields){
      const l=el('label','',name), input=el('input');
      input.name=key;input.value=value||'';input.required=required;input.readOnly=locked;
      input.maxLength=key.endsWith('Id')?63:100;
      if (key.endsWith('Id')) { input.pattern='[a-z0-9][a-z0-9_.\\x2d]{0,62}'; input.title='小写字母、数字、点、下划线、短横线'; }
      input.autocomplete='off'; input.autocapitalize='none';
      l.append(input);f.append(l); values[key]=input;
    }
    const submit=el('button','lib-primary','保存'); submit.type='submit';
    f.append(message,submit);
    const savedRevision=revision;
    f.onsubmit=async e=>{
      e.preventDefault();
      const v=Object.fromEntries(Object.entries(values).map(([k,x])=>[k,x.value.trim()]));
      const op=onSave(v);
      if (!op) {message.textContent='请核对必填项或原生 UUID。';return;}
      submit.disabled=true;
      try { await save(op,savedRevision,message); } finally {submit.disabled=false;}
    };
    editor.append(header,f);
    if (!editor.open) editor.showModal();
    editor.scrollTop=0;
    return f;
  }
  function manage(id) {
    const o=origins?.get(id)||data?.origins[0];
    if (!o){note('暂无已注册的来源。');return;}
    const fields=[['serverId','Server ID',o.serverId],['serverName','服务器名称',o.serverName],
      ['profileId','Profile ID',o.profileId],['profileName','CODEX_HOME 显示名',o.profileName],
      ['nodeId','物理节点 ID',o.nodeId],['projectId','默认项目 ID',o.defaultProject],['projectName','默认项目名称',o.projectName]];
    fields.forEach((a,i)=>{a[2]=a[2]||'';a.push(true,(!!o.serverId && [0,2].includes(i)) || (o.metadataOnly && [4,5].includes(i)));});
    const f=form('管理来源',(o.metadataOnly?'来源映射由协议授权固定，仅可改显示名。':'')+'相同服务器与同一逻辑 CODEX_HOME 才能共用一对 ID。首次保存后这两个 ID 固定，改名对同 ID 生效。',
      fields,v=>({id:o.id,action:'bind',...v}));
    const l=el('label','','Host / 环境'),select=el('select');
    for(const x of data.origins) select.add(new Option(x.hostId+' · '+x.id.slice(0,7)+(x.online?' 在线':' 离线'),x.id));
    select.value=o.id; select.onchange=()=>manage(select.value);
    l.append(select);
    f.prepend(l,el('div','lib-sub','Agent '+o.instanceId+' · 最后心跳 '+fmt(o.heartbeat)));
  }
  function edit(g){
    const fields=[['alias','会话别名（留空恢复标题）',g.alias,false]];
    if (g.serverId) fields.push(['projectId','项目 ID（留空使用来源默认值）',g.assignedProject,false],['projectName','项目名称',g.assignedProject?g.projectName:'',false]);
    form('编辑会话',g.serverId?'当前项目为 '+(g.projectNames?.join('、')||g.projectName||'未分配')+'。项目 ID 在当前 Profile 内有效，同 ID 名称同步更新。':'请先在管理来源中绑定 Profile，再指定项目。',
      fields,v=>v.projectId&&!v.projectName?null:{action:'edit',id:g.id,...v});
  }
  function confirmThread(s) {
    form('核验原生 UUID','请从可信的原始 session_meta.payload.id 或 thread.id 独立核实后输入。相同 Server 和 Profile 内会合并已确认来源。不能凭标题、路径或相似内容确认。',
      [['uuid','确认的原生 thread UUID','']],v=>v.uuid.toLowerCase()===s.candidate?{action:'confirm',id:s.id,...v}:null);
  }
  async function save(op,version=revision,msg=alerts){
    if(updating)return;
    updating=true;generation++;
    try {
      await fetchJson('/api/library',{method:'POST',headers:{'Content-Type':'application/json','X-Portal-Library':'1'},
        body:JSON.stringify({...op,revision:version}),timeoutMs:10000});
      editor.close();note('');
      if (op.action==='bind') {scope=[];node.value='';data=null;}
      if(op.action==='archived')note(op.value?'已归档，运行状态不变。':'已取消归档。');
    } catch(e){
      if(e.status===401){closeAll();return;}
      if(e.status===409){editor.close();note('数据已变化，请核对后重试。');}
      else msg.textContent='未能保存，请检查输入和网络。';
    } finally {updating=false; if(dialog.open) await load(true);}
  }
  const api=(args,headers={})=>fetchJson('/api/library?'+new URLSearchParams(args),{headers,cache:'no-store',timeoutMs:15000});
  function page(cursor){
    if(!fetching && cursor)load(true,cursor,true);
  }
  async function expand(id){
    if(selected===id){selected='';detail=null;draw();return;}
    const gen=generation;
    selected=id;detail=null;
    try{
      const r=await api({view:'detail',id});
      if(gen!==generation||id!==selected||!dialog.open)return;
      if(r.version!==data.version){load(true);return;}
      detail=r.item;draw();
    }catch{if(gen===generation)note('详情已变化，请刷新。');}
  }
  async function load(force=false,cursor='',resetPage=false,retry=true){
    if(!dialog.open||updating||editor.open||(!force&&fetching))return;
    clearTimeout(debounce);
    const seq=++generation;
    fetching=true;
    const stale=()=>seq!==generation||!dialog.open||editor.open;
    try{
      if(!force&&data){
        const r=await api({view:'version'},{'X-Library-Snapshot':data.stamp});
        if(stale()||r.same)return;
        if(r.version===data.version){data.origins=r.origins;data.stamp=r.stamp;draw();return;}
      }
      const common={q:search.value.trim()};
      if(node.value){
        const [server,physical]=JSON.parse(node.value);
        common.node=physical;common.nodeServer=server||'';
      }
      const params={...common,sort:sort.value,size:size.value,tab};
      scope.forEach((v,i)=>params[['server','profile','project'][i]]=v);
      if(cursor)params.cursor=cursor;
      else if(!resetPage&&data?.previous&&data.items.length)params.anchor=data.items[0].id;
      const [r,t]=await Promise.all([api(params),cursor&&treeData?treeData:api({...common,view:'tree'})]);
      if(stale())return;
      if(t.version!==r.version)throw Object.assign(Error(),{status:409});
      const keep=!resetPage&&selected&&r.items.some(g=>g.id===selected);
      const d=keep?await api({view:'detail',id:selected}):null;
      if(stale())return;
      if(d&&d.version!==r.version)throw Object.assign(Error(),{status:409});
      if(params.anchor&&data.version!==r.version)note(r.reset?'原位置已变化，已返回首页。':'列表已更新，保留当前位置。可向前翻页查看新增记录。');
      if(resetPage)list.scrollTop=0;
      if(!keep)selected='';
      detail=d?.item;treeData=t;data=r;revision=r.revision;draw();
    }catch(e){
      if(stale())return;
      if(e.status===401){closeAll();return;}
      if((e.status===409||e.status===404)&&retry){
        note('列表有变化，正在重新定位。');return load(true,'',false,false);
      }
      note('会话库暂不可用，请刷新。');
    }finally{if(seq===generation)fetching=false;}
  }
  function launch(){
    if(dialog.open||!document.getElementById('auth-gate')?.classList.contains('hidden'))return;
    dialog.showModal(); info.textContent='读取中…'; load(true);
    timer=setInterval(()=>{if(!document.hidden)load();},15000);
  }
  dialog.onclose=()=>{
    generation++;clearInterval(timer);editor.close();note('');
    list.replaceChildren();tree.replaceChildren();editor.replaceChildren();node.replaceChildren();
    tabBar.replaceChildren();summary.replaceChildren();info.textContent='';
    rail.classList.remove('visible');
    data=origins=treeData=detail=null;scope=[];search.value='';tab='all';selected='';clearTimeout(debounce);
  };
  new MutationObserver(()=>{
    if(!document.getElementById('auth-gate').classList.contains('hidden')) closeAll();
  }).observe(document.getElementById('auth-gate'),{attributes:true,attributeFilter:['class']});
  document.querySelectorAll('.lib-launch').forEach(b=>b.addEventListener('click',launch));
  search.maxLength=256;
  search.oninput=()=>{generation++;clearTimeout(debounce);debounce=setTimeout(reset,200);};
  node.onchange=sort.onchange=size.onchange=reset;
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)load();});
})();
