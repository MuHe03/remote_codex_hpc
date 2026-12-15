(() => {
  'use strict';
  const tabs = {
    all:['All Sessions','全部'], running:['Running','运行中'], history:['History','历史'],
    archived:['Archived','已归档'], favorite:['Favorites','收藏']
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
  search.type='search'; search.placeholder='搜索标题、别名或 Session ID';
  search.setAttribute('aria-label',search.placeholder);
  node.setAttribute('aria-label','按物理节点筛选');
  const query=el('label','lib-search'); query.append(icon('search'),search);
  const filters=btn('分类',()=>{rail.classList.toggle('visible');},'lib-filter','filter');
  bar.append(filters,query,node);
  const setup=btn('管理来源',()=>manage(),'lib-manage','server');
  head.append(brand,info,setup,tool('刷新','refresh',()=>load()),tool('关闭会话库','close',()=>dialog.close()));
  rail.append(btn('收起分类',()=>rail.classList.remove('visible'),'lib-dismiss','close'),tree);
  main.append(bar,tabBar,summary,list);
  body.append(rail,main);
  dialog.append(head,alerts,body);
  const editor=el('dialog','lib-dialog lib-editor');
  editor.setAttribute('aria-label','管理会话库');
  document.body.append(editor);
  let data, origins, revision, tab='all', scope=[], limit=60, generation=0;
  let updating=false, timer, fetching=false;
  const expanded=new Set(), folded=new Set();
  const pathOf=o=>[o.serverId||'',o.profileId||'',o.projectId||o.defaultProject||''];
  const match=(row,path)=>path.every((v,i)=>i===2 && row.projectNames
    ? row.projectIds.includes(v) : pathOf(row)[i]===v);
  const oFor=s=>origins.get(s.origin);
  const nodeKey=o=>JSON.stringify([o.serverId,o.nodeId||o.hostId]);
  const nodeName=o=>o.nodeId||o.hostId;
  const unique=a=>[...new Set(a)];
  const labelOf=(g)=>g.alias || g.title || g.sources[0].sessionId;
  const active=(g,t)=>({all:!g.archived,running:g.running,history:!g.archived&&!g.running,
    archived:g.archived,favorite:g.favorite})[t];
  function note(text) { alerts.textContent=text; }
  function closeAll(){
    editor.close(); dialog.close();
  }
  function reset(){
    limit=60; list.scrollTop=0;
    if (data) draw();
  }
  function pick(path){
    scope=path; rail.classList.remove('visible'); node.value=''; reset();
  }
  function renderTree(){
    const scroll=tree.scrollTop;
    const root=btn('全部服务器',()=>pick([]),'lib-branch','server');
    root.setAttribute('aria-pressed',String(!scope.length));
    tree.replaceChildren(root);
    const paths=new Map();
    function insert(row,o) {
      const ids=pathOf(row);
      const names=[o.serverName||'待分类',o.profileName||'未绑定 Profile',row.projectName||'未分配项目'];
      let part=paths;
      for (let i=0;i<3;i++){
        const id=ids[i];
        if (!part.has(id)) part.set(id,{name:names[i],next:new Map()});
        part=part.get(id).next;
        if (i===0 && !id) break;
      }
    }
    data.origins.forEach(o=>insert(o,o));
    for(const g of data.items){
      const o=oFor(g.sources[0]);
      if(g.projectNames)g.projectIds.forEach((p,i)=>insert({serverId:g.serverId,profileId:g.profileId,
        projectId:p,projectName:g.projectNames[i]},o));
      else insert(g,o);
    }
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
        row.append(pickBtn);tree.append(row);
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
    const selected=node.value;
    const entries=new Map(data.origins.map(o=>[nodeKey(o),(o.serverName||'待分类')+' · '+nodeName(o)]));
    node.replaceChildren(new Option('全部节点',''));
    for (const [id,title] of entries) node.add(new Option(title,id));
    if (entries.has(selected)) node.value=selected;
    const q=search.value.trim().toLowerCase();
    const base=data.items.filter(g=>match(g,scope) &&
      (!node.value||g.sources.some(s=>nodeKey(oFor(s))===node.value)) &&
      (!q||[g.alias,g.thread,...g.sources.flatMap(s=>[s.title,s.sessionId,s.candidate])].some(x=>x?.toLowerCase().includes(q))));
    const rows=base.filter(g=>active(g,tab));
    const scroll=tabBar.scrollLeft;
    tabBar.replaceChildren();
    for (const [t,[en,cn]] of Object.entries(tabs)){
      const b=btn(cn,()=>{tab=t;reset();});
      b.setAttribute('aria-label',en); b.title=en;
      b.setAttribute('aria-pressed',String(tab===t));
      b.append(el('span','',base.filter(g=>active(g,t)).length));
      tabBar.append(b);
    }
    tabBar.scrollLeft=scroll;
    const selectedBranch=tree.querySelector('[aria-pressed="true"]');
    summary.replaceChildren(el('span','',(selectedBranch?.textContent||'全部服务器')+' · '+rows.length+' 个会话'));
    summary.append(el('span','','最近活动 ↓'));
    if (scope.length || q || node.value) summary.append(btn('清除筛选',()=>{search.value='';pick([]);},'lib-link'));
    const old=list.scrollTop, oldFocus=document.activeElement;
    const frag=document.createDocumentFragment();
    for (const g of rows.slice(0,limit)) frag.append(card(g));
    if (rows.length>limit) frag.append(btn('再显示 '+Math.min(60,rows.length-limit)+' 条',()=>{limit+=60; draw();},'lib-more'));
    if (!rows.length) {
      const blank=el('div','lib-blank');
      blank.append(icon('book'),el('strong','',data.items.length?'没有符合条件的会话':'还没有会话记录'),
        el('span','lib-sub',data.items.length?'试试其他筛选条件。':'这里只显示 Relay 已收到的记录，可先在「管理来源」设置分类。'));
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
    const open=btn('',()=>{expanded.has(g.id)?expanded.delete(g.id):expanded.add(g.id);draw();},'lib-title');
    open.dataset.focusId=g.id;
    open.setAttribute('aria-expanded',String(expanded.has(g.id)));
    open.append(icon('down'),el('strong','',labelOf(g)));
    const star=tool(g.favorite?'取消收藏':'收藏','star',()=>save({action:'favorite',id:g.id,value:!g.favorite}),g.favorite);
    const archive=tool(g.archived?'取消归档':'归档',g.archived?'undo':'box',()=>save({action:'archived',id:g.id,value:!g.archived}));
    h.append(open,star,tool('编辑名称及项目','edit',()=>edit(g)),archive);
    const first=oFor(g.sources[0]);
    const meta=el('div','lib-meta');
    meta.append(el('span','',[first.serverName||'待分类',first.profileName||'未绑定',g.projectNames?.join('、')||g.projectName||'未分配项目'].join(' / ')),
      el('time','',fmt(g.updated)));
    const line=el('div','lib-line');
    const current=g.sources.filter(s=>s.running);
    if (g.conflict) line.append(el('span','lib-bad','多节点写入冲突'));
    if (g.pending) line.append(el('span','lib-warn','身份待确认'));
    if (g.archived) line.append(el('span','lib-pill','已归档'));
    if (current.length) line.append(el('span','lib-on','运行中 · '+unique(current.map(s=>nodeName(oFor(s)))).join('、')));
    else line.append(el('span','lib-sub',g.runtimeStatus==='stopped'?'已停止':'运行状态未知'));
    const online=g.sources.filter(s=>oFor(s).online).length;
    line.append(el('span',online?'lib-on':'lib-sub',online+'/'+g.sources.length+' 来源在线'));
    const id=el('code','lib-id',g.thread||g.sources[0].sessionId);
    line.append(id); box.append(h,meta,line);
    if (expanded.has(g.id)){
      if (g.conflict) box.append(el('p','lib-bad','多个物理节点同时报告有效写入，请在原节点核实。会话库不会接管或停止任务。'));
      for (const s of g.sources){
        const o=oFor(s), part=el('section','lib-source');
        part.append(el('strong','',nodeName(o)+' · '+(o.online?'在线':'离线')+' · '+(s.running?'运行中':s.runtimeStatus==='stopped'?'已停止':'运行未知')+' · '+(s.writerActive==null?'写入未知':s.writerActive?'正在写入':'未写入')),
          el('span','','Host '+o.hostId+' · Agent '+(o.instanceId||'未知')),
          el('span','','最后心跳 '+fmt(o.heartbeat)+' · 更新 '+fmt(s.updated)),
          el('span','','Session ID '+s.sessionId),el('span','',(o.metadataOnly?'自动标签 ':'原始标题 ')+s.title));
        if(o.metadataOnly){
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
      if (op.action==='bind') {scope=[];node.value='';}
      if(op.action==='archived')note(op.value?'已归档，运行状态不变。':'已取消归档。');
    } catch(e){
      if(e.status===401){closeAll();return;}
      if(e.status===409){editor.close();note('数据已变化，请核对后重试。');}
      else msg.textContent='未能保存，请检查输入和网络。';
    } finally {updating=false; if(dialog.open) await load(true);}
  }
  async function load(force=false){
    if(!dialog.open||updating||editor.open||(!force&&fetching))return;
    const seq=++generation;
    fetching=true;
    try{
      const headers=data?.stamp&&!force ? {'X-Library-Snapshot':data.stamp} : {};
      const next=await fetchJson('/api/library',{headers,cache:'no-store',timeoutMs:10000});
      if(seq!==generation||!dialog.open||editor.open)return;
      const delta=!next.items;
      if(delta)next.items=data.items;
      const onlyTime=delta && data.origins.length===next.origins.length &&
        next.origins.every((o,i)=>data.origins[i].id===o.id && data.origins[i].online===o.online);
      data=next; revision=data.revision;
      if(!onlyTime||expanded.size) draw();
      else origins=new Map(next.origins.map(o=>[o.id,o]));
    }catch(e){
      if(e.status===401)closeAll();
      else note('会话库暂不可用，当前数据可能已过期。');
    }finally{fetching=false;}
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
    data=origins=null;scope=[];search.value='';tab='all';limit=60;expanded.clear();
  };
  new MutationObserver(()=>{
    if(!document.getElementById('auth-gate').classList.contains('hidden')) closeAll();
  }).observe(document.getElementById('auth-gate'),{attributes:true,attributeFilter:['class']});
  document.querySelectorAll('.lib-launch').forEach(b=>b.addEventListener('click',launch));
  search.oninput=reset;node.onchange=reset;
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)load();});
})();
