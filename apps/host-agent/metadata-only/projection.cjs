'use strict';
// A bounded, selective JSON reader. Only decode structural keys and chosen
// scalar fields. Never materialize a row, text, title, instruction or message.
const {isUtf8} = require('node:buffer');
const HEX = n => n>=48 && n<=57 || n>=65 && n<=70 || n>=97 && n<=102;
const FAIL = Symbol('malformed');
function select(line, index, strictHeader=false) {
  if (!isUtf8(line)) throw FAIL;
  let pos=0;
  const slots = Object.create(null);
  const ws=()=>{while ([9,10,13,32].includes(line[pos])) pos++;};
  function string() {
    if (line[pos++]!==34) throw FAIL;
    while (pos<line.length) {
      const ch=line[pos++];
      if (ch===34) return;
      if (ch<32) throw FAIL;
      if (ch===92) {
        const esc=line[pos++];
        if (esc===117) {
          for(let j=0;j<4;j++) if (!HEX(line[pos++])) throw FAIL;
        } else if (![34,47,92,98,102,110,114,116].includes(esc)) throw FAIL;
      }
    }
    throw FAIL;
  }
  function value(depth, scope) {
    if (depth>48) throw FAIL;
    ws();
    const tag=line[pos];
    if (tag===34) return string();
    if (tag===123 || tag===91) {
      const end=tag===123?125:93;
      pos++; ws();
      if (line[pos]===end) { pos++; return; }
      const seen=new Set();
      for (;;) {
        let name=null;
        if (tag===123) {
          const start=pos;
          string();
          if (scope && pos-start<=100) {
            name=JSON.parse(line.toString('utf8',start,pos));
            if(seen.has(name)) throw FAIL;
            seen.add(name);
          }
          ws();
          if (line[pos++]!==58) throw FAIL;
          ws();
        }
        const begin=pos;
        const payload = !index && scope==='root' && name==='payload';
        if(payload && strictHeader) {
          if(line[begin]!==123) throw FAIL;
          slots.hasPayload=true;
        }
        value(depth+1, payload?'meta':null);
        const allowed = scope==='root'
          ? (index?['id','sessionId','updated_at','created_at']:['type','timestamp','sessionId'])
          : scope==='meta'?['id','timestamp','cwd']:[];
        if (allowed.includes(name) && line[begin]===34) slots[scope+'.'+name]=[begin,pos];
        ws();
        if (line[pos]===end) { pos++; return; }
        if (line[pos++]!==44) throw FAIL;
        ws();
      }
    }
    const start=pos;
    while(pos<line.length && ![9,10,13,32,44,93,125].includes(line[pos])) pos++;
    if (pos-start>80 || !/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[Ee][+-]?\d+)?)$/.test(line.toString('utf8',start,pos))) throw FAIL;
  }
  ws();
  if (line[pos]!==123) throw FAIL;
  value(0,'root'); ws();
  if (pos!==line.length) throw FAIL;
  function get(field,limit=128) {
    const span=slots[field];
    return span && span[1]-span[0]<=limit ? JSON.parse(line.toString('utf8',...span)) : null;
  }
  if (index) return {id:get('root.id'), fallback:get('root.sessionId'),
    created:get('root.created_at'),updated:get('root.updated_at')};
  if(strictHeader && !slots.hasPayload)throw FAIL;
  if (get('root.type')!=='session_meta') return {fallback:get('root.sessionId')};
  return {metaId:get('meta.id'),fallback:get('root.sessionId'),cwd:get('meta.cwd',8192),
    created:get('meta.timestamp'),headerTime:get('root.timestamp')};
}

// Fixed scratch storage. The first block may overlap the next line. No
// subsequent rollout lines are parsed. Drop non-terminated rows until complete.
function readProjection(fd,index,consume,metrics,buf,checkBudget=()=>{}) {
  const fs=require('node:fs');
  let used=0,skip=false,high=0;
  try {
    for (;;) {
      const size=index?buf.length-used:Math.min(256,buf.length-used);
      const count=fs.readSync(fd,buf,used,size,null);
      metrics.readCalls++;
      metrics.bytesRead+=count;
      if (!count) {
        if (used || skip || !index) metrics.invalidRows++;
        break;
      }
      const end=used+count;
      high=Math.max(high,end);
      checkBudget();
      let start=0;
      for (;;) {
        const nl=buf.subarray(start,end).indexOf(10);
        if(nl<0) break;
        let row;
        if(!skip) {
          try { row=select(buf.subarray(start,start+nl),index); }
          catch { metrics.invalidRows++; }
          if(row) consume(row);
        }
        if(!index) return;
        skip=false;
        start+=nl+1;
      }
      if(start) buf.copy(buf,0,start,end);
      used=end-start;
      if(used===buf.length) {
        metrics.invalidRows++;
        if(!index) return;
        skip=true;
        used=0;
      }
    }
  } finally { buf.fill(0,0,high); }
}
// Production requires a real session_meta header. Never accept a fallback row here.
function headerOnly(line) {
  const result=select(line,false,true);
  if(!Object.hasOwn(result,'metaId'))throw FAIL;
  return result;
}
module.exports={readProjection,headerOnly};
