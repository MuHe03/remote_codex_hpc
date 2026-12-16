'use strict';
// Unit test of response framing. The integration suite also checks the actual TLS socket.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {Readable}=require('node:stream');
const {randomUUID,randomBytes}=require('node:crypto');
const {forwardMetadata}=require('../cloud/metadata-transport.cjs');
const wire=require('../cloud/metadata-v1.cjs');

test('v1 uses exactly one fixed-length UTF-8 buffer on success and error',async t=>{
  const identity={mode:'metadata-only',hostId:'test-index',serverId:'test',profileId:'demo',nodeId:'a'};
  const expected={...wire.base,nextSeq:1,openScan:null,fullComplete:false};
  const upstream=http.createServer((req,res)=>{req.resume();res.end(JSON.stringify(expected));});
  await new Promise((resolve,reject)=>upstream.once('error',reject).listen(0,'127.0.0.1',resolve));
  t.after(()=>upstream.close());
  for(const version of [1,2]){
    const body=Buffer.from(JSON.stringify({...identity,version,agentInstanceId:randomUUID()}));
    const headers={host:'127.0.0.1','content-type':'application/json','content-length':String(body.length)};
    const req=Object.assign(Readable.from([body]),{headers,rawHeaders:Object.entries(headers).flat(),
      method:'POST',url:wire.prefix+'heartbeat'});
    const calls=[];
    const res={writeHead:(status,h)=>calls.push({status,h}),end:b=>calls.push(b)};
    await forwardMetadata(req,res,{...identity,fingerprint:randomBytes(32).toString('hex')},randomBytes(32),upstream.address().port,headers.host);
    assert.equal(calls.length,2);
    const [{status,h},bytes]=calls;
    assert.equal(status,version===1?200:422);
    assert(Buffer.isBuffer(bytes));
    assert.equal(h['Content-Length'],bytes.length);
    assert.equal(h['Cache-Control'],'no-store');
    assert(!Object.keys(h).some(k=>k.toLowerCase()==='transfer-encoding'));
    assert.deepEqual(JSON.parse(bytes),version===1?expected:{ok:false,code:'PROTOCOL'});
  }
});
