'use strict';
const fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'../..');
function sender(){
 const base=fs.realpathSync(process.env.SENDER_ROOT||root);
 const v=fs.realpathSync(path.join(base,'apps/host-agent/metadata-only/v1'));
 if(!v.startsWith(base+path.sep)||!fs.statSync(path.join(v,'main.cjs')).isFile())throw Error('Invalid synthetic sender');
 return v;
}
function output(){
 const out=fs.realpathSync(process.env.ARTIFACT_DIR);
 if(out===root||out.startsWith(root+path.sep))throw Error('Keep synthetic artifacts outside the repository');
 return out;
}
module.exports={sender,output};
