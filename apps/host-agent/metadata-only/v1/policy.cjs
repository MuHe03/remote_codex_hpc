'use strict';
// Emit a fresh public pin map exclusively for the loopback Gateway test.
process.umask(0o077);
const fs=require('node:fs');
const {load}=require('./sandbox.cjs');
try{
  const {dir,policy}=load(process.argv[2]);
  const {hostId,...pin}=policy;
  fs.writeFileSync(dir+'/test-pins.json',JSON.stringify({[hostId]:pin},null,2)+'\n',{flag:'wx'});
}catch{console.error('PIN_SETUP_STOPPED');process.exitCode=1;}
