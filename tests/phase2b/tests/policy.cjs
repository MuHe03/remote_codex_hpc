'use strict';
const {plan,check}=require('../../../hpc/quota-policy.cjs');
const assert=require('node:assert/strict');
const e={enabled:true,info:'usageLimitExceeded',willRetry:false,status:'failed',bound:true,usedAttempts:0,
source:'chatgpt',account:'a',bucket:'b',host:'h',homeId:'p',thread:'t',turn:'z'};
const w={windowDurationMins:300,usedPercent:100,resetsAt:2000};
const a=plan(e,[w],1000);
assert.equal(a.due,2060);
for(const variant of [{source:'azure'},{willRetry:true},{bound:false},{turn:''},{usedAttempts:1},{status:'interrupted'},{info:'unauthorized'}])
 assert.equal(plan({...e,...variant},[w],1000).action,'hold');
for(const win of [[],[w,{...w,windowDurationMins:10080}],[{...w,resetsAt:undefined}],[{...w,resetsAt:0}], [{...w,usedPercent:95}]])
 assert.equal(plan(e,win,1000).action,'hold');
const c={key:a.key,enabled:true,sameAccountBucket:true,exclusiveOwner:true,sameRunner:true,idle:true,
 noNewTurn:true,noPendingRequests:true,freshLimits:true,workspaceUnchanged:true,jobsChecked:true,
 noCancel:true,attemptUnused:true,windows:[{...w,usedPercent:0}]};
assert.equal(check(a,c,2059).action,'wait');
assert.equal(check(a,c,2060).action,'eligible-for-atomic-claim');
for(const k of Object.keys(c).filter(k=>c[k]===true))assert.equal(check(a,{...c,[k]:false},2060).action,'hold');
assert.equal(check(a,{...c,windows:[w]},2060).action,'hold');
assert.equal(check(a,{...c,key:'other'},2060).action,'hold');
assert.equal(check(a,c,4000).action,'hold');
console.log('PASS quota policy dry run. No live model calls.');
