'use strict';
// Pure design reference, not wired to a runner. No I/O, no scheduling and no implicit defaults.
// All times in this module use Unix seconds. "limits" is the selected usage bucket.
// The caller must bind actual terminal failure, same runner, auth subject, model and quota bucket.
const HOLD=Object.freeze({action:'hold'});
const eligibleKey=s=>typeof s==='string' && s.trim().length>0;
function plan(error, limits, now) {
  if (!Number.isSafeInteger(now) || error?.status!=='failed' || error.willRetry!==false ||
      error.info!=='usageLimitExceeded' || error.source!=='chatgpt' || error.bound!==true ||
      error.enabled!==true || error.usedAttempts!==0 ||
      ![error.account,error.bucket,error.host,error.homeId,error.thread,error.turn].every(eligibleKey))return HOLD;
  if(!Array.isArray(limits)||!limits.length||limits.some(w=>!Number.isFinite(w?.usedPercent)||
     w.usedPercent<0 || !Number.isInteger(w.windowDurationMins)||w.windowDurationMins<=0))return HOLD;
  const blocked=limits.filter(w=>w.usedPercent>=100);
  if(blocked.length!==1||blocked[0].windowDurationMins!==300)return HOLD;
  const reset=blocked[0].resetsAt;
  if (!Number.isSafeInteger(reset)||reset<=now||reset>now+5*3600+120)return HOLD;
  return {action:'schedule',due:reset+60,key:JSON.stringify([error.account,error.bucket,error.host,
      error.homeId,error.thread,error.turn,reset])};
}
function check(job,ctx,now) {
  if(job?.action!=='schedule'||!Number.isSafeInteger(job.due)||!Number.isSafeInteger(now)||
    !eligibleKey(job.key)||!ctx||job.key!==ctx.key)return HOLD;
  if(now<job.due)return {action:'wait'};
  if(now>job.due+900)return HOLD;
  const flags=['enabled','sameAccountBucket','exclusiveOwner','sameRunner','idle','noNewTurn',
     'noPendingRequests','freshLimits','workspaceUnchanged','jobsChecked','noCancel','attemptUnused'];
  if(!flags.every(k=>ctx[k]===true))return HOLD;
  if(!Array.isArray(ctx.windows)||ctx.windows.filter(x=>x?.windowDurationMins===300).length!==1 ||
     !ctx.windows.every(w=>Number.isInteger(w?.windowDurationMins)&&w.windowDurationMins>0&&
      Number.isFinite(w.usedPercent)&&w.usedPercent>=0&&w.usedPercent<100))return HOLD;
  return {action:'eligible-for-atomic-claim'};
}
module.exports={plan,check};
