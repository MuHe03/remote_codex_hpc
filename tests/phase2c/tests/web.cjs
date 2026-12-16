'use strict';
const {Lab,fill,batch,base}=require('./lab.cjs');
const lab=new Lab();
(async()=>{
 await lab.start();const other=await lab.cookie();await fill(lab,101);
 await require('./browser.cjs')({root:lab.dir,base,other,lab,delta:()=>lab.send('events',batch(3,1,'delta'))});
})().finally(()=>lab.stop());
